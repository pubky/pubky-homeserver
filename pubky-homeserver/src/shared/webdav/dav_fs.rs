//! The filesystem `dav-server` reads and writes through: [`OpendalFs`], with
//! file reads and folder listings of its own.
//!
//! `OpendalFs` lists a folder and then asks the backend about every entry in
//! it, one request each. On an object store each of those is billed, and a
//! listing is a request anyone may send, so one `PROPFIND` of a large folder
//! cost as many requests as the folder has files. The backend's list response
//! already carries what `dav-server` asks for, so a [`ListedEntry`] answers
//! from it and a listing costs the list requests alone.
//!
//! Those still grow with the folder, so a share anyone can read lists no
//! folder of more than [`LISTING_CAP`] entries at all. `dav-server` answers a
//! listing that fails as an empty folder, and one cut short as a complete one,
//! and a sync client takes either as files to delete. So the request has to
//! be refused before `dav-server` sees it: the caller asks
//! [`exceeds_listing_cap`] first.
//! Database listing would lift the cap, see
//! <https://github.com/pubky/pubky-homeserver/issues/656>.
//!
//! `dav-server` takes a file's length from its metadata and the bytes from a
//! separate read. `OpendalFs` ties the two together in no way, so a file
//! overwritten in between was cut to the old length, or padded with zeros up
//! to it, and sent with a success status. On a backend with ETags,
//! [`SizedFile`] reads the version it was sized from or fails, as `/storage`
//! does: see `OpendalService::get_sized_stream`. Without them it can only
//! refuse to make up bytes that are missing.

use std::io::SeekFrom;
use std::time::SystemTime;

use bytes::{Buf, Bytes};
use dav_server::{
    davpath::DavPath,
    fs::{
        DavDirEntry, DavFile, DavFileSystem, DavMetaData, FsError, FsFuture, FsResult, FsStream,
        OpenOptions, ReadDirMeta,
    },
};
use dav_server_opendalfs::OpendalFs;
use futures_lite::AsyncSeekExt;
use futures_util::{FutureExt, Stream, StreamExt};
use opendal::{raw::normalize_path, Entry, ErrorKind, FuturesAsyncReader, Metadata, Operator};

/// The most entries a folder may hold and still be listed anonymously. One
/// page of an object store's list response, so the check and the listing cost
/// a few requests between them however large the folder is.
pub(super) const LISTING_CAP: usize = 1000;

/// Whether the folder at `path` holds more than `cap` entries. A path that
/// cannot be opened as a folder does not: `dav-server` answers for it.
///
/// An error while counting is returned, so the caller can refuse the request:
/// a folder that could not be counted may be over the cap, and `dav-server`
/// would then answer with a listing cut short.
pub(super) async fn exceeds_listing_cap(
    operator: &Operator,
    path: &DavPath,
    cap: usize,
) -> opendal::Result<bool> {
    let Ok(folder) = folder_key(path) else {
        return Ok(false);
    };
    match children_of(operator, folder).await {
        Ok(children) => holds_more_than(children, cap).await,
        Err(error) if is_no_folder_to_list(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

/// What `folder` holds, as the backend lists it. The check and the listing
/// both read this, so they agree on what an entry is.
async fn children_of(
    operator: &Operator,
    folder: String,
) -> opendal::Result<impl Stream<Item = opendal::Result<Entry>> + Unpin> {
    let lister = operator.lister(&folder).await?;
    // A backend lists the folder itself among its entries.
    Ok(lister.filter(move |entry| {
        std::future::ready(!matches!(entry, Ok(entry) if entry.path() == folder))
    }))
}

/// Whether `error` says the path is not a folder the caller may list, as
/// opposed to the backend failing to list one.
fn is_no_folder_to_list(error: &opendal::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::NotFound | ErrorKind::NotADirectory | ErrorKind::PermissionDenied
    )
}

/// Whether `entries` names more than `cap` of them. Stops reading once it
/// knows.
async fn holds_more_than(
    mut entries: impl Stream<Item = opendal::Result<Entry>> + Unpin,
    cap: usize,
) -> opendal::Result<bool> {
    let mut count = 0;
    while let Some(entry) = entries.next().await {
        entry?;
        count += 1;
        if count > cap {
            return Ok(true);
        }
    }
    Ok(false)
}

/// [`OpendalFs`], except that a file opened for reading is a [`SizedFile`] and
/// a folder is listed as [`ListedEntry`]s.
#[derive(Clone)]
pub(super) struct DavFs {
    inner: Box<OpendalFs>,
    listing_cap: Option<usize>,
}

impl DavFs {
    pub(super) fn new(operator: Operator, listing_cap: Option<usize>) -> Box<Self> {
        Box::new(Self {
            inner: OpendalFs::new(operator),
            listing_cap,
        })
    }
}

impl DavFileSystem for DavFs {
    fn open<'a>(
        &'a self,
        path: &'a DavPath,
        options: OpenOptions,
    ) -> FsFuture<'a, Box<dyn DavFile>> {
        if !options.read {
            return self.inner.open(path, options);
        }
        async move {
            let metadata = self.inner.metadata(path).await?;
            let file = SizedFile::open(&self.inner.op, path, metadata).await?;
            Ok(Box::new(file) as Box<dyn DavFile>)
        }
        .boxed()
    }

    fn read_dir<'a>(
        &'a self,
        path: &'a DavPath,
        _meta: ReadDirMeta,
    ) -> FsFuture<'a, FsStream<Box<dyn DavDirEntry>>> {
        async move {
            let folder = folder_key(path)?;
            let children = children_of(&self.inner.op, folder)
                .await
                .map_err(|error| fs_error(&error))?;
            // The caller refuses a folder over the cap, so `take` only matters
            // for one that grew since it asked. It keeps the cost bounded.
            let entries = children
                .take(self.listing_cap.unwrap_or(usize::MAX))
                .map(|entry| match entry {
                    Ok(entry) => Ok(Box::new(ListedEntry(entry)) as Box<dyn DavDirEntry>),
                    Err(error) => Err(fs_error(&error)),
                });
            Ok(entries.boxed() as FsStream<Box<dyn DavDirEntry>>)
        }
        .boxed()
    }

    fn metadata<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, Box<dyn DavMetaData>> {
        self.inner.metadata(path)
    }

    fn create_dir<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, ()> {
        self.inner.create_dir(path)
    }

    fn remove_dir<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, ()> {
        self.inner.remove_dir(path)
    }

    fn remove_file<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, ()> {
        self.inner.remove_file(path)
    }

    fn rename<'a>(&'a self, from: &'a DavPath, to: &'a DavPath) -> FsFuture<'a, ()> {
        self.inner.rename(from, to)
    }

    fn copy<'a>(&'a self, from: &'a DavPath, to: &'a DavPath) -> FsFuture<'a, ()> {
        self.inner.copy(from, to)
    }
}

/// The object key of the folder at `path`, which ends in a slash.
fn folder_key(path: &DavPath) -> Result<String, FsError> {
    let key = std::str::from_utf8(path.as_bytes()).map_err(|_| FsError::GeneralFailure)?;
    let mut key = normalize_path(key);
    if !key.is_empty() && !key.ends_with('/') {
        key.push('/');
    }
    Ok(key)
}

fn fs_error(error: &opendal::Error) -> FsError {
    match error.kind() {
        ErrorKind::NotFound => FsError::NotFound,
        ErrorKind::PermissionDenied => FsError::Forbidden,
        _ => FsError::GeneralFailure,
    }
}

/// One entry of a folder listing, described by what the backend's list
/// response said about it and never by a request of its own.
///
/// A backend that lists names alone, as the in-memory one does, is no
/// exception: opendal asks it about each entry while listing, so the entry
/// arrives here with its kind and length either way.
struct ListedEntry(Entry);

impl DavDirEntry for ListedEntry {
    fn name(&self) -> Vec<u8> {
        self.0.name().as_bytes().to_vec()
    }

    fn metadata(&self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        let metadata = ListedMetadata(self.0.metadata().clone());
        std::future::ready(Ok(Box::new(metadata) as Box<dyn DavMetaData>)).boxed()
    }
}

/// What a list response says about an entry. A folder on an object store is
/// only a shared key prefix, so it has no date: `dav-server` then leaves the
/// date properties out.
#[derive(Debug, Clone)]
struct ListedMetadata(Metadata);

impl DavMetaData for ListedMetadata {
    fn len(&self) -> u64 {
        self.0.content_length()
    }

    fn modified(&self) -> FsResult<SystemTime> {
        self.0
            .last_modified()
            .map(SystemTime::from)
            .ok_or(FsError::GeneralFailure)
    }

    fn is_dir(&self) -> bool {
        self.0.is_dir()
    }

    fn etag(&self) -> Option<String> {
        self.0.etag().map(str::to_string)
    }

    fn status_changed(&self) -> FsResult<SystemTime> {
        self.modified()
    }
}

/// A file open for reading, at the length and version its metadata reports.
///
/// On a backend that returns an ETag the read is conditional on it. On one
/// that does not, the read fails only when the file became too short to fill
/// it: a range the new file still covers is read from the new file.
struct SizedFile {
    metadata: Box<dyn DavMetaData>,
    reader: FuturesAsyncReader,
}

impl SizedFile {
    async fn open(
        operator: &Operator,
        path: &DavPath,
        metadata: Box<dyn DavMetaData>,
    ) -> Result<Self, FsError> {
        let key = std::str::from_utf8(path.as_bytes()).map_err(|_| FsError::GeneralFailure)?;
        let mut reader = operator.reader_with(key);
        if let Some(etag) = metadata.etag() {
            reader = reader.if_match(&etag);
        }
        // Nothing is read yet: the request is sent with the first byte asked for.
        let reader = reader
            .await
            .map_err(|_| FsError::GeneralFailure)?
            .into_futures_async_read(0..metadata.len())
            .await
            .map_err(|_| FsError::GeneralFailure)?;
        Ok(Self { metadata, reader })
    }
}

impl std::fmt::Debug for SizedFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SizedFile")
            .field("metadata", &self.metadata)
            .finish_non_exhaustive()
    }
}

impl DavFile for SizedFile {
    fn metadata(&mut self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        std::future::ready(Ok(self.metadata.clone())).boxed()
    }

    fn read_bytes(&mut self, count: usize) -> FsFuture<'_, Bytes> {
        async move {
            let buffer = self
                .reader
                .read_buffer(count)
                .await
                .map_err(|_| FsError::GeneralFailure)?;
            // dav-server never asks past the length it was told, and fills
            // what an empty read leaves missing with zeros.
            if buffer.is_empty() && count > 0 {
                return Err(FsError::GeneralFailure);
            }
            Ok(buffer.to_bytes())
        }
        .boxed()
    }

    fn seek(&mut self, pos: SeekFrom) -> FsFuture<'_, u64> {
        async move {
            self.reader
                .seek(pos)
                .await
                .map_err(|_| FsError::GeneralFailure)
        }
        .boxed()
    }

    fn write_buf(&mut self, _buf: Box<dyn Buf + Send>) -> FsFuture<'_, ()> {
        std::future::ready(Err(FsError::Forbidden)).boxed()
    }

    fn write_bytes(&mut self, _buf: Bytes) -> FsFuture<'_, ()> {
        std::future::ready(Err(FsError::Forbidden)).boxed()
    }

    fn flush(&mut self) -> FsFuture<'_, ()> {
        std::future::ready(Ok(())).boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::stream;

    #[tokio::test]
    async fn a_folder_that_cannot_be_counted_is_not_taken_to_fit_the_cap() {
        let failed = opendal::Error::new(ErrorKind::Unexpected, "the backend is down");

        let counted = holds_more_than(stream::iter([Err(failed)]), 1000).await;

        assert_eq!(counted.unwrap_err().kind(), ErrorKind::Unexpected);
    }
}
