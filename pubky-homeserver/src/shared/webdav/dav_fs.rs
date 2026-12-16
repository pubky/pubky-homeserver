//! The filesystem `dav-server` reads and writes through: [`OpendalFs`], with
//! file reads of its own.
//!
//! `dav-server` takes a file's length from its metadata and the bytes from a
//! separate read. `OpendalFs` ties the two together in no way, so a file
//! overwritten in between was cut to the old length, or padded with zeros up
//! to it, and sent with a success status. On a backend with ETags,
//! [`SizedFile`] reads the version it was sized from or fails, as `/storage`
//! does: see `OpendalService::get_sized_stream`. Without them it can only
//! refuse to make up bytes that are missing.

use std::io::SeekFrom;

use bytes::{Buf, Bytes};
use dav_server::{
    davpath::DavPath,
    fs::{
        DavDirEntry, DavFile, DavFileSystem, DavMetaData, FsError, FsFuture, FsStream, OpenOptions,
        ReadDirMeta,
    },
};
use dav_server_opendalfs::OpendalFs;
use futures_lite::AsyncSeekExt;
use futures_util::FutureExt;
use opendal::{FuturesAsyncReader, Operator};

/// [`OpendalFs`], except that a file opened for reading is a [`SizedFile`].
#[derive(Clone)]
pub(super) struct DavFs {
    inner: Box<OpendalFs>,
}

impl DavFs {
    pub(super) fn new(operator: Operator) -> Box<Self> {
        Box::new(Self {
            inner: OpendalFs::new(operator),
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
        meta: ReadDirMeta,
    ) -> FsFuture<'a, FsStream<Box<dyn DavDirEntry>>> {
        self.inner.read_dir(path, meta)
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
