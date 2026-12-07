//! Confines an operator to a single user's public folder.
//!
//! The public WebDAV share checks in its handler that a request stays inside
//! `/pub/`. That check is tested and holds, but it is one function: a future
//! change to path normalisation would turn a bug there into a private-data
//! leak.
//!
//! This layer is the second line. Applied per request with the drive's key, it
//! refuses any object key outside `{user_z32}/pub/` at the storage boundary, so
//! the HTTP check becomes a source of good error messages rather than the only
//! control. `opendal` has no `SubdirLayer` and `OpendalFs` takes no root, so
//! this is written out by hand.
//!
//! Every operation is checked, reads included — unlike
//! [`WritePathLayer`](super::write_path_layer::WritePathLayer), which guards
//! mutations only. Reads outside the public folder are exactly what this exists
//! to stop.
//!
//! The public folder itself always exists through this layer, as an empty
//! folder when storage holds nothing in it yet: a backend has no folder until
//! the first file is written, and a client must still be able to mount it.
use std::sync::Arc;

use opendal::raw::*;
use opendal::{Capability, ErrorKind, MetadataBuilder, OperationContext, Result};
use pubky_common::crypto::PublicKey;

use crate::constants::PUBLIC_ROOT;

/// Restricts an operator to the keys in one user's public folder.
#[derive(Clone, Debug)]
pub struct TenantScopeLayer {
    /// The owner's public folder with a trailing slash, e.g. `8pinxx…ewo/pub/`.
    prefix: Arc<str>,
}

impl TenantScopeLayer {
    /// Scope to `owner`'s public folder.
    pub fn public(owner: &PublicKey) -> Self {
        Self {
            prefix: format!("{}{PUBLIC_ROOT}", owner.z32()).into(),
        }
    }
}

impl Layer for TenantScopeLayer {
    fn apply_service(&self, inner: Servicer) -> Servicer {
        Arc::new(TenantScopeService {
            inner,
            prefix: Arc::clone(&self.prefix),
        })
    }
}

#[derive(Debug, Clone)]
pub struct TenantScopeService {
    inner: Servicer,
    prefix: Arc<str>,
}

/// Whether `path` names an object inside the scoped folder.
///
/// The folder itself is in scope so a client can stat and list the thing it
/// mounted, with or without a trailing slash. Everything else must sit beneath
/// it. Keys are compared with any leading slash removed, because a DAV path
/// arrives absolute while an OpenDAL key is not.
///
/// A `.` or `..` segment is refused wherever it sits. A backend that joins the
/// key onto its root and lets the OS resolve it would read a private file from
/// `{key}/pub/../priv/x` while the key passes a prefix check. Nothing upstream
/// should let one through; this layer exists for the day something does.
fn is_in_scope(prefix: &str, path: &str) -> bool {
    let path = path.trim_start_matches('/');
    let has_dot_segment = path.split('/').any(|segment| matches!(segment, "." | ".."));
    !has_dot_segment && (path.starts_with(prefix) || path == prefix.trim_end_matches('/'))
}

impl TenantScopeService {
    /// Whether `path` names the scoped folder, with or without its slash.
    fn is_folder_itself(&self, path: &str) -> bool {
        let folder = self.prefix.trim_end_matches('/');
        path.trim_matches('/') == folder
    }
}

fn check(prefix: &str, path: &str) -> Result<()> {
    if is_in_scope(prefix, path) {
        return Ok(());
    }
    Err(opendal::Error::new(
        opendal::ErrorKind::PermissionDenied,
        "path is outside the public folder",
    ))
}

impl Service for TenantScopeService {
    type Reader = oio::Reader;
    type Writer = oio::Writer;
    type Lister = oio::Lister;
    type Deleter = TenantScopeDeleter<oio::Deleter>;
    type Copier = oio::Copier;
    type Composer = oio::Composer;

    fn info(&self) -> ServiceInfo {
        self.inner.info()
    }

    fn capability(&self) -> Capability {
        self.inner.capability()
    }

    async fn create_dir(
        &self,
        ctx: &OperationContext,
        path: &str,
        args: OpCreateDir,
    ) -> Result<RpCreateDir> {
        check(&self.prefix, path)?;
        self.inner.create_dir(ctx, path, args).await
    }

    async fn stat(&self, ctx: &OperationContext, path: &str, args: OpStat) -> Result<RpStat> {
        check(&self.prefix, path)?;
        match self.inner.stat(ctx, path, args).await {
            Err(error) if error.kind() == ErrorKind::NotFound && self.is_folder_itself(path) => {
                Ok(RpStat::new(MetadataBuilder::dir().build()))
            }
            result => result,
        }
    }

    fn read(&self, ctx: &OperationContext, path: &str, args: OpRead) -> Result<Self::Reader> {
        check(&self.prefix, path)?;
        self.inner.read(ctx, path, args)
    }

    fn write(&self, ctx: &OperationContext, path: &str, args: OpWrite) -> Result<Self::Writer> {
        check(&self.prefix, path)?;
        self.inner.write(ctx, path, args)
    }

    fn delete(&self, ctx: &OperationContext) -> Result<Self::Deleter> {
        Ok(TenantScopeDeleter {
            inner: self.inner.delete(ctx)?,
            prefix: Arc::clone(&self.prefix),
        })
    }

    fn list(&self, ctx: &OperationContext, path: &str, args: OpList) -> Result<Self::Lister> {
        check(&self.prefix, path)?;
        self.inner.list(ctx, path, args)
    }

    fn copy(
        &self,
        ctx: &OperationContext,
        from: &str,
        to: &str,
        args: OpCopy,
    ) -> Result<Self::Copier> {
        check(&self.prefix, from)?;
        check(&self.prefix, to)?;
        self.inner.copy(ctx, from, to, args)
    }

    async fn rename(
        &self,
        ctx: &OperationContext,
        from: &str,
        to: &str,
        args: OpRename,
    ) -> Result<RpRename> {
        check(&self.prefix, from)?;
        check(&self.prefix, to)?;
        self.inner.rename(ctx, from, to, args).await
    }

    async fn presign(
        &self,
        ctx: &OperationContext,
        path: &str,
        args: OpPresign,
    ) -> Result<RpPresign> {
        check(&self.prefix, path)?;
        self.inner.presign(ctx, path, args).await
    }
}

/// Deleter wrapper that rejects out-of-scope keys as they are queued.
///
/// The check is a string comparison rather than a database lookup, so it fails
/// as the key is queued rather than when the batch is closed.
pub struct TenantScopeDeleter<D> {
    inner: D,
    prefix: Arc<str>,
}

impl<D: oio::Delete> oio::Delete for TenantScopeDeleter<D> {
    async fn delete(&mut self, path: &str, args: OpDelete) -> Result<()> {
        check(&self.prefix, path)?;
        self.inner.delete(path, args).await
    }

    async fn close(&mut self) -> Result<()> {
        self.inner.close().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::files::test_support::get_fs_operator;
    use opendal::Operator;
    use pubky_common::crypto::Keypair;

    fn prefix_for(owner: &str) -> String {
        format!("{owner}/pub/")
    }

    #[test]
    fn keys_inside_the_public_folder_are_in_scope() {
        let owner = Keypair::random().public_key().z32();
        let prefix = prefix_for(&owner);

        for path in [
            format!("{owner}/pub/"),
            format!("{owner}/pub/file.txt"),
            format!("{owner}/pub/deep/nested/file.txt"),
            // The folder root arrives both ways depending on the caller.
            format!("{owner}/pub"),
            format!("/{owner}/pub/file.txt"),
        ] {
            assert!(is_in_scope(&prefix, &path), "{path} should be in scope");
        }
    }

    #[test]
    fn the_rest_of_the_drive_is_out_of_scope() {
        let owner = Keypair::random().public_key().z32();
        let prefix = prefix_for(&owner);

        for path in [
            // The drive root would list `priv/` next to `pub/`.
            format!("{owner}/"),
            owner.clone(),
            format!("{owner}/priv/"),
            format!("{owner}/priv/secret.txt"),
            format!("{owner}/.DS_Store"),
        ] {
            assert!(!is_in_scope(&prefix, &path), "{path} should be denied");
        }
    }

    #[test]
    fn other_drives_and_the_storage_root_are_out_of_scope() {
        let owner = Keypair::random().public_key().z32();
        let other = Keypair::random().public_key().z32();
        let prefix = prefix_for(&owner);

        for path in [
            format!("{other}/pub/file.txt"),
            format!("{other}/"),
            other.clone(),
            // The storage root itself would list every drive on the server.
            String::new(),
            "/".to_string(),
        ] {
            assert!(!is_in_scope(&prefix, &path), "{path} should be denied");
        }
    }

    #[test]
    fn a_key_that_merely_starts_with_the_prefix_is_out_of_scope() {
        // Without the separator these would match by prefix alone, which is
        // how "confined to a subtree" checks usually go wrong.
        let owner = Keypair::random().public_key().z32();
        let prefix = prefix_for(&owner);

        for path in [
            format!("{owner}/public/file.txt"),
            format!("{owner}/pubx"),
            format!("{owner}-evil/pub/file.txt"),
        ] {
            assert!(!is_in_scope(&prefix, &path), "{path} should be denied");
        }
    }

    #[test]
    fn dot_segments_are_refused_wherever_they_sit() {
        // The filesystem backend hands the key to the OS, which resolves `..`.
        // A prefix check alone would pass the first of these.
        let owner = Keypair::random().public_key().z32();
        let other = Keypair::random().public_key().z32();
        let prefix = prefix_for(&owner);

        for path in [
            format!("{owner}/pub/../priv/secret.txt"),
            format!("{owner}/pub/./x"),
            format!("{owner}/pub/x/.."),
            format!("{owner}/../{other}/pub/x"),
            format!("../{other}/pub/x"),
        ] {
            assert!(!is_in_scope(&prefix, &path), "{path} should be denied");
        }
    }

    // ── Through a real operator ─────────────────────────────────────────
    //
    // The string checks above pin the rule; these pin that every accessor
    // override actually applies it. The unscoped operator plants files the
    // scoped one must and must not be able to reach.

    struct Drives {
        owner: String,
        other: String,
        unscoped: Operator,
        scoped: Operator,
        _dir: tempfile::TempDir,
    }

    async fn drives() -> Drives {
        let owner_key = Keypair::random().public_key();
        let owner = owner_key.z32();
        let other = Keypair::random().public_key().z32();
        let (unscoped, dir) = get_fs_operator();
        for (path, body) in [
            (format!("{owner}/pub/a.txt"), "public"),
            (format!("{owner}/priv/s.txt"), "secret"),
            (format!("{other}/pub/b.txt"), "someone else's"),
        ] {
            unscoped.write(&path, body).await.unwrap();
        }
        let scoped = unscoped.clone().layer(TenantScopeLayer::public(&owner_key));
        Drives {
            owner,
            other,
            unscoped,
            scoped,
            _dir: dir,
        }
    }

    fn denied<T: std::fmt::Debug>(result: Result<T>, what: &str) {
        let error = result.expect_err(&format!("{what} should be refused"));
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{what}: {error}");
    }

    #[tokio::test]
    async fn the_public_folder_is_readable_through_the_scoped_operator() {
        let d = drives().await;
        let owner = &d.owner;

        let body = d.scoped.read(&format!("{owner}/pub/a.txt")).await.unwrap();
        assert_eq!(body.to_vec(), b"public");
        assert!(d.scoped.stat(&format!("{owner}/pub/a.txt")).await.is_ok());

        let listed: Vec<String> = d
            .scoped
            .list(&format!("{owner}/pub/"))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name().to_string())
            .collect();
        assert!(listed.contains(&"a.txt".to_string()), "{listed:?}");
    }

    #[tokio::test]
    async fn the_public_folder_exists_before_anything_is_written_to_it() {
        // A new user's folder is nowhere in storage, and it must still mount
        // as an empty folder. Nothing beneath it is made up.
        let (unscoped, _dir) = get_fs_operator();
        let owner_key = Keypair::random().public_key();
        let owner = owner_key.z32();
        let scoped = unscoped.clone().layer(TenantScopeLayer::public(&owner_key));

        for folder in [format!("{owner}/pub/"), format!("{owner}/pub")] {
            assert!(scoped.stat(&folder).await.unwrap().is_dir(), "{folder}");
        }
        assert!(scoped
            .list(&format!("{owner}/pub/"))
            .await
            .unwrap()
            .is_empty());
        let missing = scoped.stat(&format!("{owner}/pub/docs/")).await;
        assert_eq!(missing.unwrap_err().kind(), ErrorKind::NotFound);
        assert!(unscoped.stat(&format!("{owner}/pub/")).await.is_err());
    }

    #[tokio::test]
    async fn nothing_else_is_readable_through_the_scoped_operator() {
        let d = drives().await;
        let (owner, other) = (&d.owner, &d.other);

        denied(
            d.scoped.read(&format!("{owner}/priv/s.txt")).await,
            "reading /priv/",
        );
        // The filesystem backend refuses a `..` segment itself since opendal
        // 0.59 (0.57 resolved it and read the private file through the public
        // folder). The layer refuses it before the backend sees it, so the
        // guard does not depend on which backend sits underneath.
        let sneaky = format!("{owner}/pub/../priv/s.txt");
        assert!(d.unscoped.read(&sneaky).await.is_err());
        denied(d.scoped.read(&sneaky).await, "dot-dot after the prefix");
        denied(
            d.scoped.stat(&format!("{owner}/priv/s.txt")).await,
            "stat of /priv/",
        );
        denied(
            d.scoped.read(&format!("{other}/pub/b.txt")).await,
            "another drive",
        );
        // Listing the drive root would reveal `priv/`; listing the storage
        // root would reveal every drive.
        denied(
            d.scoped.list(&format!("{owner}/")).await,
            "listing the drive root",
        );
        denied(d.scoped.list("/").await, "listing the storage root");
        denied(d.scoped.list("").await, "listing the storage root");
    }

    #[tokio::test]
    async fn writes_outside_the_public_folder_are_refused_and_change_nothing() {
        let d = drives().await;
        let (owner, other) = (&d.owner, &d.other);
        let public = format!("{owner}/pub/a.txt");
        let private = format!("{owner}/priv/s.txt");

        denied(
            d.scoped.write(&private, "clobbered").await,
            "writing /priv/",
        );
        denied(
            d.scoped.write(&format!("{other}/pub/b.txt"), "x").await,
            "writing another drive",
        );
        denied(d.scoped.delete(&private).await, "deleting from /priv/");
        denied(
            d.scoped.copy(&public, &format!("{owner}/priv/c.txt")).await,
            "copying into /priv/",
        );
        denied(
            d.scoped.copy(&private, &format!("{owner}/pub/c.txt")).await,
            "copying out of /priv/",
        );
        denied(
            d.scoped
                .rename(&public, &format!("{owner}/priv/m.txt"))
                .await,
            "moving into /priv/",
        );
        denied(
            d.scoped.create_dir(&format!("{owner}/priv/d/")).await,
            "mkdir in /priv/",
        );

        // The layer only confines; inside the folder the operator still works.
        d.scoped
            .write(&format!("{owner}/pub/w.txt"), "w")
            .await
            .unwrap();

        let untouched = d.unscoped.read(&private).await.unwrap();
        assert_eq!(untouched.to_vec(), b"secret");
        assert!(d
            .unscoped
            .stat(&format!("{owner}/priv/c.txt"))
            .await
            .is_err());
    }

    #[test]
    fn check_reports_permission_denied() {
        let owner = Keypair::random().public_key().z32();

        let error = check(&prefix_for(&owner), &format!("{owner}/priv/secret.txt"))
            .expect_err("a private path must be refused");
        assert_eq!(error.kind(), opendal::ErrorKind::PermissionDenied);
    }
}
