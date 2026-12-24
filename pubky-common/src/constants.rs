//! Constants used across Pubky.

/// [Reserved param keys](https://www.rfc-editor.org/rfc/rfc9460#name-initial-contents) for HTTPS Resource Records
pub mod reserved_param_keys {
    /// HTTPS (RFC 9460) record's private param key, used to inform browsers
    /// about the HTTP port to use when the domain is localhost.
    pub const HTTP_PORT: u16 = 65280;
}

/// Pubky storage namespace roots.
pub mod storage {
    /// Storage root for private data.
    pub const PRIVATE_ROOT: &str = "/priv/";

    /// Storage root for public, world-readable data.
    pub const PUBLIC_ROOT: &str = "/pub/";
}

/// Features advertised by the homeserver client API.
pub mod features {
    /// Grant + proof-of-possession logout without a live bearer.
    pub const GRANT_PROOF_LOGOUT: &str = "grant-proof-logout";
    /// Homeserver accepts parent/child grant chains and manages their lifecycle.
    pub const GRANT_DELEGATION: &str = "grant-delegation";
    /// Homeserver supports storage URLs containing the resource owner in the path.
    pub const PATH_ADDRESSED_STORAGE: &str = "path-addressed-storage";
    /// Homeserver supports WebDAV `LOCK`/`UNLOCK` on storage files and honours
    /// lock tokens in the `If` header on `PUT` and `DELETE`.
    pub const WEBDAV_LOCKS: &str = "webdav-locks";
    /// Homeserver serves each user's static websites from `/pub/website/`
    /// when the `Host` is `<user-key>` or `<label>.<user-key>`.
    pub const WEBSITES: &str = "websites";
    /// Homeserver accepts `DELETE /account` from a root grant session, which
    /// removes an account that holds no files.
    pub const ACCOUNT_DELETION: &str = "account-deletion";
    /// Homeserver accepts pings for its users at `/inbox/...`: senders sign
    /// each ping with a custom grant proof, recipients use their grant
    /// session. See [`crate::inbox`].
    pub const INBOX: &str = "inbox";
    /// Homeserver returns many small public files in one `QUERY /storage`
    /// request.
    pub const BATCH_READ: &str = "batch-read";
}

/// Local test network's hardcoded port numbers for local development.
pub mod testnet_ports {
    /// The local test network's hardcoded DHT bootstrapping node's port number.
    pub const BOOTSTRAP: u16 = 6881;
    /// The local test network's hardcoded Pkarr Relay port number.
    pub const PKARR_RELAY: u16 = 15411;
    /// The local test network's hardcoded HTTP Relay port number.
    pub const HTTP_RELAY: u16 = 15412;
    /// The local test network's hardcoded Homeserver ICANN HTTP port number.
    pub const HOMESERVER_ICANN_HTTP: u16 = 6286;
    /// The local test network's hardcoded Homeserver Pubky HTTPS port number.
    pub const HOMESERVER_PUBKY_HTTPS: u16 = 6287;
    /// The local test network's hardcoded Homeserver admin port number.
    pub const HOMESERVER_ADMIN: u16 = 6288;
}
