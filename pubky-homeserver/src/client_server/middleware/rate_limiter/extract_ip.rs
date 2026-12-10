use crate::client_server::client_identity::client_ip;
use axum::extract::Request;
use std::net::IpAddr;

#[derive(Debug, thiserror::Error)]
#[error("Verified client address is missing")]
pub(super) struct MissingClientAddress;

pub(super) fn extract_ip<T>(req: &Request<T>) -> Result<IpAddr, MissingClientAddress> {
    client_ip(req.extensions()).ok_or(MissingClientAddress)
}
