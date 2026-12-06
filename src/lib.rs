//! ACME DNS-01 issuance that writes certificates to disk.
//!
//! The ACME client, DNS challenge providers, and retry classification are copied from
//! `crates/opentunnel-server` so this tool can change without moving the tunnel service.

pub mod acme;
pub mod clock;
pub mod crypto;
pub mod dns;
pub mod http;
pub mod issue;
pub mod nginx;
pub mod retry;

/// Installs the ring crypto provider as the process default for rustls.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
