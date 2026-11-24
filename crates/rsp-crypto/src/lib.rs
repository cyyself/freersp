//! SGP.22 cryptography for an SM-DP+: ECDSA with raw r||s signatures,
//! certificate chain checks (eUICC → EUM → CI), ephemeral ECKA, the BSP
//! (SCP03t) key derivation and segment protection, and the Bound Profile
//! Package builder.  Algorithms and byte layouts follow pySim
//! (`bsp.py`, `es8p.py`, `osmo-smdpp.py`).

pub mod bpp;
pub mod bsp;
pub mod cert;
pub mod ecka;
pub mod keys;
pub mod milenage;
pub mod kdf;
pub mod sgp26;
pub mod suci;
pub mod sig;
pub mod x509build;

pub use cert::Certificate;
pub use keys::SigningKey;

/// Crypto errors.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("certificate decoding failed: {0}")]
    CertDecode(String),
    #[error("unsupported algorithm or curve: {0}")]
    Unsupported(String),
    #[error("signature verification failed: {0}")]
    BadSignature(&'static str),
    #[error("certificate chain verification failed: {0}")]
    Chain(String),
    #[error("invalid key: {0}")]
    InvalidKey(String),
    #[error("I/O error reading {path}: {source}")]
    Io { path: String, source: std::io::Error },
    #[error(transparent)]
    Asn1(#[from] rsp_asn1::Error),
    #[error("invalid input: {0}")]
    Invalid(&'static str),
    #[error("{0}")]
    Profile(String),
}

/// Constant-time equality.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

/// SHA-256 helper.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Fill a buffer with OS randomness.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    use rand_core::RngCore;
    let mut b = [0u8; N];
    rand_core::OsRng.fill_bytes(&mut b);
    b
}
