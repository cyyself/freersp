//! ECDSA P-256 / SHA-256 with the SGP.22 signature format.
//!
//! SGP.22 refers to GlobalPlatform / BSI TR-03111: signatures on the wire are
//! the concatenation of the raw `r` and `s` values (64 bytes for P-256),
//! usually wrapped in a `5F37` TLV.  X.509 certificate signatures on the
//! other hand are DER `ECDSA-Sig-Value`.  This mirrors osmo-smdpp's
//! `ecdsa_tr03111_to_dss` / `ecdsa_dss_to_tr03111`.

use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};

/// Verify a raw r||s signature over `data`.  Accepts both low and high `s`.
pub fn verify_raw(key: &VerifyingKey, signature: &[u8], data: &[u8]) -> bool {
    if signature.len() != 64 {
        return false;
    }
    let Ok(sig) = Signature::from_slice(signature) else {
        return false;
    };
    key.verify(data, &sig).is_ok()
}

/// Verify a DER (`ECDSA-Sig-Value`) signature over `data`.
pub fn verify_der(key: &VerifyingKey, signature: &[u8], data: &[u8]) -> bool {
    let Ok(sig) = Signature::from_der(signature) else {
        return false;
    };
    key.verify(data, &sig).is_ok()
}

/// Convert DER `ECDSA-Sig-Value` to raw r||s.
pub fn der_to_raw(der: &[u8]) -> Option<[u8; 64]> {
    let sig = Signature::from_der(der).ok()?;
    Some(sig.to_bytes().into())
}

/// Convert raw r||s to DER `ECDSA-Sig-Value`.
pub fn raw_to_der(raw: &[u8]) -> Option<Vec<u8>> {
    let sig = Signature::from_slice(raw).ok()?;
    Some(sig.to_der().as_bytes().to_vec())
}
