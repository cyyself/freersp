//! BSP key derivation (SGP.22 §2.6.4.2 / pySim `bsp_key_derivation`).

use rsp_asn1::tlv;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// ANSI X9.63 KDF with SHA-256.
pub fn x963_kdf_sha256(z: &[u8], shared_info: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len + 32);
    let mut counter: u32 = 1;
    while out.len() < out_len {
        out.extend_from_slice(&crate::sha256(&[z, &counter.to_be_bytes(), shared_info]));
        counter += 1;
    }
    out.truncate(out_len);
    out
}

/// The three session keys of the BSP.
#[derive(Clone, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct SessionKeys {
    pub initial_mcv: [u8; 16],
    pub s_enc: [u8; 16],
    pub s_mac: [u8; 16],
}

impl std::fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionKeys(..)")
    }
}

/// The KDF shared info: keyType || keyLength || LV(hostId) || LV(EID).
pub fn shared_info(key_type: u8, key_length: u8, host_id: &[u8], eid: &[u8]) -> Vec<u8> {
    let mut si = vec![key_type, key_length];
    si.extend(tlv::len_bytes(host_id.len()));
    si.extend_from_slice(host_id);
    si.extend(tlv::len_bytes(eid.len()));
    si.extend_from_slice(eid);
    si
}

/// Derive initial MAC chaining value, S-ENC and S-MAC from the ECKA shared secret.
pub fn derive_session_keys(shared_secret: &[u8], key_type: u8, key_length: u8, host_id: &[u8], eid: &[u8]) -> SessionKeys {
    let si = shared_info(key_type, key_length, host_id, eid);
    let mut out = x963_kdf_sha256(shared_secret, &si, 48);
    let mut k = SessionKeys { initial_mcv: [0; 16], s_enc: [0; 16], s_mac: [0; 16] };
    k.initial_mcv.copy_from_slice(&out[0..16]);
    k.s_enc.copy_from_slice(&out[16..32]);
    k.s_mac.copy_from_slice(&out[32..48]);
    out.zeroize();
    k
}
