//! Milenage helpers (3GPP TS 35.206).

use aes::cipher::{BlockEncrypt, KeyInit};
use zeroize::Zeroizing;

/// OPc = OP ⊕ E_K(OP), for a subscriber key K and an operator variant OP.
pub fn opc(k: &[u8; 16], op: &[u8; 16]) -> Zeroizing<[u8; 16]> {
    let cipher = aes::Aes128::new(k.into());
    let mut block = aes::Block::clone_from_slice(op);
    cipher.encrypt_block(&mut block);
    let mut out = Zeroizing::new([0u8; 16]);
    for i in 0..16 {
        out[i] = block[i] ^ op[i];
    }
    block.fill(0);
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn ts_35_208_test_sets() {
        // TS 35.208 §4.3, test sets 1 and 2
        for (k, op, opc) in [
            ("465b5ce8b199b49faa5f0a2ee238a6bc", "cdc202d5123e20f62b6d676ac72cb318", "cd63cb71954a9f4e48a5994e37a02baf"),
            ("0396eb317b6d1c36f19c1c84cd6ffd16", "ff53bade17df5d4e793073ce9d7579fa", "53c15671c60a4b731c55b4a441c0bde2"),
        ] {
            let k: [u8; 16] = hex::decode(k).unwrap().try_into().unwrap();
            let op: [u8; 16] = hex::decode(op).unwrap().try_into().unwrap();
            assert_eq!(hex::encode(*super::opc(&k, &op)), opc);
        }
    }
}
