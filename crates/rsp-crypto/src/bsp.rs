//! BSP (BPP Security Protocol, formerly SCP03t) segment protection:
//! AES-CBC-128 encryption with a per-block ICV and AES-CMAC with chaining.
//! Byte-for-byte the algorithm of pySim `pySim/esim/bsp.py`.

use crate::kdf::SessionKeys;
use aes::cipher::{block_padding::NoPadding, BlockEncrypt, BlockEncryptMut, KeyInit, KeyIvInit};
use cmac::Mac;
use rsp_asn1::tlv;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// SGP.22 §2.5.3: segments of at most 1020 bytes (incl. tag, length, MAC).
pub const MAX_SEGMENT_SIZE: usize = 1020;
const L_MAC: usize = 8;

/// Payload size per segment as computed by pySim:
/// `MAX_SEGMENT_SIZE - TAG_LEN - len(encode_len(MAX_SEGMENT_SIZE)) - l_mac` = 1008.
pub const MAX_PAYLOAD_SIZE: usize = MAX_SEGMENT_SIZE - 1 - 3 - L_MAC;

/// One BSP instance: initialised with key material, then used for any number
/// of encrypt/MAC operations which advance the block counter and MAC chain.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct BspInstance {
    s_enc: [u8; 16],
    s_mac: [u8; 16],
    mac_chain: [u8; 16],
    block_nr: u64,
}

impl BspInstance {
    pub fn new(s_enc: &[u8; 16], s_mac: &[u8; 16], initial_mcv: &[u8; 16]) -> Self {
        BspInstance { s_enc: *s_enc, s_mac: *s_mac, mac_chain: *initial_mcv, block_nr: 1 }
    }

    pub fn from_keys(k: &SessionKeys) -> Self {
        Self::new(&k.s_enc, &k.s_mac, &k.initial_mcv)
    }

    /// The ICV for the current block: AES(S-ENC, block counter as 16-byte BE).
    fn next_icv(&mut self) -> [u8; 16] {
        let cipher = aes::Aes128::new((&self.s_enc).into());
        let mut block = [0u8; 16];
        block[8..].copy_from_slice(&self.block_nr.to_be_bytes());
        let mut b = aes::Block::from(block);
        cipher.encrypt_block(&mut b);
        self.block_nr += 1;
        b.into()
    }

    /// Pad (80 00..) and AES-CBC encrypt with the next ICV.
    fn encrypt(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut buf = Zeroizing::new(plaintext.to_vec());
        buf.push(0x80);
        while !buf.len().is_multiple_of(16) {
            buf.push(0x00);
        }
        let icv = self.next_icv();
        let enc = cbc::Encryptor::<aes::Aes128>::new((&self.s_enc).into(), (&icv).into());
        let n = buf.len();
        enc.encrypt_padded_mut::<NoPadding>(&mut buf, n).expect("block aligned");
        buf.to_vec()
    }

    /// C-MAC over (MAC chain || tag || final length || data); returns the full TLV.
    fn auth(&mut self, tag: u8, data: &[u8]) -> Vec<u8> {
        let lcc = data.len() + L_MAC;
        let mut tag_and_len = vec![tag];
        tag_and_len.extend(tlv::len_bytes(lcc));
        let mut mac = <cmac::Cmac<aes::Aes128> as Mac>::new_from_slice(&self.s_mac).expect("key len");
        mac.update(&self.mac_chain);
        mac.update(&tag_and_len);
        mac.update(data);
        let full: [u8; 16] = mac.finalize().into_bytes().into();
        self.mac_chain = full;
        let mut out = tag_and_len;
        out.extend_from_slice(data);
        out.extend_from_slice(&full[..L_MAC]);
        out
    }

    /// Encrypt and MAC a single segment.
    pub fn encrypt_and_mac_one(&mut self, tag: u8, plaintext: &[u8]) -> Vec<u8> {
        assert!(plaintext.len() <= MAX_PAYLOAD_SIZE);
        let ct = self.encrypt(plaintext);
        self.auth(tag, &ct)
    }

    /// MAC a single segment (no encryption); still advances the block counter.
    pub fn mac_only_one(&mut self, tag: u8, plaintext: &[u8]) -> Vec<u8> {
        assert!(plaintext.len() <= MAX_PAYLOAD_SIZE);
        let r = self.auth(tag, plaintext);
        self.block_nr += 1;
        r
    }

    /// Split into payload-sized chunks exactly like pySim: a chunk of exactly
    /// MAX_PAYLOAD_SIZE is taken whole, remainders below it form the last one.
    fn chunks(data: &[u8]) -> Vec<&[u8]> {
        let mut out = Vec::new();
        let mut rest = data;
        while !rest.is_empty() {
            let n = rest.len().min(MAX_PAYLOAD_SIZE);
            out.push(&rest[..n]);
            rest = &rest[n..];
        }
        out
    }

    pub fn encrypt_and_mac(&mut self, tag: u8, plaintext: &[u8]) -> Vec<Vec<u8>> {
        Self::chunks(plaintext).into_iter().map(|c| self.encrypt_and_mac_one(tag, c)).collect()
    }

    pub fn mac_only(&mut self, tag: u8, plaintext: &[u8]) -> Vec<Vec<u8>> {
        Self::chunks(plaintext).into_iter().map(|c| self.mac_only_one(tag, c)).collect()
    }

    // ---- receiving side (used by the test eUICC) ----

    fn verify_mac(&mut self, segment: &[u8]) -> Result<Vec<u8>, crate::Error> {
        if segment.len() < L_MAC + 2 {
            return Err(crate::Error::Invalid("segment too short"));
        }
        let (stripped, mac_rx) = segment.split_at(segment.len() - L_MAC);
        let mut mac = <cmac::Cmac<aes::Aes128> as Mac>::new_from_slice(&self.s_mac).expect("key len");
        mac.update(&self.mac_chain);
        mac.update(stripped);
        let full: [u8; 16] = mac.finalize().into_bytes().into();
        if !crate::ct_eq(&full[..L_MAC], mac_rx) {
            return Err(crate::Error::BadSignature("BSP C-MAC mismatch"));
        }
        self.mac_chain = full;
        // stripped = tag || len || payload(without mac); length field includes the MAC
        let t = tlv::parse_exact(segment).map_err(|_| crate::Error::Invalid("segment TLV"))?;
        if t.value.len() < L_MAC {
            return Err(crate::Error::Invalid("segment shorter than its MAC"));
        }
        Ok(t.value[..t.value.len() - L_MAC].to_vec())
    }

    /// Verify MAC and decrypt one segment, returning the plaintext.
    pub fn demac_and_decrypt_one(&mut self, segment: &[u8]) -> Result<Vec<u8>, crate::Error> {
        use aes::cipher::BlockDecryptMut;
        let ct = self.verify_mac(segment)?;
        if ct.is_empty() || ct.len() % 16 != 0 {
            return Err(crate::Error::Invalid("ciphertext not block aligned"));
        }
        let icv = self.next_icv();
        let dec = cbc::Decryptor::<aes::Aes128>::new((&self.s_enc).into(), (&icv).into());
        let mut buf = ct;
        let pt = dec
            .decrypt_padded_mut::<NoPadding>(&mut buf)
            .map_err(|_| crate::Error::Invalid("decrypt"))?
            .to_vec();
        // remove 80 00.. padding
        let end = pt.iter().rposition(|b| *b != 0).ok_or(crate::Error::Invalid("padding"))?;
        if pt[end] != 0x80 {
            return Err(crate::Error::Invalid("padding"));
        }
        Ok(pt[..end].to_vec())
    }

    /// Verify MAC of a MAC-only segment.
    pub fn demac_only_one(&mut self, segment: &[u8]) -> Result<Vec<u8>, crate::Error> {
        let v = self.verify_mac(segment)?;
        self.block_nr += 1;
        Ok(v)
    }

    /// Current keys (for the PPK path: the PPP keys are transmitted in ReplaceSessionKeys).
    pub fn s_enc(&self) -> &[u8; 16] {
        &self.s_enc
    }
    pub fn s_mac(&self) -> &[u8; 16] {
        &self.s_mac
    }
    pub fn mac_chain(&self) -> &[u8; 16] {
        &self.mac_chain
    }
}
