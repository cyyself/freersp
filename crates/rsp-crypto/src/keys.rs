//! Loading of keys and certificates from PEM/DER files.

use crate::Error;
use base64::Engine;
use p256::ecdsa::{signature::Signer, Signature, VerifyingKey};
use p256::pkcs8::DecodePrivateKey;
use zeroize::Zeroizing;

/// An ECDSA P-256 signing key producing SGP.22 raw r||s signatures.
#[derive(Clone)]
pub struct SigningKey {
    inner: p256::ecdsa::SigningKey,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SigningKey(..)")
    }
}

impl SigningKey {
    /// Wrap a p256 signing key.
    pub fn from_p256(inner: p256::ecdsa::SigningKey) -> Self {
        SigningKey { inner }
    }

    /// From a raw 32-byte scalar.
    pub fn from_scalar_bytes(b: &[u8]) -> Result<Self, Error> {
        let k = p256::ecdsa::SigningKey::from_slice(b).map_err(|e| Error::InvalidKey(e.to_string()))?;
        Ok(SigningKey { inner: k })
    }

    /// Generate a random key.
    pub fn random() -> Self {
        SigningKey { inner: p256::ecdsa::SigningKey::random(&mut rand_core::OsRng) }
    }

    /// Load from PEM (SEC1 `EC PRIVATE KEY` or PKCS#8 `PRIVATE KEY`; an
    /// `EC PARAMETERS` block before it, as in the SGP.26 files, is skipped)
    /// or from DER.
    pub fn from_pem_or_der(data: &[u8]) -> Result<Self, Error> {
        if let Some(der) = pem_block(data, "EC PRIVATE KEY") {
            let sk = p256::SecretKey::from_sec1_der(&der).map_err(|e| Error::InvalidKey(e.to_string()))?;
            return Ok(SigningKey { inner: sk.into() });
        }
        if let Some(der) = pem_block(data, "PRIVATE KEY") {
            let sk = p256::SecretKey::from_pkcs8_der(&der).map_err(|e| Error::InvalidKey(e.to_string()))?;
            return Ok(SigningKey { inner: sk.into() });
        }
        if let Ok(sk) = p256::SecretKey::from_sec1_der(data) {
            return Ok(SigningKey { inner: sk.into() });
        }
        if let Ok(sk) = p256::SecretKey::from_pkcs8_der(data) {
            return Ok(SigningKey { inner: sk.into() });
        }
        Err(Error::InvalidKey("not a NIST P-256 private key (SEC1/PKCS#8, PEM or DER)".into()))
    }

    pub fn from_file(path: &str) -> Result<Self, Error> {
        let data = Zeroizing::new(read_file(path)?);
        Self::from_pem_or_der(&data)
    }

    /// Sign `data` with ECDSA/SHA-256, returning raw r||s (RFC 6979 nonces).
    pub fn sign(&self, data: &[u8]) -> [u8; 64] {
        let sig: Signature = self.inner.sign(data);
        sig.to_bytes().into()
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        *self.inner.verifying_key()
    }

    /// Uncompressed public point (65 bytes).
    pub fn public_point(&self) -> Vec<u8> {
        self.inner.verifying_key().to_encoded_point(false).as_bytes().to_vec()
    }

    /// SEC1 DER encoding of the private key (for writing test PKIs).
    /// SEC1 `ECPrivateKey` with the curve OID in `parameters` (as OpenSSL
    /// writes it, and as the SGP.26 key files are), PEM-encoded.
    pub fn to_sec1_pem(&self) -> Zeroizing<String> {
        use rsp_asn1::tlv;
        let d = Zeroizing::new(self.inner.to_bytes().to_vec());
        let curve = tlv::tlv(0x06, &tlv::oid_from_string(crate::cert::oid::PRIME256V1).expect("oid"));
        let mut point = vec![0u8];
        point.extend(self.public_point());
        let der = Zeroizing::new(tlv::tlv_parts(
            0x30,
            &[&tlv::tlv(0x02, &[1]), &tlv::tlv(0x04, &d), &tlv::tlv(0xA0, &curve), &tlv::tlv(0xA1, &tlv::tlv(0x03, &point))],
        ));
        Zeroizing::new(pem_encode("EC PRIVATE KEY", &der))
    }

    pub fn inner(&self) -> &p256::ecdsa::SigningKey {
        &self.inner
    }
}

/// Read a whole file with a helpful error.
pub fn read_file(path: &str) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|e| Error::Io { path: path.to_string(), source: e })
}

/// Extract and base64-decode the first PEM block with the given label.
pub fn pem_block(data: &[u8], label: &str) -> Option<Vec<u8>> {
    pem_blocks(data, label).into_iter().next()
}

/// Extract all PEM blocks with the given label.
pub fn pem_blocks(data: &[u8], label: &str) -> Vec<Vec<u8>> {
    let Ok(text) = std::str::from_utf8(data) else {
        return Vec::new();
    };
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(b) = rest.find(&begin) {
        let after = &rest[b + begin.len()..];
        let Some(e) = after.find(&end) else { break };
        let body: String = after[..e].chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(body.as_bytes()) {
            out.push(der);
        }
        rest = &after[e + end.len()..];
    }
    out
}

/// PEM-encode DER data.
pub fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut s = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(chunk).unwrap());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

/// Load certificate DER bytes from a PEM or DER file (first certificate).
pub fn cert_der_from_bytes(data: &[u8]) -> Vec<u8> {
    pem_block(data, "CERTIFICATE").unwrap_or_else(|| data.to_vec())
}
