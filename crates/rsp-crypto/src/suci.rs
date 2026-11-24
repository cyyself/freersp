//! SUCI home network public keys (3GPP TS 33.501 Annex C.3.4): read from a
//! PEM public key (SubjectPublicKeyInfo, as `openssl pkey -pubout` writes
//! it) or from hex, checked, and encoded as profiles store them (TS 31.102
//! §4.4.11.8): 32 bytes for Profile A (X25519), a compressed point for
//! Profile B (P-256).  Only public keys: the private key stays with the 5G
//! core, and one given here is refused.

use crate::Error;
use der::Decode;
use rsp_asn1::build::{SUCI_PROFILE_A, SUCI_PROFILE_B};
use x509_cert::spki::SubjectPublicKeyInfoRef;

const OID_X25519: &str = "1.3.101.110";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_P256: &str = "1.2.840.10045.3.1.7";

fn bad(m: impl Into<String>) -> Error {
    Error::InvalidKey(m.into())
}

/// A home network public key, from a PEM public key or hex: (protection
/// scheme, the key as profiles store it).  The scheme follows from the key:
/// X25519 is Profile A, P-256 Profile B.
pub fn home_network_key(input: &str) -> Result<(u8, Vec<u8>), Error> {
    let t = input.trim();
    if t.contains("-----BEGIN") {
        if t.contains("PRIVATE KEY-----") {
            return Err(bad("this is a private key: give its public key (openssl pkey -in KEY -pubout); the private key stays with the 5G core"));
        }
        let blocks = crate::keys::pem_blocks(t.as_bytes(), "PUBLIC KEY");
        let [der] = blocks.as_slice() else {
            return Err(bad("expected one PEM \"PUBLIC KEY\" block"));
        };
        return from_spki(der);
    }
    let digits: String = t.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    let key = hex::decode(&digits).map_err(|_| bad("the home network public key must be a PEM public key or hex"))?;
    match key.len() {
        32 => checked(SUCI_PROFILE_A, &key),
        33 | 65 => checked(SUCI_PROFILE_B, &key),
        n => Err(bad(format!("a home network public key has 32 bytes (Profile A, X25519) or 33 or 65 bytes (Profile B, P-256), not {n}"))),
    }
}

fn from_spki(der: &[u8]) -> Result<(u8, Vec<u8>), Error> {
    let spki = SubjectPublicKeyInfoRef::from_der(der).map_err(|_| bad("not a DER SubjectPublicKeyInfo"))?;
    let key = spki.subject_public_key.as_bytes().ok_or_else(|| bad("the public key is not a whole number of bytes"))?;
    match spki.algorithm.oid.to_string().as_str() {
        OID_X25519 if spki.algorithm.parameters.is_none() => checked(SUCI_PROFILE_A, key),
        OID_EC_PUBLIC_KEY => {
            let curve = spki.algorithm.parameters.and_then(|p| p.decode_as::<der::asn1::ObjectIdentifier>().ok()).map(|o| o.to_string());
            if curve.as_deref() != Some(OID_P256) {
                return Err(bad("an EC public key for SUCI must be on P-256 (Profile B)"));
            }
            checked(SUCI_PROFILE_B, key)
        }
        _ => Err(bad("a SUCI home network key is X25519 (Profile A) or P-256 (Profile B)")),
    }
}

/// X25519 public keys of small order, and their non-canonical encodings
/// (as libsodium refuses them), compared with the top bit cleared.
const X25519_LOW_ORDER: [&str; 7] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

/// Check a key for its scheme and encode it as profiles store it.
pub fn checked(scheme: u8, key: &[u8]) -> Result<(u8, Vec<u8>), Error> {
    match scheme {
        SUCI_PROFILE_A => {
            if key.len() != 32 {
                return Err(bad("a Profile A (X25519) key has 32 bytes"));
            }
            let mut k = key.to_vec();
            k[31] &= 0x7F;
            if X25519_LOW_ORDER.iter().any(|l| hex::decode(l).map(|l| l == k).unwrap_or(false)) {
                return Err(bad("not a usable X25519 public key"));
            }
            Ok((scheme, key.to_vec()))
        }
        SUCI_PROFILE_B => {
            let p = p256::PublicKey::from_sec1_bytes(key).map_err(|_| bad("not a point on P-256"))?;
            Ok((scheme, p256::elliptic_curve::sec1::ToEncodedPoint::to_encoded_point(&p, true).as_bytes().to_vec()))
        }
        _ => Err(Error::Unsupported("SUCI protection scheme".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::pkcs8::EncodePublicKey;

    const RFC7748_ALICE: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";

    fn x25519_pem(key: &[u8]) -> String {
        crate::keys::pem_encode("PUBLIC KEY", &[&hex::decode("302a300506032b656e032100").unwrap()[..], key].concat())
    }

    #[test]
    fn profile_a_keys() {
        let k = hex::decode(RFC7748_ALICE).unwrap();
        assert_eq!(home_network_key(&x25519_pem(&k)).unwrap(), (SUCI_PROFILE_A, k.clone()));
        assert_eq!(home_network_key(RFC7748_ALICE).unwrap(), (SUCI_PROFILE_A, k.clone()));
        let colons = k.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
        assert_eq!(home_network_key(&colons).unwrap(), (SUCI_PROFILE_A, k));
        for low in X25519_LOW_ORDER {
            assert!(home_network_key(low).is_err(), "{low}");
            assert!(home_network_key(&x25519_pem(&hex::decode(low).unwrap())).is_err(), "{low}");
        }
        // the top bit is ignored by X25519: 0 with it set is still 0
        assert!(home_network_key(&format!("{}80", "00".repeat(31))).is_err());
    }

    #[test]
    fn profile_b_keys() {
        let sk = p256::SecretKey::random(&mut rand_core::OsRng);
        let pk = sk.public_key();
        let compressed = p256::elliptic_curve::sec1::ToEncodedPoint::to_encoded_point(&pk, true).as_bytes().to_vec();
        let uncompressed = p256::elliptic_curve::sec1::ToEncodedPoint::to_encoded_point(&pk, false).as_bytes().to_vec();
        let pem = pk.to_public_key_pem(Default::default()).unwrap();
        assert_eq!(home_network_key(&pem).unwrap(), (SUCI_PROFILE_B, compressed.clone()));
        assert_eq!(home_network_key(&hex::encode(&uncompressed)).unwrap(), (SUCI_PROFILE_B, compressed.clone()));
        assert_eq!(home_network_key(&hex::encode(&compressed)).unwrap(), (SUCI_PROFILE_B, compressed.clone()));
        // not on the curve
        let mut off = uncompressed.clone();
        off[64] ^= 1;
        assert!(home_network_key(&hex::encode(&off)).is_err());
        // x past the field prime
        assert!(home_network_key(&format!("02{}", "ff".repeat(32))).is_err());
    }

    #[test]
    fn other_input_is_refused() {
        // a private key, another curve, garbage, a wrong size
        let sk = p256::SecretKey::random(&mut rand_core::OsRng);
        let private = p256::pkcs8::EncodePrivateKey::to_pkcs8_pem(&sk, Default::default()).unwrap();
        assert!(home_network_key(&private).unwrap_err().to_string().contains("private key"));
        assert!(home_network_key("-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----").unwrap_err().to_string().contains("private key"));
        // Ed25519 (1.3.101.112), same shape as X25519
        let ed = crate::keys::pem_encode("PUBLIC KEY", &[&hex::decode("302a300506032b6570032100").unwrap()[..], &[7u8; 32]].concat());
        assert!(home_network_key(&ed).is_err());
        assert!(home_network_key("not a key").is_err());
        assert!(home_network_key(&"ab".repeat(31)).unwrap_err().to_string().contains("not 31"));
        assert!(home_network_key(&format!("{}\n{}", x25519_pem(&[9; 32]), x25519_pem(&[9; 32]))).is_err(), "one key only");
    }
}
