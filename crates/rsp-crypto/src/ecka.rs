//! Ephemeral ECKA (ECDH on NIST P-256) for the BSP key agreement.

use crate::Error;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use zeroize::Zeroizing;

/// One-time key pair otSK/otPK.DP.ECKA.  The secret is zeroized on drop
/// (p256's `SecretKey` zeroizes itself).
pub struct EphemeralKey {
    secret: p256::SecretKey,
}

impl EphemeralKey {
    pub fn generate() -> Self {
        EphemeralKey { secret: p256::SecretKey::random(&mut rand_core::OsRng) }
    }

    /// Restore from the 32-byte scalar (e.g. kept in the session DB).
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let secret = p256::SecretKey::from_slice(b).map_err(|e| Error::InvalidKey(e.to_string()))?;
        Ok(EphemeralKey { secret })
    }

    /// The 32-byte private scalar.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.secret.to_bytes().to_vec())
    }

    /// Uncompressed public point (65 bytes, `04 || X || Y`).
    pub fn public_point(&self) -> Vec<u8> {
        self.secret.public_key().to_encoded_point(false).as_bytes().to_vec()
    }

    /// ECDH with the peer's uncompressed point; returns the shared X coordinate.
    pub fn agree(&self, peer_point: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let peer = p256::PublicKey::from_sec1_bytes(peer_point)
            .map_err(|_| Error::InvalidKey("otPK.EUICC.ECKA is not a valid P-256 point".into()))?;
        let shared = p256::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), peer.as_affine());
        Ok(Zeroizing::new(shared.raw_secret_bytes().to_vec()))
    }
}
