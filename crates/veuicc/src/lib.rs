//! Virtual SGP.22 eUICC for end-to-end testing of an SM-DP+ without hardware.
//!
//! * [`pki`] creates a private RSP test PKI (CI, EUM, eUICC, DPauth, DPpb, DPtls).
//! * [`card::Card`] implements the ISD-R ES10 functions with real crypto.
//! * [`apdu::ApduHandler`] speaks STORE DATA / GET RESPONSE and lpac's `stdio`
//!   APDU driver protocol (used by the `veuicc lpac` wrapper).
//! * [`lpa::Lpa`] is a small in-process LPA for cargo tests.

pub mod apdu;
pub mod card;
pub mod lpa;
pub mod pki;
pub use rsp_crypto::x509build as x509;

pub use card::Card;
pub use pki::Pki;

/// Create a card for `eid` issued by the PKI's EUM, trusting the PKI's CI
/// (plus any extra CI certificates).
pub fn new_card(pki: &Pki, eid: &str, extra_cis: &[Vec<u8>]) -> Card {
    let kc = pki.issue_euicc(eid);
    let mut cis = vec![pki.ci.cert.clone()];
    cis.extend(extra_cis.iter().cloned());
    Card::new(eid, &kc, &pki.eum.cert, &cis)
}
