//! ICCID / EID conversions.
//!
//! Two codings are in use:
//! * SGP.22 ASN.1 (`Iccid`, tag `5A`, in StoreMetadata, ProfileInfo and
//!   notifications) codes the ICCID like EF.ICCID: BCD with swapped nibbles,
//!   padded with `F` ([`iccid_from_bcd`] / [`iccid_to_bcd`]).
//! * The SAIP ProfileHeader (`iccid` in the UPP) holds plain BCD in printed
//!   digit order, padded with `F` (pySim: `h2b(rpad(iccid, 20))`)
//!   ([`iccid_from_plain_bcd`] / [`iccid_to_plain_bcd`]).
//!
//! osmo-smdpp converts the header form to the ASN.1 form with
//! `h2b(swap_nibbles(b2h(header_iccid)))`.  Humans and the database use the
//! printed digit string.

use crate::Error;

/// Decode a swapped-nibble BCD ICCID to the printed digit string
/// (trailing `F` filler removed).
pub fn iccid_from_bcd(bcd: &[u8]) -> Result<String, Error> {
    let mut s = String::with_capacity(bcd.len() * 2);
    let mut ended = false;
    for b in bcd {
        for nib in [b & 0x0F, b >> 4] {
            match nib {
                // `F` only as trailing filler
                0..=9 if !ended => s.push((b'0' + nib) as char),
                0xF => ended = true,
                _ => return Err(Error::InvalidValue("ICCID contains a non-decimal digit or misplaced filler")),
            }
        }
    }
    if s.is_empty() {
        return Err(Error::InvalidValue("empty ICCID"));
    }
    Ok(s)
}

/// Encode a printed ICCID (up to 20 digits) into 10 bytes swapped-nibble BCD.
pub fn iccid_to_bcd(iccid: &str) -> Result<[u8; 10], Error> {
    if iccid.is_empty() || iccid.len() > 20 || !iccid.bytes().all(|c| c.is_ascii_digit()) {
        return Err(Error::InvalidValue("ICCID must be 1..20 decimal digits"));
    }
    let mut out = [0xFFu8; 10];
    for (i, c) in iccid.bytes().enumerate() {
        let d = c - b'0';
        let byte = &mut out[i / 2];
        if i % 2 == 0 {
            *byte = (*byte & 0xF0) | d;
        } else {
            *byte = (*byte & 0x0F) | (d << 4);
        }
    }
    Ok(out)
}

/// Decode plain (not swapped) BCD as used in the SAIP header; trailing `F` removed.
pub fn iccid_from_plain_bcd(bcd: &[u8]) -> Result<String, Error> {
    let mut s = String::with_capacity(bcd.len() * 2);
    let mut ended = false;
    for b in bcd {
        for nib in [b >> 4, b & 0x0F] {
            match nib {
                0..=9 if !ended => s.push((b'0' + nib) as char),
                0xF => ended = true,
                _ => return Err(Error::InvalidValue("ICCID contains a non-decimal digit")),
            }
        }
    }
    if s.is_empty() {
        return Err(Error::InvalidValue("empty ICCID"));
    }
    Ok(s)
}

/// Encode a printed ICCID as 10 bytes of plain BCD, padded with `F`.
pub fn iccid_to_plain_bcd(iccid: &str) -> Result<[u8; 10], Error> {
    let swapped = iccid_to_bcd(iccid)?;
    Ok(swapped.map(|b| b.rotate_left(4)))
}

/// Validate a printed ICCID as stored in the database (19 or 20 digits).
pub fn is_valid_iccid(iccid: &str) -> bool {
    (19..=20).contains(&iccid.len()) && iccid.bytes().all(|c| c.is_ascii_digit())
}

/// Validate an EID (32 hex digits).
pub fn is_valid_eid(eid: &str) -> bool {
    eid.len() == 32 && eid.bytes().all(|c| c.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let iccid = "8949449999999990023";
        let bcd = iccid_to_bcd(iccid).unwrap();
        assert_eq!(hex::encode_upper(bcd), "989444999999990920F3");
        assert_eq!(iccid_from_bcd(&bcd).unwrap(), iccid);
        let iccid20 = "89001012345678901234";
        assert_eq!(iccid_from_bcd(&iccid_to_bcd(iccid20).unwrap()).unwrap(), iccid20);
        assert!(iccid_from_bcd(&[0xAB]).is_err());
        // filler in the middle must not alias another ICCID
        assert!(iccid_from_bcd(&hex::decode("0F98").unwrap()).is_err());
        assert_eq!(iccid_from_bcd(&hex::decode("98F0").unwrap()).unwrap(), "890");
    }

    #[test]
    fn plain_bcd_like_pysim_upp_headers() {
        // from pySim smdpp-data/upp/TS48V1-A-UNIQUE.der and TS48v1_A.der
        assert_eq!(iccid_from_plain_bcd(&hex::decode("8949449999999990023f").unwrap()).unwrap(), "8949449999999990023");
        assert_eq!(iccid_from_plain_bcd(&hex::decode("89000123456789012341").unwrap()).unwrap(), "89000123456789012341");
        assert_eq!(hex::encode(iccid_to_plain_bcd("8949449999999990023").unwrap()), "8949449999999990023f");
        // osmo-smdpp: metadata ICCID = swap_nibbles(header ICCID)
        assert_eq!(hex::encode(iccid_to_bcd("8949449999999990023").unwrap()), "989444999999990920f3");
        assert!(iccid_from_plain_bcd(&hex::decode("89F9").unwrap()).is_err());
    }
}
