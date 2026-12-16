//! Minimal SAIP (TCA eUICC Profile Package) handling at the TLV level.
//!
//! An Unprotected Profile Package (UPP) is a sequence of DER-encoded
//! `ProfileElement` values (a CHOICE, automatically tagged).  The first one is
//! the `header` (`[0]`, tag `A0`), whose fourth field `iccid` (`[3]`, tag `83`)
//! holds the ICCID as plain BCD in printed order (not nibble-swapped, unlike
//! the SGP.22 `Iccid`).  We don't model the other PEs.

use crate::bcd::iccid_from_plain_bcd;
use crate::tlv::{self, Tlv};
use crate::Error;

/// Tag of the ProfileHeader PE.
pub const PE_HEADER: u32 = 0xA0;
/// Tag of the End PE (`end`, alternative 10 of the CHOICE).
pub const PE_END: u32 = 0xAA;

/// Split a UPP into its top-level PE TLVs (borrowing their raw encoding):
/// at most [`MAX_PES`] (refused beyond, before collecting more).
pub fn split_pes(upp: &[u8]) -> Result<Vec<Tlv<'_>>, Error> {
    if upp.is_empty() {
        return Err(Error::InvalidUpp("empty"));
    }
    let mut pes = Vec::new();
    for p in tlv::Children::new(upp) {
        let p = p?;
        if !p.is_constructed() {
            return Err(Error::InvalidUpp("top-level element is not a constructed ProfileElement"));
        }
        if pes.len() == MAX_PES {
            return Err(Error::InvalidUpp("too many profile elements"));
        }
        pes.push(p);
    }
    Ok(pes)
}

/// The first top-level PE of a UPP, the whole of which is checked as
/// [`split_pes`] does, without collecting it.
fn first_pe(upp: &[u8]) -> Result<Tlv<'_>, Error> {
    if upp.is_empty() {
        return Err(Error::InvalidUpp("empty"));
    }
    let mut first = None;
    for (n, p) in tlv::Children::new(upp).enumerate() {
        let p = p?;
        if !p.is_constructed() {
            return Err(Error::InvalidUpp("top-level element is not a constructed ProfileElement"));
        }
        if n == MAX_PES {
            return Err(Error::InvalidUpp("too many profile elements"));
        }
        first.get_or_insert(p);
    }
    first.ok_or(Error::InvalidUpp("empty"))
}

/// Information taken from the ProfileHeader PE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UppHeader {
    pub major_version: Option<i64>,
    pub minor_version: Option<i64>,
    pub profile_type: Option<String>,
    /// Printed ICCID (not nibble-swapped).
    pub iccid: String,
}

/// Parse the header PE and return its information.
pub fn parse_header(upp: &[u8]) -> Result<UppHeader, Error> {
    let header = &first_pe(upp)?;
    if header.tag != PE_HEADER {
        return Err(Error::InvalidUpp("first ProfileElement is not the header"));
    }
    let mut major = None;
    let mut minor = None;
    let mut ptype = None;
    let mut iccid = None;
    let mut seen = std::collections::HashSet::new();
    for f in header.children() {
        let f = f?;
        // (each field once, and the primitive ones primitive: the eUICC reads
        // the same ICCID as this)
        if !seen.insert(f.tag) {
            return Err(Error::InvalidUpp("header field twice"));
        }
        if (0xA0..=0xA3).contains(&f.tag) {
            return Err(Error::InvalidUpp("header field constructed"));
        }
        match f.tag {
            0x80 => major = Some(tlv::decode_int(f.value)?),
            0x81 => minor = Some(tlv::decode_int(f.value)?),
            0x82 => ptype = Some(tlv::decode_utf8(f.value)?),
            0x83 => {
                if f.value.len() != 10 {
                    return Err(Error::InvalidUpp("header ICCID is not 10 bytes"));
                }
                iccid = Some(iccid_from_plain_bcd(f.value)?)
            }
            _ => {}
        }
    }
    let iccid = iccid.ok_or(Error::InvalidUpp("header has no ICCID"))?;
    Ok(UppHeader { major_version: major, minor_version: minor, profile_type: ptype, iccid })
}

/// Tag of the genericFileManagement PE (`[1]`).
pub const PE_GFM: u32 = 0xA1;
/// Tag of the application PE (`[8]`, Java Card applet load/install).
pub const PE_APPLICATION: u32 = 0xA8;
/// Tag of the USIM PE (`[19]`).
pub const PE_USIM: u32 = 0xB3;
/// Tag of the optional USIM files PE (`[20]`).
pub const PE_OPT_USIM: u32 = 0xB4;
/// Tag of the ISIM PE (`[21]`) (its EF.IST is file 6F07 of the ISIM ADF).
pub const PE_ISIM: u32 = 0xB5;
/// Tag of the CSIM PE (`[25]`): CDMA identities IMSI_M and IMSI_T.
pub const PE_CSIM: u32 = 0xB9;
pub const PE_OPT_ISIM: u32 = 0xB6;
pub const PE_OPT_CSIM: u32 = 0xBA;
/// Most ProfileElements accepted in one UPP.
pub const MAX_PES: usize = 2000;
/// File identifier of EF.IMSI.
const FID_IMSI: [u8; 2] = [0x6F, 0x07];
/// RID + PIX prefix of the 3GPP USIM application (an AID starting with it is a USIM).
const USIM_AID_PREFIX: [u8; 7] = [0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02];
/// RID + PIX prefix of the 3GPP2 CSIM application.
const CSIM_AID_PREFIX: [u8; 7] = [0xA0, 0x00, 0x00, 0x03, 0x43, 0x10, 0x02];
/// Files holding subscriber identities: EF.IMSI (USIM), EF.IMSI_M and
/// EF.IMSI_T (CSIM).  They may only be created by their own template element
/// and never be written through another path.
const IDENTITY_FIDS: [[u8; 2]; 3] = [[0x6F, 0x07], [0x6F, 0x22], [0x6F, 0x23]];

fn is_identity_fid(v: &[u8]) -> bool {
    IDENTITY_FIDS.iter().any(|f| v == f)
}

/// What a platform needs to know about a UPP before accepting it from a
/// tenant: its subscriber identities and whether it carries applets.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UppSummary {
    pub header: Option<UppHeader>,
    /// Tags of the top-level ProfileElements, in order.
    pub pe_tags: Vec<u32>,
    /// IMSIs from EF.IMSI of the USIM PE(s).
    pub imsis: Vec<String>,
    /// CDMA IMSIs (IMSI_M, IMSI_T of the CSIM PE), as 15 digits.
    pub cdma_imsis: Vec<String>,
    /// At least one `application` PE (applet load/installation).
    pub has_applications: bool,
    /// A genericFileManagement PE selects or creates a file with the
    /// EF.IMSI identifier (6F07), i.e. may write an IMSI the summary does not show.
    pub gfm_touches_imsi: bool,
    /// A USIM PE whose EF.IMSI is not one plain, complete write (no content,
    /// several fills, an offset, or trailing bytes): the effective IMSI is not
    /// what `imsis` shows.
    pub imsi_unclear: bool,
    /// Some other file is created as, or linked to, EF.IMSI (file ID or link
    /// path 6F07 outside the USIM's own ef-imsi).
    pub imsi_aliased: bool,
    /// ProfileElement kinds this summary does not understand (nonStandard,
    /// rfu, IoT, ...): they may carry anything.
    pub unknown_pes: Vec<u32>,
    /// One header, first; one end, last (an eUICC stops at the first end).
    pub well_formed: bool,
    /// The last PE is the `end` PE.
    pub has_end: bool,
}

/// Decode EF.IMSI (3GPP TS 31.102 §4.2.2): length byte, then BCD digits
/// with the parity nibble first.
pub fn decode_ef_imsi(ef: &[u8]) -> Option<String> {
    let (&len, rest) = ef.split_first()?;
    let len = len as usize;
    if !(1..=8).contains(&len) || rest.len() < len {
        return None;
    }
    let b = &rest[..len];
    // identity type 1 (IMSI) in the low 3 bits, parity in bit 4
    if b[0] & 0x07 != 0x01 {
        return None;
    }
    let mut nibbles = vec![b[0] >> 4];
    for x in &b[1..] {
        nibbles.push(x & 0x0F);
        nibbles.push(x >> 4);
    }
    // even number of digits: the last nibble must be the 0xF filler
    if b[0] & 0x08 == 0 && nibbles.pop() != Some(0x0F) {
        return None;
    }
    if !(6..=15).contains(&nibbles.len()) || nibbles.iter().any(|n| *n > 9) {
        return None;
    }
    Some(nibbles.iter().map(|n| char::from(b'0' + n)).collect())
}

/// CDMA "MIN" digit groups (3GPP2 C.S0005 2.3.1): three digits D1D2D3 are
/// sent as 100·D1 + 10·D2 + D3 − 111 with the digit 0 counted as 10.
fn min_digits(v: u32, n: usize) -> Option<String> {
    let mut v = v + if n == 3 { 111 } else { 11 };
    let mut d = vec![0u32; n];
    for i in (0..n).rev() {
        let mut x = v % 10;
        if x == 0 {
            x = 10;
        }
        d[i] = x;
        v = (v - x) / 10;
    }
    if v != 0 {
        return None;
    }
    Some(d.iter().map(|x| char::from(b'0' + (*x % 10) as u8)).collect())
}

/// Decode EF.IMSI_M / EF.IMSI_T of a CSIM (3GPP2 C.S0065: class, IMSI_S2
/// (10 bits), IMSI_S1 (24 bits), IMSI_11_12 (7 bits), programmed/addr_num,
/// MCC (10 bits); little-endian) into MCC + 11_12 + S2 + S1 (15 digits).
pub fn decode_ef_imsi_m(ef: &[u8]) -> Option<String> {
    // class 0 (15-digit IMSI) only: a class 1 IMSI is formed differently
    // (ADDR_NUM digits, IMSI_11_12 partly ignored)
    if ef.len() != 10 || ef[0] != 0 {
        return None;
    }
    let s2 = u32::from(ef[1]) | (u32::from(ef[2] & 0x03) << 8);
    let s1 = u32::from(ef[3]) | (u32::from(ef[4]) << 8) | (u32::from(ef[5]) << 16);
    let n1112 = u32::from(ef[6] & 0x7F);
    let mcc = u32::from(ef[8]) | (u32::from(ef[9] & 0x03) << 8);
    let thousands = (s1 >> 10) & 0x0F;
    if !(1..=10).contains(&thousands) {
        return None;
    }
    Some(format!(
        "{}{}{}{}{}{}",
        min_digits(mcc, 3)?,
        min_digits(n1112, 2)?,
        min_digits(s2, 3)?,
        min_digits(s1 >> 14, 3)?,
        thousands % 10,
        min_digits(s1 & 0x3FF, 3)?
    ))
}

/// Encode an IMSI as EF.IMSI content (inverse of [`decode_ef_imsi`]).
pub fn encode_ef_imsi(imsi: &str) -> Option<Vec<u8>> {
    let d: Vec<u8> = imsi.bytes().map(|c| c.wrapping_sub(b'0')).collect();
    if !(6..=15).contains(&d.len()) || d.iter().any(|x| *x > 9) {
        return None;
    }
    let odd = d.len() % 2 == 1;
    let mut nib = vec![if odd { 0x9 } else { 0x1 }];
    nib.extend_from_slice(&d);
    if nib.len() % 2 == 1 {
        nib.push(0xF);
    }
    let body: Vec<u8> = nib.chunks(2).map(|p| p[0] | (p[1] << 4)).collect();
    let mut out = vec![body.len() as u8];
    out.extend(body);
    Some(out)
}

/// The content of a SAIP `File` (SEQUENCE OF CHOICE { doNotCreate [0],
/// fileDescriptor [1], fillFileOffset [2], fillFileContent [3] }) when it is
/// written by exactly one fillFileContent at offset 0; `None` otherwise.
fn single_fill(file: &Tlv<'_>) -> Result<Option<Vec<u8>>, Error> {
    let mut fills = Vec::new();
    for e in file.children() {
        let e = e?;
        match e.tag {
            0x82 => return Ok(None),
            0x83 => fills.push(e.value.to_vec()),
            _ => {}
        }
    }
    Ok(if fills.len() == 1 { fills.pop() } else { None })
}

/// Whether an FCP (`62`) declares file identifier 6F07.
fn fcp_is_imsi(fcp: &Tlv<'_>) -> Result<bool, Error> {
    for e in fcp.children() {
        let e = e?;
        if e.tag == 0x83 && is_identity_fid(e.value) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// ProfileElement kinds whose content is understood well enough to accept from
/// an untrusted uploader: header, genericFileManagement, PIN/PUK codes,
/// akaParameter, cdmaParameter, securityDomain, rfm, application, end, and the
/// file system templates mf .. df-saip (`B0`..`BD`).
fn known_pe(tag: u32) -> bool {
    matches!(tag, 0xA0..=0xA8 | 0xAA | 0xB0..=0xBD)
}

/// Whether a (constructed) element of the USIM application declares a file
/// with the identifier 6F07 (EF.IMSI there; other ADFs use 6F07 for other
/// files, e.g. EF.IST of the ISIM): a file ID (`83`) in a file descriptor
/// (`A1` in a File), not file content (`83` in the File itself).
fn declares_imsi_file(t: &Tlv<'_>, depth: usize) -> Result<bool, Error> {
    declares_identity_fid(t, depth, false)
}

fn declares_identity_fid(t: &Tlv<'_>, depth: usize, in_descriptor: bool) -> Result<bool, Error> {
    if depth > 16 {
        return Err(Error::InvalidUpp("profile element nested too deeply"));
    }
    for c in t.children() {
        let c = c?;
        if c.is_constructed() {
            if declares_identity_fid(&c, depth + 1, c.tag == 0xA1)? {
                return Ok(true);
            }
        } else if in_descriptor && c.tag == 0x83 && is_identity_fid(c.value) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a genericFileManagement PE selects or creates an identity file.
fn gfm_touches_imsi(pe: &Tlv<'_>) -> Result<bool, Error> {
    for part in pe.children() {
        let part = part?;
        // fileManagementCMD [1] SEQUENCE OF FileManagement
        if part.tag != 0xA1 {
            continue;
        }
        for fm in part.children() {
            let fm = fm?;
            for op in fm.children() {
                let op = op?;
                match op.tag {
                    // filePath: a path ending in 6F07 (6F22, 6F23) selects an identity file
                    0x80 if op.value.len() >= 2 && is_identity_fid(&op.value[op.value.len() - 2..]) => return Ok(true),
                    0x62 if fcp_is_imsi(&op)? => return Ok(true),
                    _ => {}
                }
            }
        }
    }
    Ok(false)
}

/// Values of every primitive element with `tag` inside `t`.
fn values<'a>(t: &Tlv<'a>, tag: u32, depth: usize, out: &mut Vec<&'a [u8]>) -> Result<(), Error> {
    if depth > 16 {
        return Err(Error::InvalidUpp("profile element nested too deeply"));
    }
    for c in t.children() {
        let c = c?;
        if c.is_constructed() {
            values(&c, tag, depth + 1, out)?;
        } else if c.tag == tag {
            out.push(c.value);
        }
    }
    Ok(())
}

/// The file ID of an application's ADF (`A2` → descriptor `A1` → `83`);
/// `Err(())`-like `None` in the second value when the ADF element is not one
/// descriptor with one 2-byte file ID (its identity would be unclear).
fn adf_fid(pe: &Tlv<'_>) -> Result<(Option<[u8; 2]>, bool), Error> {
    for f in pe.children() {
        let f = f?;
        if f.tag != 0xA2 {
            continue;
        }
        let parts: Vec<Tlv<'_>> = f.children().collect::<Result<_, _>>()?;
        if parts.len() != 1 || parts[0].tag != 0xA1 {
            return Ok((None, false));
        }
        let ids: Vec<Tlv<'_>> = parts[0].children().collect::<Result<Vec<_>, _>>()?.into_iter().filter(|c| c.tag == 0x83).collect();
        return Ok(match ids.as_slice() {
            [one] if one.value.len() == 2 && one.value[0] == 0x7F && one.value != [0x7F, 0xFF] => (Some([one.value[0], one.value[1]]), true),
            _ => (None, false),
        });
    }
    Ok((None, true))
}

/// An SFI declaration (`88`): `Some(sfi)` for a canonical one (bits 8..4,
/// low bits 0), `Some(0)` for "no SFI" (empty), `None` for a malformed one.
fn sfi_of(v: &[u8]) -> Option<u8> {
    match v {
        [] => Some(0),
        [b] if b & 0x07 == 0 && (1..=30).contains(&(b >> 3)) => Some(b >> 3),
        _ => None,
    }
}

/// An FCP (`A1` in a File, `62` in genericFileManagement) in the shape
/// the checks understand: primitive elements, each tag once, except the
/// proprietary information `A5` (itself made of unique primitive elements).
/// BER-constructed encodings of primitive values are refused.
fn fcp_shape_ok(fcp: &Tlv<'_>) -> Result<bool, Error> {
    // (sets: many distinct multi-byte tags cost no quadratic time)
    let mut seen = std::collections::HashSet::new();
    for e in fcp.children() {
        let e = e?;
        if !seen.insert(e.tag) {
            return Ok(false);
        }
        if e.is_constructed() {
            if e.tag != 0xA5 {
                return Ok(false);
            }
            let mut inner = std::collections::HashSet::new();
            for x in e.children() {
                let x = x?;
                if x.is_constructed() || !inner.insert(x.tag) {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

/// A file element of a file system template (`File`): doNotCreate (`80`),
/// at most one descriptor (`A1`, first), offsets (`82`) and fills (`83`),
/// all in DER form.
fn file_shape_ok(f: &Tlv<'_>) -> Result<bool, Error> {
    let mut descriptors = 0;
    for (i, e) in f.children().enumerate() {
        let e = e?;
        match (e.tag, e.is_constructed()) {
            (0xA1, true) => {
                descriptors += 1;
                if i != 0 || !fcp_shape_ok(&e)? {
                    return Ok(false);
                }
            }
            (0x80 | 0x82 | 0x83, false) => {}
            _ => return Ok(false),
        }
    }
    Ok(descriptors <= 1)
}

/// Whether a template EF's descriptor declares a malformed or DF-like file
/// ID (templates define each file's SFI; restating the standard file ID
/// without an SFI element is normal).
fn odd_file_id(f: &Tlv<'_>) -> Result<bool, Error> {
    for d in f.children() {
        let d = d?;
        if d.tag != 0xA1 {
            continue;
        }
        for e in d.children() {
            let e = e?;
            if e.tag == 0x83 {
                return Ok(!matches!(e.value, [a, _] if !matches!(a, 0x3F | 0x5F | 0x7F)));
            }
        }
    }
    Ok(false)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CurDf {
    /// at the start of a PE: whatever the previous one left selected
    Unknown,
    Usim,
    Csim,
    Other,
}

/// genericFileManagement inspection with the current DF tracked across its
/// items: `(touches an identity file, claims a reserved SFI / malformed SFI)`.
/// A fill before any selection or creation writes whatever file the previous
/// PE left current: treated as touching an identity file.
fn gfm_check(pe: &Tlv<'_>, usim_adf: Option<[u8; 2]>, csim_adf: Option<[u8; 2]>) -> Result<(bool, bool), Error> {
    let (mut touches, mut aliased) = (false, false);
    let mut cur = CurDf::Unknown;
    let mut selected = false;
    for part in pe.children() {
        let part = part?;
        if part.tag != 0xA1 {
            continue;
        }
        for fm in part.children() {
            let fm = fm?;
            for op in fm.children() {
                let op = op?;
                match op.tag {
                    0x80 if !op.is_constructed() => {
                        selected = true;
                        let v = op.value;
                        if v.len() % 2 != 0 || v.len() > 8 {
                            touches = true;
                        }
                        if v.len() >= 2 && is_identity_fid(&v[v.len() - 2..]) {
                            touches = true;
                        }
                        if v.chunks(2).any(|c| c == [0x3F, 0xFF]) {
                            // "the current DF": not tracked
                            touches = true;
                        }
                        // the DF: the last element if it is a DF, else the one before
                        let chunks: Vec<&[u8]> = v.chunks(2).collect();
                        let df = match chunks.last() {
                            Some(l) if matches!(l.first(), Some(0x3F | 0x5F | 0x7F)) => Some(*l),
                            Some(_) => chunks.len().checked_sub(2).map(|i| chunks[i]),
                            None => None,
                        };
                        cur = match df {
                            // a single EF ID selects an EF in the current DF: the DF stays
                            None if chunks.len() == 1 && chunks[0].len() == 2 => cur,
                            Some([0x7F, 0xFF]) => CurDf::Unknown,
                            Some(d) if Some(d) == usim_adf.as_ref().map(|a| &a[..]) => CurDf::Usim,
                            Some(d) if Some(d) == csim_adf.as_ref().map(|a| &a[..]) => CurDf::Csim,
                            _ => CurDf::Other,
                        };
                    }
                    0x62 if op.is_constructed() => {
                        selected = true;
                        if fcp_is_imsi(&op)? || !fcp_shape_ok(&op)? {
                            touches = true;
                        }
                        let (mut is_df, mut sfi, mut fid) = (false, None, None);
                        for e in op.children() {
                            let e = e?;
                            match e.tag {
                                0x88 => sfi = Some(sfi_of(e.value)),
                                0x82 => is_df = e.value.first().map(|b| b & 0xBF == 0x38).unwrap_or(false),
                                0x83 if e.value.len() == 2 => fid = Some([e.value[0], e.value[1]]),
                                0x83 => touches = true,
                                _ => {}
                            }
                        }
                        if is_df {
                            // a created DF becomes the current one
                            cur = CurDf::Other;
                        } else {
                            // an EF: no DF-like file ID; without an SFI element the SFI
                            // is the file ID's low 5 bits (TS 102 222)
                            if fid.map(|f| matches!(f[0], 0x3F | 0x5F | 0x7F)).unwrap_or(false) {
                                aliased = true;
                            }
                            let sfi = match sfi {
                                Some(s) => s,
                                None => fid.map(|f| f[1] & 0x1F),
                            };
                            match sfi {
                                None => aliased = true,
                                Some(7) if matches!(cur, CurDf::Unknown | CurDf::Usim) => aliased = true,
                                Some(2 | 3) if matches!(cur, CurDf::Unknown | CurDf::Csim) => aliased = true,
                                _ => {}
                            }
                        }
                    }
                    0x80 | 0x02 | 0x81 if !op.is_constructed() => {
                        // (filePath was handled above) fillFileOffset / fillFileContent:
                        // with nothing selected yet they write the previous PE's current file
                        if op.tag != 0x80 && !selected {
                            touches = true;
                        }
                    }
                    // anything else is not understood
                    _ => touches = true,
                }
            }
        }
    }
    Ok((touches, aliased))
}

/// The content a fill pattern (`C1`: pattern, its last byte repeated) or a
/// repeat pattern (`C2`: repeated) of an EF descriptor gives a file of `len` bytes.
fn pattern_content(file: &Tlv<'_>, len: usize) -> Result<Option<Vec<u8>>, Error> {
    for tag in [0xC1, 0xC2] {
        let mut v = Vec::new();
        values(file, tag, 0, &mut v)?;
        if let Some(p) = v.first().filter(|p| !p.is_empty()) {
            let out: Vec<u8> = if tag == 0xC1 {
                (0..len).map(|i| if i < p.len() { p[i] } else { p[p.len() - 1] }).collect()
            } else {
                (0..len).map(|i| p[i % p.len()]).collect()
            };
            return Ok(Some(out));
        }
    }
    Ok(None)
}

/// dfName (`84`) values in a file system element (ADFs it creates).
fn df_names<'a>(t: &Tlv<'a>, depth: usize, out: &mut Vec<&'a [u8]>) -> Result<(), Error> {
    if depth > 16 {
        return Err(Error::InvalidUpp("profile element nested too deeply"));
    }
    for c in t.children() {
        let c = c?;
        if c.is_constructed() {
            df_names(&c, depth + 1, out)?;
        } else if c.tag == 0x84 {
            out.push(c.value);
        }
    }
    Ok(())
}

/// A file ID 6F07 anywhere in a file system element, except the elements
/// that legitimately carry it: the USIM's ef-imsi and the ISIM's ef-ist.
fn stray_6f07(pe: &Tlv<'_>) -> Result<bool, Error> {
    for f in pe.children() {
        let f = f?;
        // the elements that legitimately declare these file IDs (the ISIM's
        // EF.IST is 6F07 in another application)
        let own = (pe.tag == PE_USIM && f.tag == 0xA3) || (pe.tag == PE_ISIM && f.tag == 0xA6 && !other_file_id_than(&f, FID_IMSI)?) || (pe.tag == PE_CSIM && (f.tag == 0xA5 || f.tag == 0xA6));
        if !own && f.is_constructed() && declares_imsi_file(&f, 1)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A linkPath (`C7`) to a path ending in 6F07 anywhere in an element: a
/// file sharing EF.IMSI's content, written through the link.
fn links_to_imsi(t: &Tlv<'_>, depth: usize) -> Result<bool, Error> {
    if depth > 16 {
        return Err(Error::InvalidUpp("profile element nested too deeply"));
    }
    for c in t.children() {
        let c = c?;
        if c.is_constructed() {
            if links_to_imsi(&c, depth + 1)? {
                return Ok(true);
            }
        } else if c.tag == 0xC7 && c.value.len() >= 2 && is_identity_fid(&c.value[c.value.len() - 2..]) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A file ID (`83`) other than 6F07 in an element (an EF.IMSI descriptor
/// renaming the file).
fn other_file_id(t: &Tlv<'_>, _depth: usize) -> Result<bool, Error> {
    other_file_id_than(t, FID_IMSI)
}

fn other_file_id_than(t: &Tlv<'_>, fid: [u8; 2]) -> Result<bool, Error> {
    for c in t.children() {
        let c = c?;
        // only descriptors: the content (83 at the File level) is not a file ID
        if c.tag == 0xA1 {
            for d in c.children() {
                let d = d?;
                if d.tag == 0x83 && d.value != fid {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn has_link_path(t: &Tlv<'_>, depth: usize) -> Result<bool, Error> {
    if depth > 16 {
        return Err(Error::InvalidUpp("profile element nested too deeply"));
    }
    for c in t.children() {
        let c = c?;
        if c.tag == 0xC7 || (c.is_constructed() && has_link_path(&c, depth + 1)?) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Inspect a UPP: header, PE list, IMSIs, applets.  Fails on malformed DER.
pub fn summarize(upp: &[u8]) -> Result<UppSummary, Error> {
    let pes = split_pes(upp)?;
    let (usims, csims) = (pes.iter().filter(|p| p.tag == PE_USIM).count(), pes.iter().filter(|p| p.tag == PE_CSIM).count());
    let mut s = UppSummary { header: Some(parse_header(upp)?), ..Default::default() };
    let (usim_adf, usim_adf_ok) = match pes.iter().find(|p| p.tag == PE_USIM) {
        Some(p) => adf_fid(p)?,
        None => (None, true),
    };
    let (csim_adf, csim_adf_ok) = match pes.iter().find(|p| p.tag == PE_CSIM) {
        Some(p) => adf_fid(p)?,
        None => (None, true),
    };
    let headers = pes.iter().filter(|p| p.tag == PE_HEADER).count();
    let ends = pes.iter().filter(|p| p.tag == PE_END).count();
    s.well_formed = headers == 1 && ends == 1 && pes.last().map(|p| p.tag == PE_END).unwrap_or(false);
    if !usim_adf_ok || !csim_adf_ok {
        s.imsi_unclear = true;
    }
    for pe in &pes {
        s.pe_tags.push(pe.tag);
        if !known_pe(pe.tag) && !s.unknown_pes.contains(&pe.tag) && s.unknown_pes.len() < 16 {
            s.unknown_pes.push(pe.tag);
        }
        // EF.IMSI may only exist as the USIM's own ef-imsi: no other file system
        // element declares a file 6F07 (a DF.GSM, a USIM ADF made by another
        // template...), no file links to it, and only the USIM PE creates an ADF
        // with the USIM AID (a UE selects "the USIM" by its AID)
        let fs = (0xB0..=0xBD).contains(&pe.tag);
        if (fs && stray_6f07(pe)?) || (pe.tag != PE_HEADER && links_to_imsi(pe, 0)?) {
            s.imsi_aliased = true;
        }
        if pe.tag != PE_HEADER {
            // no file or DF linked to the USIM's or CSIM's ADF, or to "the current ADF"
            let mut links = Vec::new();
            values(pe, 0xC7, 0, &mut links)?;
            let adf_link = |l: &[u8]| {
                l.len() >= 2 && {
                    let tail = [l[l.len() - 2], l[l.len() - 1]];
                    tail == [0x7F, 0xFF] || tail == [0x3F, 0xFF] || Some(tail) == usim_adf || Some(tail) == csim_adf
                }
            };
            if links.iter().any(|l| adf_link(l)) {
                s.imsi_aliased = true;
            }
        }
        if matches!(pe.tag, PE_USIM | PE_OPT_USIM | PE_ISIM | PE_OPT_ISIM | PE_CSIM | PE_OPT_CSIM) {
            // an application's ADF is not a link to another one
            for f in pe.children() {
                let f = f?;
                if f.tag == 0xA2 && has_link_path(&f, 0)? {
                    s.imsi_aliased = true;
                }
            }
        }
        if pe.tag == PE_USIM || pe.tag == PE_OPT_USIM {
            // SFI 07 is EF.IMSI's in ADF.USIM (implicit selection): no other file there
            // may claim it, and EF.IMSI keeps its own
            for f in pe.children() {
                let f = f?;
                if !f.is_constructed() {
                    continue;
                }
                let mut sfis = Vec::new();
                values(&f, 0x88, 0, &mut sfis)?;
                if pe.tag == PE_USIM && f.tag == 0xA3 {
                    // EF.IMSI keeps SFI 07 (implicit, or declared once as such)
                    if sfis.len() > 1 || sfis.iter().any(|v| *v != [0x38]) {
                        s.imsi_unclear = true;
                    }
                } else if sfis.iter().any(|v| matches!(sfi_of(v), None | Some(7))) || (f.tag != 0xA0 && !(pe.tag == PE_USIM && f.tag == 0xA2) && odd_file_id(&f)?) {
                    s.imsi_aliased = true;
                }
            }
        }
        if pe.tag == PE_GFM {
            let (touches, aliased) = gfm_check(pe, usim_adf, csim_adf)?;
            s.gfm_touches_imsi |= touches;
            s.imsi_aliased |= aliased;
        }
        if (0xB0..=0xBF).contains(&pe.tag) || pe.tag == 0xBF20 || pe.tag == 0xBF21 {
            // file system templates: every File element in DER shape (no
            // BER-constructed file IDs, SFIs, AIDs or link paths the checks would miss)
            for f in pe.children().skip(1) {
                let f = f?;
                if f.tag == 0x81 && !f.is_constructed() {
                    continue; // templateID
                }
                if !f.is_constructed() || !file_shape_ok(&f)? {
                    s.imsi_unclear = true;
                }
            }
        }
        if pe.tag == PE_CSIM || pe.tag == PE_OPT_CSIM {
            // SFI 02 / 03 are EF.IMSI_M's / EF.IMSI_T's in ADF.CSIM
            for f in pe.children() {
                let f = f?;
                if !f.is_constructed() {
                    continue;
                }
                let mut sfis = Vec::new();
                values(&f, 0x88, 0, &mut sfis)?;
                let own = match (pe.tag, f.tag) {
                    (PE_CSIM, 0xA5) => Some(2),
                    (PE_CSIM, 0xA6) => Some(3),
                    _ => None,
                };
                for v in &sfis {
                    match (sfi_of(v), own) {
                        (None, _) => s.imsi_aliased = true,
                        (Some(x), Some(o)) if x != o => s.imsi_unclear = true,
                        (Some(2 | 3), None) => s.imsi_aliased = true,
                        _ => {}
                    }
                }
                // ([2] is the ADF only in the CSIM PE; in the optional one it is an EF)
                if own.is_none() && f.tag != 0xA0 && !(pe.tag == PE_CSIM && f.tag == 0xA2) && odd_file_id(&f)? {
                    s.imsi_aliased = true;
                }
            }
        }
        if fs || pe.tag == PE_GFM {
            let mut names = Vec::new();
            df_names(pe, 0, &mut names)?;
            let usim_aids = names.iter().filter(|n| n.starts_with(&USIM_AID_PREFIX)).count();
            let csim_aids = names.iter().filter(|n| n.starts_with(&CSIM_AID_PREFIX)).count();
            let adfs = pe.children().filter_map(|c| c.ok()).filter(|c| c.tag == 0xA2).count();
            if pe.tag == PE_CSIM && (csim_aids != 1 || names.len() != 1 || adfs != 1) {
                s.imsi_unclear = true;
            }
            if pe.tag == PE_USIM {
                if usim_aids != 1 || names.len() != 1 || adfs != 1 {
                    s.imsi_unclear = true;
                }
            } else if usim_aids > 0 {
                s.imsi_aliased = true;
            }
            if pe.tag != PE_CSIM && csim_aids > 0 {
                s.imsi_aliased = true;
            }
        }
        // one USIM and at most one CSIM per profile
        if (pe.tag == PE_USIM && usims > 1) || (pe.tag == PE_CSIM && csims > 1) {
            s.imsi_unclear = true;
        }
        match pe.tag {
            PE_APPLICATION => s.has_applications = true,
            PE_CSIM => {
                let mut seen = Vec::new();
                for f in pe.children() {
                    let f = f?;
                    // ef-imsi-m [5], ef-imsi-t [6]
                    if f.tag != 0xA5 && f.tag != 0xA6 {
                        continue;
                    }
                    if seen.contains(&f.tag) {
                        s.imsi_unclear = true;
                    }
                    seen.push(f.tag);
                    if f.children().filter_map(|c| c.ok()).any(|c| c.tag != 0xA1 && c.tag != 0x83) || has_link_path(&f, 0)? || other_file_id_than(&f, if f.tag == 0xA5 { [0x6F, 0x22] } else { [0x6F, 0x23] })? {
                        s.imsi_unclear = true;
                        continue;
                    }
                    let fills = f.children().filter_map(|c| c.ok()).filter(|c| c.tag == 0x83).count();
                    let descriptors = f.children().filter_map(|c| c.ok()).filter(|c| c.tag == 0xA1).count();
                    let mut patterns = Vec::new();
                    values(&f, 0xC1, 0, &mut patterns)?;
                    values(&f, 0xC2, 0, &mut patterns)?;
                    if descriptors > 1 || patterns.len() > 1 || patterns.iter().any(|p| p.is_empty()) || (fills > 0 && !patterns.is_empty()) || !file_shape_ok(&f)? {
                        s.imsi_unclear = true;
                        continue;
                    }
                    // the content: one fill, or (none) the descriptor's fill pattern
                    let content = match fills {
                        0 => pattern_content(&f, 10)?,
                        _ => match single_fill(&f)? {
                            Some(c) => Some(c),
                            None => {
                                // several fills (or an offset): the effective content is not checked
                                s.imsi_unclear = true;
                                continue;
                            }
                        },
                    };
                    let Some(content) = content else { continue }; // not personalised
                    // IMSI_M_PROGRAMMED (bit 8 of byte 8): an unprogrammed identity is not used
                    if content.len() == 10 && content[7] & 0x80 == 0 {
                        continue;
                    }
                    match decode_ef_imsi_m(&content) {
                        Some(i) => s.cdma_imsis.push(i),
                        None => s.imsi_unclear = true,
                    }
                }
            }
            PE_GFM => s.gfm_touches_imsi |= gfm_touches_imsi(pe)?,
            // (and gfm_check above)
            PE_USIM => {
                let mut found = false;
                for f in pe.children() {
                    let f = f?;
                    // ef-imsi [3]
                    if f.tag != 0xA3 {
                        if f.is_constructed() && declares_imsi_file(&f, 1)? {
                            s.imsi_aliased = true;
                        }
                        continue;
                    }
                    if found {
                        s.imsi_unclear = true;
                    }
                    found = true;
                    // only a descriptor (first) and the fill (no doNotCreate, no offset),
                    // no link elsewhere, a file ID (if any) of 6F07, no fill patterns
                    let mut patterns = Vec::new();
                    values(&f, 0xC1, 0, &mut patterns)?;
                    values(&f, 0xC2, 0, &mut patterns)?;
                    if f.children().filter_map(|c| c.ok()).any(|c| c.tag != 0xA1 && c.tag != 0x83) || !file_shape_ok(&f)? || !patterns.is_empty() || has_link_path(&f, 0)? || other_file_id(&f, 0)? {
                        s.imsi_unclear = true;
                    }
                    match single_fill(&f)? {
                        // EF.IMSI is 9 bytes: length byte + 8; nothing may follow the IMSI but 'FF' padding
                        Some(content) if content.len() == 9 => match decode_ef_imsi(&content) {
                            Some(i) if content[1 + content[0] as usize..].iter().all(|b| *b == 0xFF) => s.imsis.push(i),
                            _ => s.imsi_unclear = true,
                        },
                        _ => s.imsi_unclear = true,
                    }
                }
                if !found {
                    s.imsi_unclear = true;
                }
            }
            _ => {}
        }
    }
    s.has_end = pes.last().map(|p| p.tag == PE_END).unwrap_or(false);
    Ok(s)
}

/// A synthetic UPP with a USIM PE whose EF.IMSI holds `imsi` (tests).
pub fn synthetic_upp_with_imsi(iccid: &str, imsi: &str, filler_pes: usize, filler_len: usize) -> Vec<u8> {
    let base = synthetic_upp(iccid, "test", filler_pes, filler_len);
    let pes = split_pes(&base).expect("synthetic");
    let ef = encode_ef_imsi(imsi).expect("valid imsi");
    let usim = tlv::tlv_parts(
        PE_USIM,
        &[
            &tlv::tlv(0xA0, &tlv::tlv(0x80, &[1])),
            // adf-usim with the USIM AID
            &tlv::tlv(0xA2, &tlv::tlv(0xA1, &[tlv::tlv(0x83, &[0x7F, 0xD0]), tlv::tlv(0x84, &[0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0x49, 0xFF, 0x05, 0x89])].concat())),
            &tlv::tlv(0xA3, &tlv::tlv_parts(0xA1, &[]).into_iter().chain(tlv::tlv(0x83, &ef)).collect::<Vec<u8>>()),
        ],
    );
    let mut out = pes[0].raw.to_vec();
    out.extend_from_slice(&usim);
    for p in &pes[1..] {
        out.extend_from_slice(p.raw);
    }
    out
}

/// Build a small synthetic UPP (header + a few opaque PEs) for tests.
pub fn synthetic_upp(iccid: &str, profile_type: &str, filler_pes: usize, filler_len: usize) -> Vec<u8> {
    let bcd = crate::bcd::iccid_to_plain_bcd(iccid).expect("valid iccid");
    let header = tlv::tlv_parts(
        PE_HEADER,
        &[
            &tlv::tlv(0x80, &[2]),
            &tlv::tlv(0x81, &[3]),
            &tlv::tlv(0x82, profile_type.as_bytes()),
            &tlv::tlv(0x83, &bcd),
            &tlv::tlv(0xA5, &tlv::tlv(0x81, &[])), // eUICC-Mandatory-services { usim }
            &tlv::tlv(0xA6, &[]),                  // eUICC-Mandatory-GFSTEList
        ],
    );
    let mut out = header;
    for i in 0..filler_pes {
        // genericFileManagement-like opaque PE with deterministic content
        let body: Vec<u8> = (0..filler_len).map(|j| ((i * 31 + j * 7) % 251) as u8).collect();
        out.extend_from_slice(&tlv::tlv(0xA1, &tlv::tlv(0x04, &body)));
    }
    // end PE
    out.extend_from_slice(&tlv::tlv(PE_END, &tlv::tlv(0xA0, &tlv::tlv(0x80, &[0]))));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_header() {
        let upp = synthetic_upp("8900101000000000017", "test", 3, 500);
        let h = parse_header(&upp).unwrap();
        assert_eq!(h.iccid, "8900101000000000017");
        assert_eq!(h.profile_type.as_deref(), Some("test"));
        assert_eq!(split_pes(&upp).unwrap().len(), 5);
        assert!(parse_header(&upp[..upp.len() - 1]).is_err());
        assert!(parse_header(b"\x04\x00").is_err());
        // a field twice (two ICCIDs), or a primitive field constructed
        let iccid = tlv::tlv(0x83, &crate::bcd::iccid_to_plain_bcd("8900101000000000017").unwrap());
        for bad in [[tlv::tlv(0x80, &[2]), iccid.clone(), iccid.clone()].concat(), [tlv::tlv(0x80, &[2]), tlv::tlv(0xA3, &iccid)].concat()] {
            assert!(parse_header(&tlv::tlv(PE_HEADER, &bad)).is_err());
        }
    }

    /// More than MAX_PES elements: refused, by the header parser too.
    #[test]
    fn too_many_pes() {
        let upp = [0xA0u8, 0x00].repeat(MAX_PES + 1);
        assert!(matches!(split_pes(&upp), Err(Error::InvalidUpp("too many profile elements"))));
        assert!(matches!(parse_header(&upp), Err(Error::InvalidUpp("too many profile elements"))));
        assert_eq!(split_pes(&upp[..2 * MAX_PES]).unwrap().len(), MAX_PES);
    }

    /// A file's content may be the bytes 6F 07; only a file ID (in a file
    /// descriptor) names EF.IMSI.
    #[test]
    fn content_6f07_is_not_a_file_id() {
        let with = |file: Vec<u8>| {
            let base = synthetic_upp_with_imsi("8900101000000000017", "001010123456789", 1, 10);
            let pes = split_pes(&base).unwrap();
            let mf = tlv::tlv_parts(0xB0, &[&tlv::tlv(0xA0, &tlv::tlv(0x80, &[1])), &file]);
            let mut out = pes[0].raw.to_vec();
            out.extend_from_slice(&mf);
            for p in &pes[1..] {
                out.extend_from_slice(p.raw);
            }
            summarize(&out).unwrap()
        };
        let fill = with(tlv::tlv(0xA3, &[tlv::tlv(0xA1, &tlv::tlv(0x83, &[0x2F, 0xE2])), tlv::tlv(0x83, &[0x6F, 0x07])].concat()));
        assert!(!fill.imsi_aliased, "{fill:?}");
        let declared = with(tlv::tlv(0xA3, &tlv::tlv(0xA1, &tlv::tlv(0x83, &[0x6F, 0x07]))));
        assert!(declared.imsi_aliased, "{declared:?}");
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn imsi_coding() {
        // TS.48 test profile EF.IMSI
        assert_eq!(decode_ef_imsi(&hex_bytes("080910101032540636")).as_deref(), Some("001010123456063"));
        assert_eq!(decode_ef_imsi(&hex_bytes("089910078900408608")).as_deref(), Some("901709800046880"));
        for i in ["001010123456063", "99999000000001", "001011"] {
            assert_eq!(decode_ef_imsi(&encode_ef_imsi(i).unwrap()).as_deref(), Some(i));
        }
        assert_eq!(decode_ef_imsi(&hex_bytes("08FFFFFFFFFFFFFFFF")), None);
        assert_eq!(decode_ef_imsi(&[]), None);
        assert_eq!(decode_ef_imsi(&hex_bytes("0909")), None);
        // identity type must be IMSI; an even-length IMSI ends with the F filler
        assert_eq!(decode_ef_imsi(&hex_bytes("080810101032540636")), None);
        assert_eq!(decode_ef_imsi(&hex_bytes("0421436599")), None);
        assert_eq!(decode_ef_imsi(&hex_bytes("04214365F9")).as_deref(), Some("234569"));
    }

    #[test]
    fn cdma_imsi() {
        // TS.48 CSIM EF.IMSI_M: MCC 001
        let i = decode_ef_imsi_m(&hex_bytes("008d03cb11033480de03")).unwrap();
        assert_eq!(i.len(), 15);
        assert!(i.starts_with("001"), "{i}");
        // MCC 310: 310 + 111 = 421 ... the 10-bit value is 3*100+1*10+10-111 = 209
        let mut ef = hex_bytes("008d03cb11033480de03");
        ef[8] = 209;
        ef[9] = 0;
        assert!(decode_ef_imsi_m(&ef).unwrap().starts_with("310"));
        assert_eq!(decode_ef_imsi_m(&ef[..9]), None);
    }

    #[test]
    fn summary_of_synthetic_upps() {
        let u = synthetic_upp_with_imsi("8900101000000000017", "001010000000017", 2, 50);
        let s = summarize(&u).unwrap();
        assert_eq!(s.header.unwrap().iccid, "8900101000000000017");
        assert_eq!(s.imsis, vec!["001010000000017".to_string()]);
        assert!(!s.has_applications && !s.gfm_touches_imsi && !s.imsi_unclear && !s.imsi_aliased && s.has_end && s.well_formed && s.unknown_pes.is_empty());
        // an early end PE (the eUICC stops there), unknown PEs, another file declared as 6F07
        let pes = split_pes(&u).unwrap();
        let mut early = pes[0].raw.to_vec();
        early.extend_from_slice(pes.last().unwrap().raw);
        for p in &pes[1..] {
            early.extend_from_slice(p.raw);
        }
        assert!(!summarize(&early).unwrap().well_formed);
        let mut odd = pes[0].raw.to_vec();
        odd.extend(tlv::tlv(0xA9, &tlv::tlv(0x80, &[1])));
        for p in &pes[1..] {
            odd.extend_from_slice(p.raw);
        }
        assert_eq!(summarize(&odd).unwrap().unknown_pes, vec![0xA9]);
        let mut alias = pes[0].raw.to_vec();
        alias.extend(tlv::tlv(0xB4, &tlv::tlv(0xA5, &tlv::tlv(0xA1, &tlv::tlv(0x83, &[0x6F, 0x07])))));
        for p in &pes[1..] {
            alias.extend_from_slice(p.raw);
        }
        assert!(summarize(&alias).unwrap().imsi_aliased);
        // another application template with the USIM AID, or a DF.GSM-style EF 6F07
        for pe in [
            tlv::tlv(0xB5, &tlv::tlv(0xA2, &tlv::tlv(0xA1, &tlv::tlv(0x84, &[0xA0, 0, 0, 0, 0x87, 0x10, 0x02, 0xFF])))),
            tlv::tlv(0xB2, &tlv::tlv(0xA4, &tlv::tlv(0xA1, &tlv::tlv(0x83, &[0x6F, 0x07])))),
        ] {
            let mut v = pes[0].raw.to_vec();
            v.extend_from_slice(&pe);
            for p in &pes[1..] {
                v.extend_from_slice(p.raw);
            }
            assert!(summarize(&v).unwrap().imsi_aliased);
        }
        // a GFM item creating an SFI-07 file in ADF.USIM selected by an earlier item,
        // a GFM fill with nothing selected, a malformed SFI
        for gfm in [
            tlv::tlv(PE_GFM, &[tlv::tlv(0xA0, &tlv::tlv(0x80, &[1])), tlv::tlv(0xA1, &[tlv::tlv(0x30, &tlv::tlv(0x80, &[0x7F, 0xFF])), tlv::tlv(0x30, &tlv::tlv(0x62, &[tlv::tlv(0x83, &[0x6F, 0x99]), tlv::tlv(0x88, &[0x38])].concat()))].concat())].concat()),
            tlv::tlv(PE_GFM, &[tlv::tlv(0xA0, &tlv::tlv(0x80, &[1])), tlv::tlv(0xA1, &tlv::tlv(0x30, &tlv::tlv(0x81, &[0x08, 0x09])))].concat()),
            // a file created in ADF.USIM without an SFI element: SFI = low bits of 6F27 = 7
            tlv::tlv(PE_GFM, &[tlv::tlv(0xA0, &tlv::tlv(0x80, &[1])), tlv::tlv(0xA1, &tlv::tlv(0x30, &[tlv::tlv(0x80, &[0x7F, 0xD0]), tlv::tlv(0x62, &[tlv::tlv(0x82, &[0x41, 0x21]), tlv::tlv(0x83, &[0x6F, 0x27])].concat())].concat()))].concat()),
            tlv::tlv(PE_GFM, &[tlv::tlv(0xA0, &tlv::tlv(0x80, &[1])), tlv::tlv(0xA1, &tlv::tlv(0x30, &[tlv::tlv(0x80, &[0x3F, 0x00]), tlv::tlv(0x62, &[tlv::tlv(0x83, &[0x2F, 0x99]), tlv::tlv(0x88, &[0x39])].concat())].concat()))].concat()),
        ] {
            let mut v = pes[0].raw.to_vec();
            v.extend_from_slice(&gfm);
            for p in &pes[1..] {
                v.extend_from_slice(p.raw);
            }
            let s = summarize(&v).unwrap();
            assert!(s.imsi_aliased || s.gfm_touches_imsi, "{s:?}");
        }
        // a BER-constructed link path in a template file; EF.IMSI content followed
        // by a descriptor with a fill pattern
        let ber_link = tlv::tlv(0xB7, &[tlv::tlv(0xA0, &tlv::tlv(0x80, &[1])), tlv::tlv(0x81, &[0x67, 0x81]), tlv::tlv(0xA2, &tlv::tlv(0xA1, &tlv::tlv(0xE7, &tlv::tlv(0x04, &[0x6F, 0x07]))))].concat());
        let usim_pe = pes.iter().find(|p| p.tag == PE_USIM).unwrap();
        let trailing = {
            let ef = encode_ef_imsi("001010000000017").unwrap();
            let body: Vec<u8> = usim_pe.children().map(|c| c.unwrap()).flat_map(|c| if c.tag == 0xA3 { tlv::tlv(0xA3, &[tlv::tlv(0x83, &ef), tlv::tlv(0xA1, &tlv::tlv(0xA5, &tlv::tlv(0xC1, &encode_ef_imsi("310150000000017").unwrap())))].concat()) } else { c.raw.to_vec() }).collect();
            tlv::tlv(PE_USIM, &body)
        };
        for (extra, replace_usim) in [(ber_link, false), (trailing, true)] {
            let mut v = pes[0].raw.to_vec();
            if !replace_usim {
                v.extend_from_slice(&extra);
            }
            for p in &pes[1..] {
                v.extend_from_slice(if replace_usim && p.tag == PE_USIM { &extra } else { p.raw });
            }
            let s = summarize(&v).unwrap();
            assert!(s.imsi_unclear, "{s:?}");
        }
        // an EF selected by its ID alone keeps ADF.USIM current: a file created next
        // with SFI 07 is still EF.IMSI's alias
        let gfm_rel = tlv::tlv(PE_GFM, &[tlv::tlv(0xA0, &tlv::tlv(0x80, &[1])), tlv::tlv(0xA1, &tlv::tlv(0x30, &[tlv::tlv(0x80, &[0x7F, 0xD0]), tlv::tlv(0x80, &[0x6F, 0x05]), tlv::tlv(0x62, &[tlv::tlv(0x82, &[0x41, 0x21]), tlv::tlv(0x83, &[0x6F, 0x99]), tlv::tlv(0x88, &[0x38])].concat())].concat()))].concat());
        {
            let mut v = pes[0].raw.to_vec();
            for p in &pes[1..] {
                if p.tag == PE_END {
                    v.extend_from_slice(&gfm_rel);
                }
                v.extend_from_slice(p.raw);
            }
            let s = summarize(&v).unwrap();
            assert!(s.imsi_aliased, "{s:?}");
        }
        // a GFM writing the CSIM's IMSI_M, a second USIM PE
        let gfm = tlv::tlv(PE_GFM, &[tlv::tlv(0xA0, &tlv::tlv(0x80, &[1])), tlv::tlv(0xA1, &tlv::tlv(0x30, &[tlv::tlv(0x80, &[0x7F, 0xFF, 0x6F, 0x22]), tlv::tlv(0x83, &[1, 2])].concat()))].concat());
        let usim2 = split_pes(&u).unwrap().iter().find(|p| p.tag == PE_USIM).unwrap().raw.to_vec();
        for extra in [gfm, usim2] {
            let mut v = pes[0].raw.to_vec();
            v.extend_from_slice(&extra);
            for p in &pes[1..] {
                v.extend_from_slice(p.raw);
            }
            let s = summarize(&v).unwrap();
            assert!(s.gfm_touches_imsi || s.imsi_unclear, "{s:?}");
        }
        // an ISIM ADF linked to "the current ADF", a GFM file with SFI 07 directly in ADF.USIM
        let gfm07 = tlv::tlv(PE_GFM, &[tlv::tlv(0xA0, &tlv::tlv(0x80, &[1])), tlv::tlv(0xA1, &tlv::tlv(0x30, &[tlv::tlv(0x80, &[0x7F, 0xFF]), tlv::tlv(0x62, &[tlv::tlv(0x83, &[0x6F, 0x99]), tlv::tlv(0x88, &[0x38])].concat())].concat()))].concat());
        let gfm3fff = tlv::tlv(PE_GFM, &[tlv::tlv(0xA0, &tlv::tlv(0x80, &[1])), tlv::tlv(0xA1, &tlv::tlv(0x30, &[tlv::tlv(0x80, &[0x7F, 0xD0]), tlv::tlv(0x80, &[0x3F, 0xFF]), tlv::tlv(0x62, &[tlv::tlv(0x82, &[0x41, 0x21]), tlv::tlv(0x83, &[0x6F, 0x99]), tlv::tlv(0x88, &[0x38])].concat())].concat()))].concat());
        {
            let mut v = pes[0].raw.to_vec();
            v.extend_from_slice(&gfm3fff);
            for p in &pes[1..] {
                v.extend_from_slice(p.raw);
            }
            let s = summarize(&v).unwrap();
            assert!(s.gfm_touches_imsi || s.imsi_aliased, "{s:?}");
        }
        for extra in [tlv::tlv(0xB5, &tlv::tlv(0xA2, &tlv::tlv(0xA1, &tlv::tlv(0xC7, &[0x7F, 0xFF])))), tlv::tlv(0xB5, &tlv::tlv(0xA2, &tlv::tlv(0xA1, &tlv::tlv(0xC7, &[0x3F, 0xFF])))), gfm07] {
            let mut v = pes[0].raw.to_vec();
            v.extend_from_slice(&extra);
            for p in &pes[1..] {
                v.extend_from_slice(p.raw);
            }
            assert!(summarize(&v).unwrap().imsi_aliased);
        }
        // CSIM: an identity given only as a fill pattern is decoded; class 1 is refused
        let pat = tlv::tlv(0xA1, &tlv::tlv(0xA5, &tlv::tlv(0xC1, &[0x00, 0x8d, 0x03, 0xcb, 0x11, 0x03, 0x34, 0x80, 209, 0x00])));
        for (ef, expect_310, unclear) in [(pat, true, false), (tlv::tlv(0x83, &[0x80, 0x8d, 0x03, 0xcb, 0x11, 0x03, 0x34, 0x80, 0xde, 0x03]), false, true)] {
            let csim = tlv::tlv(PE_CSIM, &[tlv::tlv(0xA0, &tlv::tlv(0x80, &[1])), tlv::tlv(0xA2, &tlv::tlv(0xA1, &[tlv::tlv(0x83, &[0x7F, 0xE0]), tlv::tlv(0x84, &[0xA0, 0x00, 0x00, 0x03, 0x43, 0x10, 0x02, 0xFF])].concat())), tlv::tlv(0xA5, &ef)].concat());
            let mut v = pes[0].raw.to_vec();
            v.extend_from_slice(&csim);
            for p in &pes[1..] {
                v.extend_from_slice(p.raw);
            }
            let s = summarize(&v).unwrap();
            assert_eq!(s.cdma_imsis.iter().any(|i| i.starts_with("310")), expect_310, "{s:?}");
            assert_eq!(s.imsi_unclear, unclear, "{s:?}");
        }
        // CSIM identity split over two fills: unclear; EF.IMSI declaring SFI 07 itself: fine
        let split = [tlv::tlv(0x83, &[0x00, 0x8d, 0x03, 0xcb, 0x11]), tlv::tlv(0x83, &[0x03, 0x34, 0x80, 209, 0x00])].concat();
        let csim = tlv::tlv(PE_CSIM, &[tlv::tlv(0xA0, &tlv::tlv(0x80, &[1])), tlv::tlv(0xA2, &tlv::tlv(0xA1, &[tlv::tlv(0x83, &[0x7F, 0xE0]), tlv::tlv(0x84, &[0xA0, 0x00, 0x00, 0x03, 0x43, 0x10, 0x02, 0xFF])].concat())), tlv::tlv(0xA5, &split)].concat());
        let mut v = pes[0].raw.to_vec();
        v.extend_from_slice(&csim);
        for p in &pes[1..] {
            v.extend_from_slice(p.raw);
        }
        assert!(summarize(&v).unwrap().imsi_unclear);
        let ef = encode_ef_imsi("001010000000017").unwrap();
        for (sfi, unclear) in [(vec![0x38], false), (vec![0x40], true)] {
            let usim = tlv::tlv(
                PE_USIM,
                &[
                    tlv::tlv(0xA0, &tlv::tlv(0x80, &[1])),
                    tlv::tlv(0xA2, &tlv::tlv(0xA1, &[tlv::tlv(0x83, &[0x7F, 0xD0]), tlv::tlv(0x84, &[0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF])].concat())),
                    tlv::tlv(0xA3, &[tlv::tlv(0xA1, &tlv::tlv(0x88, &sfi)), tlv::tlv(0x83, &ef)].concat()),
                ]
                .concat(),
            );
            let mut v = pes[0].raw.to_vec();
            v.extend_from_slice(&usim);
            for p in &pes[2..] {
                v.extend_from_slice(p.raw);
            }
            assert_eq!(summarize(&v).unwrap().imsi_unclear, unclear, "SFI {sfi:x?}");
        }
        // a file elsewhere linked to EF.IMSI (written through the link)
        let mut link = pes[0].raw.to_vec();
        link.extend(tlv::tlv(0xA1, &[tlv::tlv(0xA0, &tlv::tlv(0x80, &[1])), tlv::tlv(0xA1, &tlv::tlv(0x30, &tlv::tlv(0x62, &[tlv::tlv(0x83, &[0x6F, 0x99]), tlv::tlv(0xA5, &tlv::tlv(0xC7, &[0x7F, 0xFF, 0x6F, 0x07]))].concat())))].concat()));
        for p in &pes[1..] {
            link.extend_from_slice(p.raw);
        }
        assert!(summarize(&link).unwrap().imsi_aliased);
        let s = summarize(&synthetic_upp("8900101000000000017", "t", 1, 10)).unwrap();
        assert!(s.imsis.is_empty());
        // EF.IMSI written in two steps, or at an offset: unclear
        let ef = encode_ef_imsi("001010000000017").unwrap();
        let other = encode_ef_imsi("310410000000017").unwrap();
        for file in [
            [tlv::tlv(0x83, &ef), tlv::tlv(0x82, &[0, 1]), tlv::tlv(0x83, &other[1..])].concat(),
            [tlv::tlv(0x83, &ef), tlv::tlv(0x83, &other)].concat(),
            tlv::tlv(0xA1, &[]),
            tlv::tlv(0x83, &[ef.clone(), vec![0x12]].concat()),
            // short write (8 of 9 bytes), and a descriptor renaming the file
            tlv::tlv(0x83, &encode_ef_imsi("00101000000001").unwrap()[..8]),
            [tlv::tlv(0xA1, &tlv::tlv(0x83, &[0x6F, 0x08])), tlv::tlv(0x83, &ef)].concat(),
        ] {
            let usim = tlv::tlv(PE_USIM, &[tlv::tlv(0xA0, &tlv::tlv(0x80, &[1])), tlv::tlv(0xA3, &file)].concat());
            let pes = split_pes(&u).unwrap();
            let mut v = pes[0].raw.to_vec();
            v.extend_from_slice(&usim);
            for p in &pes[2..] {
                v.extend_from_slice(p.raw);
            }
            assert!(summarize(&v).unwrap().imsi_unclear);
        }
        // a GFM writing EF.IMSI is detected
        let gfm = tlv::tlv(PE_GFM, &[tlv::tlv(0xA0, &tlv::tlv(0x80, &[1])), tlv::tlv(0xA1, &tlv::tlv(0x30, &[tlv::tlv(0x80, &[0x7F, 0xFF, 0x6F, 0x07]), tlv::tlv(0x83, &[1, 2])].concat()))].concat());
        let mut u2 = u.clone();
        let end = split_pes(&u).unwrap().last().unwrap().raw.len();
        u2.truncate(u.len() - end);
        u2.extend_from_slice(&gfm);
        u2.extend_from_slice(&u[u.len() - end..]);
        assert!(summarize(&u2).unwrap().gfm_touches_imsi);
    }

    fn hex_bytes(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
}
