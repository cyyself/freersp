//! Building a profile (UPP) from a base profile and one subscriber's values.
//!
//! A base profile (a TS.48 test profile, or one from a SIM vendor) carries the
//! file system, applications and network settings shared by every subscriber
//! of a carrier.  [`build`] writes one subscriber into a copy of it:
//!
//! * ICCID: the header and MF/EF.ICCID;
//! * IMSI: ADF.USIM/EF.IMSI, and EF.ACC (access class from the last digit);
//! * Ki / OPc: every `akaParameter` PE with its own algorithm parameters,
//!   switched to Milenage (standard constants) if it used another algorithm;
//! * MSISDN: ADF.USIM/EF.MSISDN (first record), when the base has the file;
//! * IMPI / IMPU / home domain: ADF.ISIM (derived from the IMSI when not
//!   given, TS 23.003 §13), when the base has an ISIM;
//! * PIN1, PIN2, PUK1, PUK2, ADM1: the PIN and PUK PEs, when given.
//!
//! Carrier settings may also set EF.SPN, the MNC length and operation mode in
//! EF.AD, the P-CSCF addresses (ADF.ISIM/EF.P-CSCF), and the 5G subscription
//! identifier privacy: the SUCI protection scheme and home network public key
//! (DF.5GS/EF.SUCI_Calc_Info, and DF.SAIP's copy when the USIM computes SUCI),
//! with EF.UST services 124/125 and the eUICC services they need, and the
//! routing indicator (DF.5GS/EF.Routing_Indicator).
//!
//! The PEs are edited at the TLV level: untouched PEs and fields keep their
//! exact encoding.  Error messages never contain the values written (they may
//! be secret).

use crate::bcd::{iccid_to_bcd, iccid_to_plain_bcd, is_valid_iccid};
use crate::saip::{self, encode_ef_imsi, PE_HEADER, PE_ISIM, PE_OPT_ISIM, PE_OPT_USIM, PE_USIM};
use crate::tlv::{self, Tlv};
use zeroize::Zeroizing;

/// A build failure (never contains the values being written).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildError(pub String);

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BuildError {}

impl From<crate::Error> for BuildError {
    fn from(e: crate::Error) -> Self {
        BuildError(format!("base profile: {e}"))
    }
}

fn err<T>(m: impl Into<String>) -> Result<T, BuildError> {
    Err(BuildError(m.into()))
}

/// Settings shared by every profile of a carrier (non-secret).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Carrier {
    /// EF.SPN: the name phones show for the network (at most 16 GSM
    /// characters, or 7 others); `None` keeps the base profile's.
    pub spn: Option<String>,
    /// MNC length (2 or 3) in EF.AD; `None` keeps the base profile's.
    pub mnc_len: Option<u8>,
    /// Put EF.AD in normal operation mode (TS.48 test profiles are in
    /// "type approval" mode).
    pub normal_mode: bool,
    /// IMS home network domain (EF.DOMAIN); derived from the IMSI if `None`.
    pub ims_domain: Option<String>,
    /// P-CSCF addresses (FQDN, IPv4 or IPv6) for EF.P-CSCF; empty keeps the base's.
    pub pcscf: Vec<String>,
    /// SUCI: protection scheme and home network public key; `None` keeps the base's.
    pub suci: Option<Suci>,
    /// Routing indicator (1 to 4 digits) for DF.5GS; `None` keeps the base's.
    pub routing_indicator: Option<String>,
}

/// SUCI protection schemes (3GPP TS 24.501 §9.11.3.4, TS 33.501 Annex C).
pub const SUCI_NULL: u8 = 0;
/// ECIES Profile A: X25519.
pub const SUCI_PROFILE_A: u8 = 1;
/// ECIES Profile B: P-256.
pub const SUCI_PROFILE_B: u8 = 2;

/// How profiles conceal the subscriber's identity (SUPI) as a SUCI.  The
/// public key is the home network's (the 5G core keeps the private one); its
/// encoding is checked here, the point itself by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suci {
    /// [`SUCI_NULL`] (no concealment), [`SUCI_PROFILE_A`] or [`SUCI_PROFILE_B`].
    pub scheme: u8,
    /// Home network public key identifier, as the core knows the key.
    pub key_id: u8,
    /// The home network public key: 32 bytes (Profile A), a compressed P-256
    /// point (33 bytes, Profile B), empty for the null scheme.
    pub public_key: Vec<u8>,
    /// The USIM computes the SUCI (EF.UST service 125), else the phone does.
    pub by_usim: bool,
}

/// EF.SUCI_Calc_Info (3GPP TS 31.102 §4.4.11.8; DF.SAIP's copy has the same
/// format): the protection scheme list, here one scheme (key index 1 refers
/// to the first key), and the home network public key list.
pub fn encode_suci_calc_info(s: &Suci) -> Result<Vec<u8>, BuildError> {
    let key_ok = match s.scheme {
        SUCI_NULL => s.public_key.is_empty(),
        SUCI_PROFILE_A => s.public_key.len() == 32,
        SUCI_PROFILE_B => s.public_key.len() == 33 && matches!(s.public_key[0], 0x02 | 0x03),
        _ => return err("SUCI: unknown protection scheme"),
    };
    if !key_ok {
        return err("SUCI: the home network public key does not match the protection scheme");
    }
    // 0 is the null scheme's (3GPP TS 23.003 §2.2B)
    if s.scheme != SUCI_NULL && s.key_id == 0 {
        return err("SUCI: the key identifier of Profile A and B keys is 1 to 255");
    }
    if s.scheme == SUCI_NULL {
        if s.by_usim {
            return err("SUCI: the USIM computes a SUCI only with a key (Profile A or B)");
        }
        // no key list: when present it must hold a key (TS 31.102 §4.4.11.8; TS.48 v5 writes it so)
        return Ok(tlv::tlv(0xA0, &[SUCI_NULL, 0x00]));
    }
    let keys = tlv::tlv(0xA1, &[tlv::tlv(0x80, &[s.key_id]), tlv::tlv(0x81, &s.public_key)].concat());
    Ok([tlv::tlv(0xA0, &[s.scheme, 0x01]), keys].concat())
}

/// The protection schemes and key identifiers of EF.SUCI_Calc_Info content
/// (FF padding after the lists ignored); `None` unless it is well formed:
/// identifier/key pairs, and each scheme's key index naming one of the keys
/// (0 for the null scheme).
pub fn decode_suci_calc_info(c: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (a0, mut rest) = tlv::parse_one(c).ok()?;
    if a0.tag != 0xA0 || a0.value.is_empty() || a0.value.len() % 2 != 0 {
        return None;
    }
    let mut ids = Vec::new();
    if rest.first() == Some(&0xA1) {
        let (a1, r) = tlv::parse_one(rest).ok()?;
        rest = r;
        let mut v = a1.value;
        while !v.is_empty() {
            let (id, r) = tlv::parse_one(v).ok()?;
            let (key, r) = tlv::parse_one(r).ok()?;
            if id.tag != 0x80 || id.value.len() != 1 || key.tag != 0x81 || key.value.is_empty() {
                return None;
            }
            ids.push(id.value[0]);
            v = r;
        }
        // (an empty list, as pySim writes for the null scheme, is read: no scheme may use it)
    }
    if !rest.iter().all(|b| *b == 0xFF) {
        return None;
    }
    let mut schemes = Vec::new();
    for p in a0.value.chunks(2) {
        let (scheme, index) = (p[0], p[1] as usize);
        let ok = match scheme {
            SUCI_NULL => index == 0,
            _ => index >= 1 && index <= ids.len(),
        };
        if !ok {
            return None;
        }
        schemes.push(scheme);
    }
    Some((schemes, ids))
}

/// EF.Routing_Indicator (3GPP TS 31.102 §4.4.11.11): 1 to 4 digits, BCD with
/// the first digit in the low nibble, unused digits F, then 2 RFU bytes.
pub fn encode_routing_indicator(r: &str) -> Option<[u8; 4]> {
    if !(1..=4).contains(&r.len()) || !r.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut d = [0x0Fu8; 4];
    for (i, c) in r.bytes().enumerate() {
        d[i] = c - b'0';
    }
    Some([d[1] << 4 | d[0], d[3] << 4 | d[2], 0xFF, 0xFF])
}

/// The digits of EF.Routing_Indicator content: 1 to 4 digits, then only
/// filler nibbles (F); `None` for anything else.
pub fn decode_routing_indicator(c: &[u8]) -> Option<String> {
    if c.len() < 2 {
        return None;
    }
    let mut out = String::new();
    let mut ended = false;
    for b in &c[..2] {
        for n in [b & 0x0F, b >> 4] {
            match n {
                0..=9 if !ended => out.push((b'0' + n) as char),
                0x0F => ended = true,
                _ => return None,
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Set or clear service `n` (1-based) of EF.UST content.
fn set_service(ust: &mut Vec<u8>, n: usize, on: bool) {
    let (byte, bit) = ((n - 1) / 8, (n - 1) % 8);
    if ust.len() <= byte {
        // services past the end are not available
        ust.resize(byte + 1, 0x00);
    }
    if on {
        ust[byte] |= 1 << bit;
    } else {
        ust[byte] &= !(1 << bit);
    }
}

fn service(ust: &[u8], n: usize) -> bool {
    ust.get((n - 1) / 8).map(|b| b & (1 << ((n - 1) % 8)) != 0).unwrap_or(false)
}

/// One subscriber.  Key material is zeroized when dropped.
#[derive(Default)]
pub struct Subscriber {
    pub iccid: String,
    pub imsi: String,
    pub ki: Zeroizing<[u8; 16]>,
    pub opc: Zeroizing<[u8; 16]>,
    pub msisdn: Option<String>,
    pub impi: Option<String>,
    pub impu: Option<String>,
    /// Encoded PIN / PUK / ADM values (see [`encode_pin`], [`encode_puk`], [`encode_adm`]).
    pub pin1: Option<Zeroizing<[u8; 8]>>,
    pub pin2: Option<Zeroizing<[u8; 8]>>,
    pub puk1: Option<Zeroizing<[u8; 8]>>,
    pub puk2: Option<Zeroizing<[u8; 8]>>,
    pub adm1: Option<Zeroizing<[u8; 8]>>,
}

impl std::fmt::Debug for Subscriber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // no key material, PINs or PUKs
        f.debug_struct("Subscriber").field("iccid", &self.iccid).field("imsi", &self.imsi).finish_non_exhaustive()
    }
}

/// Encode a PIN (4 to 8 digits) as stored in a pinCodes PE: ASCII, padded with FF.
pub fn encode_pin(s: &str) -> Option<Zeroizing<[u8; 8]>> {
    if !(4..=8).contains(&s.len()) || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut v = Zeroizing::new([0xFFu8; 8]);
    v[..s.len()].copy_from_slice(s.as_bytes());
    Some(v)
}

/// Encode a PUK (8 digits).
pub fn encode_puk(s: &str) -> Option<Zeroizing<[u8; 8]>> {
    if s.len() != 8 {
        return None;
    }
    encode_pin(s)
}

/// Encode an ADM key: 4 to 8 digits (ASCII, like a PIN) or 16 hex digits (8 raw bytes).
pub fn encode_adm(s: &str) -> Option<Zeroizing<[u8; 8]>> {
    if s.len() == 16 {
        let mut v = Zeroizing::new([0u8; 8]);
        hex::decode_to_slice(s, &mut v[..]).ok()?;
        return Some(v);
    }
    encode_pin(s)
}

// ----------------------------------------------------------------- TLV editing

/// A constructed TLV as a list of its children's raw encodings.
struct Node {
    tag: u32,
    kids: Vec<(u32, Zeroizing<Vec<u8>>)>,
}

impl Node {
    fn parse(raw: &[u8]) -> Result<Node, BuildError> {
        let t = tlv::parse_exact(raw)?;
        Self::of(&t)
    }

    fn of(t: &Tlv<'_>) -> Result<Node, BuildError> {
        if !t.is_constructed() {
            return err("base profile: unexpected primitive element");
        }
        let mut kids = Vec::new();
        for c in t.children() {
            let c = c?;
            kids.push((c.tag, Zeroizing::new(c.raw.to_vec())));
        }
        Ok(Node { tag: t.tag, kids })
    }

    fn pos(&self, tag: u32) -> Option<usize> {
        self.kids.iter().position(|(t, _)| *t == tag)
    }

    fn get(&self, tag: u32) -> Option<&[u8]> {
        self.pos(tag).map(|i| self.kids[i].1.as_slice())
    }

    /// Replace the child with `tag`, or insert it before the first child that
    /// comes after it in `order` (tags in definition order).
    fn put(&mut self, tag: u32, raw: Vec<u8>, order: &[u32]) {
        let raw = Zeroizing::new(raw);
        if let Some(i) = self.pos(tag) {
            self.kids[i].1 = raw;
            return;
        }
        let rank = |t: u32| order.iter().position(|o| *o == t).unwrap_or(usize::MAX);
        let mine = rank(tag);
        let at = self.kids.iter().position(|(t, _)| rank(*t) > mine).unwrap_or(self.kids.len());
        self.kids.insert(at, (tag, raw));
    }

    fn remove(&mut self, tag: u32) {
        self.kids.retain(|(t, _)| *t != tag);
    }

    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let parts: Vec<&[u8]> = self.kids.iter().map(|(_, r)| r.as_slice()).collect();
        Zeroizing::new(tlv::tlv_parts(self.tag, &parts))
    }
}

/// Fcp fields in definition order (they carry explicit, unordered tags).
const FCP_ORDER: [u32; 10] = [0x82, 0x83, 0x84, 0x8A, 0x8B, 0x80, 0xC6, 0x88, 0xA5, 0xC7];

/// The shape of a template file being written.
#[derive(Clone, Copy)]
enum Shape {
    /// Transparent; the template's default size (if any).
    Transparent(Option<usize>),
    /// Linear fixed; the template's default record length and number of records.
    Linear(Option<usize>, usize),
}

/// Minimal big-endian encoding of a size (no leading zero bytes).
fn size_bytes(n: usize) -> Vec<u8> {
    let b = (n as u32).to_be_bytes();
    let start = b.iter().position(|x| *x != 0).unwrap_or(3);
    b[start..].to_vec()
}

fn be(v: &[u8]) -> usize {
    v.iter().fold(0usize, |a, b| (a << 8) | *b as usize)
}

/// A file size of the base (at most two bytes: the files written here are small).
fn file_size(v: &[u8]) -> Result<usize, BuildError> {
    if v.len() > 2 {
        return err("the base profile declares a file larger than 65535 bytes");
    }
    Ok(be(v))
}

/// Record length and number of records of a linear file descriptor (`82`:
/// descriptor byte, coding byte, record length, optionally the number of records).
fn record_geometry(desc: &[u8]) -> Option<(usize, Option<usize>)> {
    // linear fixed (TS 102 221 file descriptor byte: b8 0, b3..b1 010)
    if desc.first().map(|b| b & 0xBF != 0x02).unwrap_or(true) {
        return None;
    }
    match desc.len() {
        4 => Some((be(&desc[2..4]), None)),
        5 if desc[4] > 0 => Some((be(&desc[2..4]), Some(desc[4] as usize))),
        _ => None,
    }
}

/// The record length and count of a linear file of a template PE (its
/// descriptor, else the template's defaults).
fn linear_shape(file: &Node, what: &str, default_len: Option<usize>, default_n: usize) -> Result<(usize, usize), BuildError> {
    let fcp = file.get(0xA1).map(Node::parse).transpose()?;
    let desc = fcp.as_ref().and_then(|f| f.get(0x82)).map(|r| tlv::parse_exact(r).map(|t| t.value.to_vec())).transpose()?;
    let size = match fcp.as_ref().and_then(|f| f.get(0x80)) {
        Some(r) => Some(file_size(tlv::parse_exact(r)?.value)?),
        None => None,
    };
    let (len, count) = match desc {
        Some(d) => record_geometry(&d).ok_or_else(|| BuildError(format!("{what} of the base profile is not a linear fixed file")))?,
        None => (default_len.ok_or_else(|| BuildError(format!("the base profile does not give the record length of {what}")))?, None),
    };
    if len == 0 {
        return err(format!("{what} of the base profile has records of 0 bytes"));
    }
    Ok((len, size.map(|s| s / len).or(count).unwrap_or(default_n).max(1)))
}

/// Write a file of a template PE: keep its descriptor, replace all of its
/// content.  Transparent: `records` is one block, padded with FF to the file
/// size (the size grows if it is too small).  Linear fixed: one block per
/// record, each padded to the record length (which grows if needed, up to
/// 255); the remaining records are cleared.
fn write_file(raw: &[u8], what: &str, shape: Shape, records: &[Vec<u8>]) -> Result<Vec<u8>, BuildError> {
    let mut file = Node::parse(raw)?;
    if file.pos(0x80).is_some() {
        return err(format!("the base profile does not create {what}"));
    }
    let mut fcp = match file.get(0xA1) {
        Some(f) => Node::parse(f)?,
        None => Node { tag: 0xA1, kids: Vec::new() },
    };
    let declared_size = match fcp.get(0x80) {
        Some(r) => Some(file_size(tlv::parse_exact(r)?.value)?),
        None => None,
    };
    let content = match shape {
        Shape::Transparent(default) => {
            let data = records.concat();
            let size = declared_size.or(default).ok_or_else(|| BuildError(format!("the base profile does not give the size of {what}")))?;
            let size = size.max(data.len());
            if size > 0xFFFF {
                return err(format!("{what} would be too large"));
            }
            if Some(size) != declared_size.or(default) {
                fcp.put(0x80, tlv::tlv(0x80, &size_bytes(size)), &FCP_ORDER);
            }
            let mut c = data;
            c.resize(size, 0xFF);
            c
        }
        Shape::Linear(default_len, default_n) => {
            let desc = fcp.get(0x82).map(|r| tlv::parse_exact(r).map(|t| t.value.to_vec())).transpose()?;
            let (rec_len, n) = linear_shape(&file, what, default_len, default_n)?;
            if records.len() > n {
                return err(format!("{what} has {n} record(s) in the base profile, {} needed", records.len()));
            }
            let need = records.iter().map(|r| r.len()).max().unwrap_or(0);
            let rec_len2 = rec_len.max(need);
            if rec_len2 > 255 {
                return err(format!("a record of {what} would be longer than 255 bytes"));
            }
            if rec_len2 * n > 0xFFFF {
                return err(format!("{what} would be too large"));
            }
            // the descriptor and the size describe what is written
            let count_in_desc = desc.as_ref().map(|d| d.len() == 5).unwrap_or(false);
            if rec_len2 != rec_len || (count_in_desc && desc.as_ref().map(|d| d[4] as usize) != Some(n)) || declared_size.map(|s| s != rec_len2 * n).unwrap_or(false) {
                let (fdb, dcb) = match desc.as_deref() {
                    Some(d) if d.len() >= 2 => (d[0], d[1]),
                    _ => (0x42, 0x21),
                };
                let mut d = vec![fdb, dcb, 0x00, rec_len2 as u8];
                if count_in_desc && n <= 254 {
                    d.push(n as u8);
                }
                fcp.put(0x82, tlv::tlv(0x82, &d), &FCP_ORDER);
                fcp.put(0x80, tlv::tlv(0x80, &size_bytes(rec_len2 * n)), &FCP_ORDER);
            }
            let mut c = Vec::with_capacity(rec_len2 * n);
            for i in 0..n {
                let mut r = records.get(i).cloned().unwrap_or_default();
                r.resize(rec_len2, 0xFF);
                c.extend_from_slice(&r);
            }
            c
        }
    };
    // the whole content is written: a fill or repeat pattern no longer applies
    if let Some(prop) = fcp.get(0xA5).map(Node::parse).transpose()? {
        let mut prop = prop;
        prop.remove(0xC1);
        prop.remove(0xC2);
        if prop.kids.is_empty() {
            fcp.remove(0xA5);
        } else {
            fcp.put(0xA5, prop.encode().to_vec(), &FCP_ORDER);
        }
    }
    // descriptor, then one write of the whole content
    let mut out: Vec<(u32, Zeroizing<Vec<u8>>)> = Vec::new();
    if !fcp.kids.is_empty() {
        out.push((0xA1, fcp.encode()));
    }
    out.push((0x83, Zeroizing::new(tlv::tlv(0x83, &content))));
    file.kids = out;
    Ok(file.encode().to_vec())
}

/// The content of a file written once, in full, at offset 0 (if so).
fn plain_content(raw: &[u8]) -> Result<Option<Vec<u8>>, BuildError> {
    let file = Node::parse(raw)?;
    let mut fills = file.kids.iter().filter(|(t, _)| *t == 0x82 || *t == 0x83);
    match (fills.next(), fills.next()) {
        (Some((0x83, r)), None) => Ok(Some(tlv::parse_exact(r)?.value.to_vec())),
        _ => Ok(None),
    }
}

/// Check that a file of a template PE is the file the builder takes it for:
/// created, an explicit file ID is `fid`, an explicit descriptor is a
/// transparent EF, no link to another file, a declared size is `size` (when
/// given).  Returns whether it is activated (LCSI).
fn check_transparent(raw: &[u8], what: &str, fid: [u8; 2], size: Option<usize>) -> Result<bool, BuildError> {
    let file = Node::parse(raw)?;
    if file.pos(0x80).is_some() {
        return err(format!("the base profile does not create {what}"));
    }
    let Some(fcp) = file.get(0xA1).map(Node::parse).transpose()? else { return Ok(true) };
    let val = |n: &Node, t: u32| -> Result<Option<Vec<u8>>, BuildError> { Ok(n.get(t).map(tlv::parse_exact).transpose()?.map(|x| x.value.to_vec())) };
    if let Some(f) = val(&fcp, 0x83)? {
        if f != fid {
            return err(format!("the base profile's {what} has file ID {} instead of {}", hex::encode_upper(&f), hex::encode_upper(fid)));
        }
    }
    if let Some(d) = val(&fcp, 0x82)? {
        if d.first().map(|b| b & 0xBF != 0x01).unwrap_or(true) {
            return err(format!("the base profile's {what} is not a transparent file"));
        }
    }
    let prop = fcp.get(0xA5).map(Node::parse).transpose()?;
    if fcp.get(0xC7).is_some() || prop.as_ref().map(|p| p.get(0xC7).is_some()).unwrap_or(false) {
        return err(format!("the base profile's {what} is a link to another file"));
    }
    if let (Some(want), Some(s)) = (size, val(&fcp, 0x80)?) {
        if file_size(&s)? != want {
            return err(format!("the base profile's {what} is not {want} bytes"));
        }
    }
    // LCSI: 05 / 07 activated, 04 / 06 deactivated
    Ok(!matches!(val(&fcp, 0x8A)?.as_deref(), Some([0x04]) | Some([0x06])))
}

/// Mark a PE mandated (an eUICC must not skip it); returns whether it changed.
fn mandate(pe: &mut Node) -> Result<bool, BuildError> {
    let mut h = Node::parse(pe.get(0xA0).ok_or_else(|| BuildError("base profile: an element without its header".into()))?)?;
    if h.pos(0x80).is_some() {
        return Ok(false);
    }
    h.put(0x80, tlv::tlv(0x80, &[]), &[0x80, 0x81]);
    pe.put(0xA0, h.encode().to_vec(), &[]);
    Ok(true)
}

/// The template's size of ADF.USIM/EF.UST (SAIP: 14 bytes in template
/// 2.23.143.1.2.4, 17 in its later versions); `None` if not known.
fn ust_template_size(usim: &Node) -> Result<Option<usize>, BuildError> {
    let Some(t) = usim.get(0x81) else { return Ok(None) };
    let oid = tlv::oid_to_string(tlv::parse_exact(t)?.value).unwrap_or_default();
    Ok(match oid.as_str() {
        "2.23.143.1.2.4" => Some(14),
        o if o.starts_with("2.23.143.1.2.4.") => Some(17),
        _ => None,
    })
}

/// EF.UST content: the template has no default value, so what the base does
/// not write is FF (as a file is created).  `None` when its size is not known.
fn ust_content(usim: &Node, f: &[u8]) -> Result<Option<Vec<u8>>, BuildError> {
    effective_content(f, ust_template_size(usim)?, None)
}

/// The content a file of a template PE ends up with: its size from the
/// descriptor (or `default_size`), the fill or repeat pattern (or the
/// template's `default_value`, or FF), then each fill at its offset.  `None`
/// when that cannot be told.
fn effective_content(raw: &[u8], default_size: Option<usize>, default_value: Option<&[u8]>) -> Result<Option<Vec<u8>>, BuildError> {
    let file = Node::parse(raw)?;
    if file.pos(0x80).is_some() {
        return Ok(None);
    }
    let fd = file.get(0xA1).map(Node::parse).transpose()?;
    let size = match fd.as_ref().and_then(|f| f.get(0x80)) {
        Some(r) => file_size(tlv::parse_exact(r)?.value)?,
        None => match default_size {
            Some(s) => s,
            None => return Ok(None),
        },
    };
    // the template's default content, unless the descriptor gives a pattern
    let mut buf = vec![0xFFu8; size];
    if let Some(d) = default_value {
        let n = d.len().min(size);
        buf[..n].copy_from_slice(&d[..n]);
    }
    if let Some(prop) = fd.as_ref().and_then(|f| f.get(0xA5)).map(Node::parse).transpose()? {
        if let Some(p) = prop.get(0xC1).map(tlv::parse_exact).transpose()?.map(|t| t.value.to_vec()).filter(|p| !p.is_empty()) {
            // fill pattern: the pattern, then its last byte repeated
            for (i, b) in buf.iter_mut().enumerate() {
                *b = p[i.min(p.len() - 1)];
            }
        } else if let Some(p) = prop.get(0xC2).map(tlv::parse_exact).transpose()?.map(|t| t.value.to_vec()).filter(|p| !p.is_empty()) {
            for (i, b) in buf.iter_mut().enumerate() {
                *b = p[i % p.len()];
            }
        }
    }
    let mut pos = 0usize;
    for (tag, r) in &file.kids {
        let v = tlv::parse_exact(r)?.value;
        match *tag {
            0x82 => pos = pos.saturating_add(usize::try_from(tlv::decode_int(v)?).map_err(|_| BuildError("base profile: negative file offset".into()))?),
            0x83 => {
                let end = pos.checked_add(v.len()).filter(|e| *e <= size).ok_or_else(|| BuildError("base profile: a file is written past its end".into()))?;
                buf[pos..end].copy_from_slice(v);
                pos = end;
            }
            _ => {}
        }
    }
    Ok(Some(buf))
}

// ----------------------------------------------------------------- encodings

/// GSM 7-bit default alphabet code of a character that has one (unpacked), or `None`.
fn gsm7(c: char) -> Option<u8> {
    match c {
        'A'..='Z' | 'a'..='z' | '0'..='9' | ' ' | '!' | '"' | '#' | '%' | '&' | '\'' | '(' | ')' | '*' | '+' | ',' | '-' | '.' | '/' | ':' | ';' | '<' | '=' | '>' | '?' => Some(c as u8),
        '@' => Some(0x00),
        '$' => Some(0x02),
        '_' => Some(0x11),
        _ => None,
    }
}

/// EF.SPN (TS 31.102 §4.2.12): display condition, then the name (GSM
/// default alphabet, or UCS2 with the 0x80 prefix), padded with FF.
pub fn encode_spn(name: &str) -> Option<Vec<u8>> {
    let mut v = vec![0x00];
    if let Some(g) = name.chars().map(gsm7).collect::<Option<Vec<u8>>>() {
        if g.len() > 16 {
            return None;
        }
        v.extend(g);
    } else {
        let u: Vec<u16> = name.encode_utf16().collect();
        if u.len() > 7 {
            return None;
        }
        v.push(0x80);
        for x in u {
            v.extend_from_slice(&x.to_be_bytes());
        }
    }
    v.resize(17, 0xFF);
    Some(v)
}

/// An MSISDN record (TS 31.102 §4.2.26 / TS 51.011): alpha identifier (FF),
/// BCD length, TON/NPI (international), number, CCP2 and Ext5 (FF).
fn msisdn_record(msisdn: &str, rec_len: usize) -> Result<Vec<u8>, BuildError> {
    let digits = msisdn.strip_prefix('+').unwrap_or(msisdn);
    if digits.is_empty() || digits.len() > 20 || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return err("MSISDN must be 1 to 20 digits (optionally with a leading +)");
    }
    let alpha = rec_len.checked_sub(14).ok_or_else(|| BuildError("EF.MSISDN records of the base profile are too short".into()))?;
    let mut r = vec![0xFF; alpha];
    let mut num = [0xFFu8; 10];
    for (i, d) in digits.bytes().enumerate() {
        let d = d - b'0';
        num[i / 2] = if i % 2 == 0 { (num[i / 2] & 0xF0) | d } else { (num[i / 2] & 0x0F) | (d << 4) };
    }
    r.push(1 + digits.len().div_ceil(2) as u8);
    r.push(0x91);
    r.extend_from_slice(&num);
    r.extend_from_slice(&[0xFF, 0xFF]);
    Ok(r)
}

/// A P-CSCF record (TS 31.103 §4.2.8): '80' L, address type, address.
fn pcscf_record(a: &str) -> Result<Vec<u8>, BuildError> {
    let v = match a.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => [&[0x01][..], &ip.octets()].concat(),
        Ok(std::net::IpAddr::V6(ip)) => [&[0x02][..], &ip.octets()].concat(),
        Err(_) => {
            if !valid_fqdn(a) {
                return err("P-CSCF must be a host name, an IPv4 or an IPv6 address");
            }
            [&[0x00][..], a.as_bytes()].concat()
        }
    };
    Ok(tlv::tlv(0x80, &v))
}

fn valid_fqdn(s: &str) -> bool {
    !s.is_empty() && s.len() <= 200 && s.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') && !l.starts_with('-') && !l.ends_with('-'))
}

/// A SIP/TEL URI or NAI for the ISIM files: printable ASCII, no spaces.
fn valid_ims_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 200 && s.bytes().all(|c| c.is_ascii_graphic())
}

/// The MCC and MNC of an IMSI.
fn plmn(imsi: &str, mnc_len: u8) -> (&str, &str) {
    (&imsi[..3], &imsi[3..3 + mnc_len as usize])
}

/// The IMS home domain derived from the IMSI (TS 23.003 §13.2).
pub fn derived_ims_domain(imsi: &str, mnc_len: u8) -> String {
    let (mcc, mnc) = plmn(imsi, mnc_len);
    format!("ims.mnc{mnc:0>3}.mcc{mcc}.3gppnetwork.org")
}

// ----------------------------------------------------------------- the base

/// What a base profile provides (for checking a template and showing it).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BaseInfo {
    pub iccid: String,
    pub profile_type: Option<String>,
    /// Network access applications: "usim", "isim", "csim".
    pub apps: Vec<&'static str>,
    /// Algorithms of the akaParameter PEs ("milenage", "tuak", "usim-test", "mapped").
    pub algorithms: Vec<&'static str>,
    /// MNC length and UE operation mode from ADF.USIM/EF.AD, when written plainly.
    pub mnc_len: Option<u8>,
    pub operation_mode: Option<u8>,
    pub has_msisdn_file: bool,
    pub has_pcscf_file: bool,
    pub has_spn_file: bool,
    /// Key references found in the PIN and PUK PEs.
    pub pins: Vec<i64>,
    pub puks: Vec<i64>,
    pub size: usize,
    /// DF.5GS with EF.SUCI_Calc_Info and EF.Routing_Indicator (SUCI settings need them).
    pub has_suci_files: bool,
    /// DF.SAIP with the USIM's EF.SUCI_Calc_Info (a SUCI computed by the USIM needs it).
    pub has_usim_suci_file: bool,
    /// The base's SUCI protection schemes (0 null, 1 Profile A, 2 Profile B) and
    /// home network key identifiers, when they can be read.
    pub suci_schemes: Vec<u8>,
    pub suci_key_ids: Vec<u8>,
    /// EF.UST services 124 (subscription identifier privacy) and 125 (SUCI
    /// computed by the USIM), when the base writes EF.UST.
    pub suci_services: Option<(bool, bool)>,
    pub routing_indicator: Option<String>,
    /// File management writes EF.UST or a SUCI file: SUCI settings cannot be applied.
    pub gfm_writes_suci: bool,
}

const PE_PIN: u32 = 0xA2;
const PE_PUK: u32 = 0xA3;
const PE_AKA: u32 = 0xA4;
const PE_MF: u32 = 0xB0;
const PE_CSIM: u32 = 0xB9;
const PE_CDMA: u32 = 0xA5;
const PE_IOT: u32 = 0xBF20;
const PE_DF_5GS: u32 = 0xBC;
const PE_DF_SAIP: u32 = 0xBD;

// fields of the template PEs (automatic tags: [n] constructed)
const MF_ICCID: u32 = 0xA4;
const MF_DIR: u32 = 0xA5;
const USIM_IMSI: u32 = 0xA3;
const USIM_UST: u32 = 0xA8;
const DF5GS_SUCI: u32 = 0xA9;
const DF5GS_ROUTING: u32 = 0xAC;
const DFSAIP_SUCI: u32 = 0xA3;
/// SAIP template default of DF.5GS/EF.Routing_Indicator (routing indicator 0).
const ROUTING_DEFAULT: [u8; 4] = [0xF0, 0xFF, 0xFF, 0xFF];
const USIM_SPN: u32 = 0xAD;
const USIM_ACC: u32 = 0xB2;
const USIM_AD: u32 = 0xB5;
const OPTUSIM_MSISDN: u32 = 0xA7;
const ISIM_IMPI: u32 = 0xA3;
const ISIM_IMPU: u32 = 0xA4;
const ISIM_DOMAIN: u32 = 0xA5;
const ISIM_AD: u32 = 0xA7;
/// SAIP template default of ADF.USIM/EF.AD (normal operation, MNC length 2).
const USIM_AD_DEFAULT: [u8; 4] = [0x00, 0x00, 0x00, 0x02];
const OPTISIM_PCSCF: u32 = 0xA2;

/// The PIN or PUK entries of a pinCodes / pukCodes PE: (key reference, entry raw).
fn code_list(pe: &Node) -> Result<Option<Node>, BuildError> {
    let Some(a1) = pe.get(0xA1) else { return Ok(None) };
    let a1 = Node::parse(a1)?;
    if pe.tag == PE_PIN {
        // CHOICE { pinconfig [0] SEQUENCE OF, filePath [1] }
        match a1.get(0xA0) {
            Some(list) => Ok(Some(Node::parse(list)?)),
            None => Ok(None),
        }
    } else {
        Ok(Some(a1))
    }
}

fn key_ref(entry: &[u8]) -> Result<i64, BuildError> {
    let e = Node::parse(entry)?;
    let r = e.get(0x80).ok_or_else(|| BuildError("base profile: a PIN or PUK has no key reference".into()))?;
    Ok(tlv::decode_int(tlv::parse_exact(r)?.value)?)
}

fn algorithm_of(pe: &Node) -> Result<&'static str, BuildError> {
    let Some(cfg) = pe.get(0xA1) else { return Ok("unknown") };
    let cfg = Node::parse(cfg)?;
    if cfg.get(0xA0).is_some() {
        return Ok("mapped");
    }
    let Some(p) = cfg.get(0xA1) else { return Ok("unknown") };
    let p = Node::parse(p)?;
    let id = match p.get(0x80) {
        Some(r) => tlv::decode_int(tlv::parse_exact(r)?.value)?,
        None => return Ok("unknown"),
    };
    Ok(match id {
        1 => "milenage",
        2 => "tuak",
        3 => "usim-test",
        _ => "unknown",
    })
}

/// Whether a file of a template PE is created (no `doNotCreate`).
fn file_present(raw: &[u8]) -> Result<bool, BuildError> {
    Ok(Node::parse(raw)?.pos(0x80).is_none())
}

/// Look at a base profile: what it has and whether it can be built from.
pub fn inspect(base: &[u8]) -> Result<BaseInfo, BuildError> {
    let header = saip::parse_header(base)?;
    let mut info = BaseInfo { iccid: header.iccid, profile_type: header.profile_type, size: base.len(), ..Default::default() };
    let pes = saip::split_pes(base)?;
    if pes.len() > saip::MAX_PES {
        return err("base profile has too many elements");
    }
    // (the CSIM's own elements are left out of built profiles)
    let csim = csim_plan(&pes)?;
    let present = |n: &Node, tag: u32| -> Result<bool, BuildError> { n.get(tag).map(file_present).transpose().map(|p| p.unwrap_or(false)) };
    // the SUCI configuration of the phone's copy (DF.5GS) and of the USIM's (DF.SAIP)
    let (mut me_copy, mut usim_copy) = (None::<Vec<u8>>, None::<Vec<u8>>);
    for (i, pe) in pes.iter().enumerate() {
        if pe.tag == PE_CSIM {
            info.apps.push("csim");
        }
        if pe.tag == PE_IOT || pe.tag == PE_IOT + 1 {
            return err("base profiles with IoT minimal profile elements are not supported");
        }
        if csim.remove.contains(&i) {
            continue;
        }
        match pe.tag {
            PE_USIM => {
                if !info.apps.contains(&"usim") {
                    info.apps.push("usim");
                }
                let n = Node::of(pe)?;
                if let Some(ad) = n.get(USIM_AD) {
                    if let Some(c) = effective_content(ad, Some(4), Some(&USIM_AD_DEFAULT))? {
                        if c.len() >= 4 {
                            info.mnc_len = Some(c[3] & 0x0F);
                            info.operation_mode = Some(c[0]);
                        }
                    }
                }
                info.has_spn_file |= present(&n, USIM_SPN)?;
                if let Some(ust) = n.get(USIM_UST).map(|f| ust_content(&n, f)).transpose()?.flatten() {
                    info.suci_services = Some((service(&ust, 124), service(&ust, 125)));
                }
            }
            PE_DF_5GS => {
                let n = Node::of(pe)?;
                info.has_suci_files = present(&n, DF5GS_SUCI)? && present(&n, DF5GS_ROUTING)?;
                me_copy = n.get(DF5GS_SUCI).map(|f| effective_content(f, None, None)).transpose()?.flatten();
                if let Some(c) = n.get(DF5GS_ROUTING).map(|f| effective_content(f, Some(4), Some(&ROUTING_DEFAULT))).transpose()?.flatten() {
                    info.routing_indicator = decode_routing_indicator(&c);
                }
            }
            PE_DF_SAIP => {
                let n = Node::of(pe)?;
                info.has_usim_suci_file = present(&n, DFSAIP_SUCI)?;
                usim_copy = n.get(DFSAIP_SUCI).map(|f| effective_content(f, None, None)).transpose()?.flatten();
            }
            PE_ISIM => info.apps.push("isim"),
            PE_OPT_USIM => info.has_msisdn_file |= present(&Node::of(pe)?, OPTUSIM_MSISDN)?,
            PE_OPT_ISIM => info.has_pcscf_file |= present(&Node::of(pe)?, OPTISIM_PCSCF)?,
            PE_AKA => info.algorithms.push(algorithm_of(&Node::of(pe)?)?),
            PE_PIN | PE_PUK => {
                if let Some(list) = code_list(&Node::of(pe)?)? {
                    for (_, e) in &list.kids {
                        let r = key_ref(e)?;
                        let v = if pe.tag == PE_PIN { &mut info.pins } else { &mut info.puks };
                        if !v.contains(&r) {
                            v.push(r);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if !info.apps.contains(&"usim") {
        return err("the base profile has no USIM");
    }
    // the copy in use: the USIM's when it computes the SUCI (services 124 and 125)
    let active = if info.suci_services == Some((true, true)) { usim_copy } else { me_copy };
    if let Some((schemes, ids)) = active.as_deref().and_then(decode_suci_calc_info) {
        (info.suci_schemes, info.suci_key_ids) = (schemes, ids);
    }
    // no genericFileManagement may write what the builder personalises
    // (links, of template elements or created by file management, are followed)
    let adfs = adf_fids(&pes)?;
    let watched = Watched { ef_dir: csim.aid.is_some(), suci: false };
    let mut links = template_links(&pes, &csim.remove, &adfs, watched)?;
    for (i, pe) in pes.iter().enumerate() {
        if pe.tag == saip::PE_GFM && !csim.remove.contains(&i) && gfm_writes_personalised(pe, &adfs, watched, &mut links)? {
            return err("the base profile writes a personalised file (ICCID, IMSI, ACC, AD, SPN, MSISDN or an ISIM identity) through genericFileManagement: not supported");
        }
    }
    // the same with EF.UST and the SUCI files (written only with SUCI settings)
    let watched = Watched { suci: true, ..watched };
    info.gfm_writes_suci = match template_links(&pes, &csim.remove, &adfs, watched) {
        Err(_) => true,
        Ok(mut links) => {
            let mut writes = false;
            for (i, pe) in pes.iter().enumerate() {
                if pe.tag == saip::PE_GFM && !csim.remove.contains(&i) && gfm_writes_personalised(pe, &adfs, watched, &mut links)? {
                    writes = true;
                    break;
                }
            }
            writes
        }
    };
    if !info.algorithms.iter().any(|a| *a != "mapped") {
        return err("the base profile has no authentication (akaParameter) element for Ki and OPc");
    }
    Ok(info)
}

// ----------------------------------------------------------------- building

/// Key references (PINConfiguration / PUKConfiguration).
const PIN1: i64 = 0x01;
const PIN2: i64 = 0x81;
const ADM1: i64 = 0x0A;
const PUK1: i64 = 0x01;
const PUK2: i64 = 0x81;

/// Set the value ([1]) of the entries of a PIN or PUK PE with the given key
/// references; returns which references were found.
fn set_codes(raw: &[u8], values: &[(i64, &[u8; 8])]) -> Result<(Zeroizing<Vec<u8>>, Vec<i64>), BuildError> {
    let mut pe = Node::parse(raw)?;
    let mut found = Vec::new();
    let Some(mut list) = code_list(&pe)? else { return Ok((Zeroizing::new(raw.to_vec()), found)) };
    for (_, e) in list.kids.iter_mut() {
        let r = key_ref(e)?;
        if let Some((_, v)) = values.iter().find(|(k, _)| *k == r) {
            let mut entry = Node::parse(e)?;
            if entry.pos(0x81).is_none() {
                return err("base profile: a PIN or PUK has no value");
            }
            entry.put(0x81, tlv::tlv(0x81, &v[..]), &[]);
            *e = entry.encode();
            found.push(r);
        }
    }
    if found.is_empty() {
        return Ok((Zeroizing::new(raw.to_vec()), found));
    }
    let list = list.encode();
    let a1 = if pe.tag == PE_PIN {
        let mut a1 = Node::parse(pe.get(0xA1).unwrap())?;
        a1.put(0xA0, list.to_vec(), &[]);
        a1.encode()
    } else {
        list
    };
    pe.put(0xA1, a1.to_vec(), &[]);
    Ok((pe.encode(), found))
}

/// Write Ki and OPc into an akaParameter PE (switching it to Milenage with
/// the standard constants if it used another algorithm).  `Ok(None)`: the PE
/// maps to another application's parameters.
fn set_aka(raw: &[u8], ki: &[u8; 16], opc: &[u8; 16]) -> Result<Option<Zeroizing<Vec<u8>>>, BuildError> {
    let mut pe = Node::parse(raw)?;
    let Some(cfg) = pe.get(0xA1) else { return err("base profile: akaParameter without algorithm configuration") };
    let mut cfg = Node::parse(cfg)?;
    let Some(p) = cfg.get(0xA1) else { return Ok(None) };
    let mut p = Node::parse(p)?;
    let alg = match p.get(0x80) {
        Some(r) => tlv::decode_int(tlv::parse_exact(r)?.value)?,
        None => return err("base profile: akaParameter without algorithm"),
    };
    if alg != 1 {
        // Milenage with the default rotation and XOR constants (omitted: DEFAULT)
        p.put(0x80, tlv::tlv(0x80, &[1]), &[]);
        p.put(0x81, tlv::tlv(0x81, &[0x00]), &[0x80, 0x81]);
        p.remove(0x84);
        p.remove(0x85);
        p.remove(0x87);
    }
    p.put(0x82, tlv::tlv(0x82, &ki[..]), &[0x80, 0x81, 0x82]);
    p.put(0x83, tlv::tlv(0x83, &opc[..]), &[0x80, 0x81, 0x82, 0x83]);
    cfg.put(0xA1, p.encode().to_vec(), &[]);
    pe.put(0xA1, cfg.encode().to_vec(), &[]);
    Ok(Some(pe.encode()))
}

/// ProfileHeader: the ICCID, and Milenage (not the replaced algorithms)
/// among the mandatory services.
fn set_header(raw: &[u8], iccid: &[u8; 10], milenage: bool, no_csim: bool, suci: Option<&Suci>, templates: &[Vec<u8>]) -> Result<Vec<u8>, BuildError> {
    let mut h = Node::parse(raw)?;
    if h.pos(0x83).is_none() {
        return err("base profile: header without ICCID");
    }
    h.put(0x83, tlv::tlv(0x83, iccid), &[]);
    if no_csim {
        if let Some(s) = h.get(0xA5) {
            // csim [3], cave [6], multiple-csim [15]
            let mut s = Node::parse(s)?;
            for t in [0x83, 0x86, 0x8F] {
                s.remove(t);
            }
            h.put(0xA5, s.encode().to_vec(), &[]);
        }
        if let Some(l) = h.get(0xA6) {
            // the CSIM file system templates (2.23.143.1.2.10 and .11, and their versions)
            let mut l = Node::parse(l)?;
            l.kids.retain(|(_, raw)| {
                let oid = tlv::parse_exact(raw).ok().and_then(|t| tlv::oid_to_string(t.value).ok()).unwrap_or_default();
                !["2.23.143.1.2.10", "2.23.143.1.2.11"].iter().any(|p| oid == *p || oid.starts_with(&format!("{p}.")))
            });
            h.put(0xA6, l.encode().to_vec(), &[]);
        }
    }
    if let Some(su) = suci {
        // get-identity [21], profile-a-x25519 [22], profile-b-p256 [23]: what the
        // eUICC must do when its USIM computes the SUCI, and only then
        match (h.get(0xA5).map(Node::parse).transpose()?, su.by_usim) {
            (Some(mut s), by_usim) => {
                for t in [0x95, 0x96, 0x97] {
                    s.remove(t);
                }
                if by_usim {
                    let order: Vec<u32> = (0x80..=0x9E).collect();
                    s.put(0x95, tlv::tlv(0x95, &[]), &order);
                    let profile = if su.scheme == SUCI_PROFILE_A { 0x96 } else { 0x97 };
                    s.put(profile, tlv::tlv(profile, &[]), &order);
                }
                h.put(0xA5, s.encode().to_vec(), &[]);
            }
            (None, true) => return err("base profile: header without mandatory services (a SUCI computed by the USIM needs them)"),
            (None, false) => {}
        }
    }
    // eUICC-Mandatory-GFSTEList: the templates of elements made mandatory
    if !templates.is_empty() {
        let mut l = match h.get(0xA6) {
            Some(l) => Node::parse(l)?,
            None => Node { tag: 0xA6, kids: Vec::new() },
        };
        for oid in templates {
            let entry = tlv::tlv(0x06, oid);
            if !l.kids.iter().any(|(_, r)| r.as_slice() == entry.as_slice()) {
                l.kids.push((0x06, Zeroizing::new(entry)));
            }
        }
        h.put(0xA6, l.encode().to_vec(), &[0x80, 0x81, 0x82, 0x83, 0x84, 0xA5, 0xA6]);
    }
    if milenage {
        if let Some(s) = h.get(0xA5) {
            let mut s = Node::parse(s)?;
            // milenage [4]; tuak128 [5], tuak256 [16], usim-test-algorithm [17] no longer used
            for t in [0x85, 0x90, 0x91] {
                s.remove(t);
            }
            // (automatic tags: definition order is tag number order)
            s.put(0x84, tlv::tlv(0x84, &[]), &(0x80..=0x9E).collect::<Vec<u32>>());
            h.put(0xA5, s.encode().to_vec(), &[]);
        }
    }
    Ok(h.encode().to_vec())
}

/// Write `sub` (with the carrier settings) into a copy of `base`.
pub fn build(base: &[u8], carrier: &Carrier, sub: &Subscriber) -> Result<Zeroizing<Vec<u8>>, BuildError> {
    build_with(base, &inspect(base)?, carrier, sub)
}

/// [`build`] with the base already inspected (many subscribers, one base).
pub fn build_with(base: &[u8], info: &BaseInfo, carrier: &Carrier, sub: &Subscriber) -> Result<Zeroizing<Vec<u8>>, BuildError> {
    if base.len() != info.size {
        return err("the base profile does not match its inspection");
    }
    if !is_valid_iccid(&sub.iccid) {
        return err("ICCID must be 19 or 20 digits");
    }
    let ef_imsi = encode_ef_imsi(&sub.imsi).filter(|_| sub.imsi.len() >= 6).ok_or_else(|| BuildError("IMSI must be 6 to 15 digits".into()))?;
    let iccid_plain = iccid_to_plain_bcd(&sub.iccid)?;
    let iccid_swapped = iccid_to_bcd(&sub.iccid)?;
    let mnc_len = carrier.mnc_len.or(info.mnc_len).filter(|n| *n == 2 || *n == 3).unwrap_or(2);
    if sub.imsi.len() < 3 + mnc_len as usize {
        return err("IMSI is too short for its MCC and MNC");
    }
    if let Some(s) = &carrier.spn {
        if encode_spn(s).is_none() {
            return err("SPN is too long (16 GSM characters, or 7 others)");
        }
    }
    let domain = match &carrier.ims_domain {
        Some(d) if !valid_fqdn(d) => return err("IMS domain must be a host name"),
        Some(d) => d.clone(),
        None => derived_ims_domain(&sub.imsi, mnc_len),
    };
    let impi = sub.impi.clone().unwrap_or_else(|| format!("{}@{domain}", sub.imsi));
    let impu = sub.impu.clone().unwrap_or_else(|| format!("sip:{}@{domain}", sub.imsi));
    if !valid_ims_id(&impi) || !valid_ims_id(&impu) {
        return err("IMPI and IMPU must be printable ASCII without spaces, at most 200 characters");
    }
    if sub.impu.as_deref().map(|u| !(u.starts_with("sip:") || u.starts_with("tel:"))).unwrap_or(false) {
        return err("IMPU must be a sip: or tel: URI");
    }
    let mut impus = vec![tlv::tlv(0x80, impu.as_bytes())];
    if let (Some(m), None) = (&sub.msisdn, &sub.impu) {
        let digits = m.strip_prefix('+').unwrap_or(m);
        if !digits.is_empty() && digits.bytes().all(|c| c.is_ascii_digit()) {
            impus.push(tlv::tlv(0x80, format!("tel:+{digits}").as_bytes()));
        }
    }
    let pcscf: Vec<Vec<u8>> = carrier.pcscf.iter().map(|a| pcscf_record(a)).collect::<Result<_, _>>()?;
    if !pcscf.is_empty() && !info.has_pcscf_file {
        return err("P-CSCF addresses are set but the base profile has no ISIM EF.P-CSCF");
    }
    let acc = (1u16 << (sub.imsi.as_bytes()[sub.imsi.len() - 1] - b'0')).to_be_bytes();
    let suci_info = carrier.suci.as_ref().map(encode_suci_calc_info).transpose()?;
    let routing = match &carrier.routing_indicator {
        Some(r) => Some(encode_routing_indicator(r).ok_or_else(|| BuildError("the routing indicator must be 1 to 4 digits".into()))?),
        None => None,
    };
    if (suci_info.is_some() || routing.is_some()) && info.gfm_writes_suci {
        return err("the base profile writes EF.UST or a SUCI file through genericFileManagement: SUCI settings cannot be applied to it");
    }
    let by_usim = carrier.suci.as_ref().map(|s| s.by_usim).unwrap_or(false);
    let suci_settings = suci_info.is_some() || routing.is_some();

    let switches = info.algorithms.iter().any(|a| *a != "milenage" && *a != "mapped");
    let pes = saip::split_pes(base)?;
    // the CSIM (CDMA identities and keys) is not personalised: it is left out
    let csim = csim_plan(&pes)?;
    // which DF.5GS / DF.SAIP belongs to which USIM is not modelled: one of each
    if suci_settings && [PE_USIM, PE_DF_5GS, PE_DF_SAIP].iter().any(|t| pes.iter().filter(|p| p.tag == *t).count() > 1) {
        return err("SUCI settings need a base profile with one USIM (and one DF.5GS and DF.SAIP)");
    }
    // a routing indicator alone is used only when the base enables SUCI (service 124)
    if routing.is_some() && suci_info.is_none() && !matches!(info.suci_services, Some((true, _))) {
        return err("the base profile does not enable 5G SUCI (EF.UST service 124): a routing indicator alone would not be used; set SUCI too (a key, or the null scheme)");
    }
    // the template IDs of the 5G elements the settings make mandatory
    let mut templates = Vec::new();
    for p in pes.iter().filter(|p| (p.tag == PE_DF_5GS && suci_settings) || (p.tag == PE_DF_SAIP && by_usim)) {
        if let Some(t) = Node::of(p)?.get(0x81) {
            templates.push(tlv::parse_exact(t)?.value.to_vec());
        }
    }
    // the PUK of PIN1 and of PIN2: their unblocking references (else the usual ones)
    let refs = unblock_refs(&pes, &csim.remove)?;
    // (a base that names no unblocking PUK at all uses the usual references;
    // otherwise a PIN without one has no PUK)
    let puk_of = |given: bool, pin: i64, usual: i64, name: &str| -> Result<i64, BuildError> {
        if !given || refs.is_empty() {
            return Ok(usual);
        }
        let s: std::collections::BTreeSet<i64> = refs.iter().filter(|(p, _)| *p == pin).map(|(_, u)| *u).collect();
        match s.len() {
            0 => err(format!("{name} has no PUK in the base profile")),
            1 => Ok(s.into_iter().next().unwrap()),
            _ => err(format!("the {name} entries of the base profile name different PUKs")),
        }
    };
    let (puk1_ref, puk2_ref) = (puk_of(sub.puk1.is_some(), PIN1, PUK1, "PIN1")?, puk_of(sub.puk2.is_some(), PIN2, PUK2, "PIN2")?);
    // PUK2 must not change PIN1's PUK (whether PUK1 is given or not)
    let pin1_puk = puk_of(true, PIN1, PUK1, "PIN1").ok();
    if sub.puk2.is_some() && pin1_puk == Some(puk2_ref) {
        return err("PIN1 and PIN2 share one PUK in the base profile: give PUK1 only");
    }
    let mut out = Zeroizing::new(Vec::with_capacity(base.len() + 512));
    let (mut wrote_imsi, mut wrote_iccid, mut wrote_aka) = (false, false, false);
    let (mut wrote_5gs, mut wrote_saip) = (false, false);
    let mut pins_found = Vec::new();
    let mut puks_found = Vec::new();
    let pins: Vec<(i64, &[u8; 8])> = [(PIN1, &sub.pin1), (PIN2, &sub.pin2), (ADM1, &sub.adm1)].into_iter().filter_map(|(k, v)| v.as_ref().map(|v| (k, &**v))).collect();
    let puks: Vec<(i64, &[u8; 8])> = [(puk1_ref, &sub.puk1), (puk2_ref, &sub.puk2)].into_iter().filter_map(|(k, v)| v.as_ref().map(|v| (k, &**v))).collect();
    for (i, pe) in pes.iter().enumerate() {
        if csim.remove.contains(&i) {
            continue;
        }
        let edited: Option<Zeroizing<Vec<u8>>> = match pe.tag {
            PE_HEADER => Some(Zeroizing::new(set_header(pe.raw, &iccid_plain, switches, csim.aid.is_some(), carrier.suci.as_ref(), &templates)?)),
            PE_MF => {
                let mut n = Node::of(pe)?;
                let f = n.get(MF_ICCID).ok_or_else(|| BuildError("base profile: MF without EF.ICCID".into()))?;
                let f = write_file(f, "EF.ICCID", Shape::Transparent(Some(10)), &[iccid_swapped.to_vec()])?;
                n.put(MF_ICCID, f, &[]);
                // the CSIM's application record in EF.DIR
                if let (Some(aid), Some(dir)) = (&csim.aid, n.get(MF_DIR).map(|d| d.to_vec())) {
                    if let Some(f) = dir_without(&dir, aid)? {
                        n.put(MF_DIR, f, &[]);
                    }
                }
                wrote_iccid = true;
                Some(n.encode())
            }
            PE_USIM => {
                let mut n = Node::of(pe)?;
                let f = n.get(USIM_IMSI).ok_or_else(|| BuildError("base profile: USIM without EF.IMSI".into()))?;
                n.put(USIM_IMSI, write_file(f, "EF.IMSI", Shape::Transparent(Some(9)), std::slice::from_ref(&ef_imsi))?, &[]);
                if let Some(f) = n.get(USIM_ACC) {
                    n.put(USIM_ACC, write_file(f, "EF.ACC", Shape::Transparent(Some(2)), &[acc.to_vec()])?, &[]);
                }
                if carrier.mnc_len.is_some() || carrier.normal_mode {
                    match n.get(USIM_AD).map(|f| f.to_vec()) {
                        Some(f) => {
                            let mut ad = effective_content(&f, Some(4), Some(&USIM_AD_DEFAULT))?.filter(|c| c.len() >= 4).unwrap_or_else(|| USIM_AD_DEFAULT.to_vec());
                            if carrier.normal_mode {
                                ad[0] = 0x00;
                            }
                            if let Some(m) = carrier.mnc_len {
                                ad[3] = (ad[3] & 0xF0) | m;
                            }
                            n.put(USIM_AD, write_file(&f, "EF.AD", Shape::Transparent(Some(4)), &[ad])?, &[]);
                        }
                        // the template creates EF.AD with its default (normal mode, MNC length 2)
                        None => {
                            if let Some(m) = carrier.mnc_len.filter(|m| *m != USIM_AD_DEFAULT[3]) {
                                let ad = [USIM_AD_DEFAULT[0], USIM_AD_DEFAULT[1], USIM_AD_DEFAULT[2], m];
                                n.put(USIM_AD, tlv::tlv(USIM_AD, &tlv::tlv(0x83, &ad)), &(0x80..=0xBE).collect::<Vec<u32>>());
                            }
                        }
                    }
                }
                if let Some(s) = &carrier.spn {
                    let f = n.get(USIM_SPN).ok_or_else(|| BuildError("an SPN is set but the base profile has no EF.SPN".into()))?;
                    n.put(USIM_SPN, write_file(f, "EF.SPN", Shape::Transparent(Some(17)), &[encode_spn(s).unwrap()])?, &[]);
                }
                if carrier.suci.is_some() {
                    // 124: the phone uses EF.SUCI_Calc_Info; 125: the USIM computes the SUCI
                    let f = n.get(USIM_UST).ok_or_else(|| BuildError("SUCI settings are set but the base profile's USIM has no EF.UST".into()))?.to_vec();
                    check_transparent(&f, "EF.UST", [0x6F, 0x38], None)?;
                    let default = ust_template_size(&n)?;
                    let mut ust = ust_content(&n, &f)?.ok_or_else(|| BuildError("the size of the base profile's EF.UST is not known (no size and an unknown USIM template)".into()))?;
                    set_service(&mut ust, 124, true);
                    set_service(&mut ust, 125, by_usim);
                    n.put(USIM_UST, write_file(&f, "EF.UST", Shape::Transparent(default), &[ust])?, &[]);
                }
                wrote_imsi = true;
                Some(n.encode())
            }
            PE_OPT_USIM => match Node::of(pe)?.get(OPTUSIM_MSISDN).map(|f| f.to_vec()) {
                // the subscriber's number, or none (not the base's)
                Some(f) if file_present(&f)? => {
                    let mut n = Node::of(pe)?;
                    let (rec_len, _) = linear_shape(&Node::parse(&f)?, "EF.MSISDN", Some(24), 1)?;
                    let recs = match &sub.msisdn {
                        Some(m) => vec![msisdn_record(m, rec_len)?],
                        None => Vec::new(),
                    };
                    n.put(OPTUSIM_MSISDN, write_file(&f, "EF.MSISDN", Shape::Linear(Some(24), 1), &recs)?, &[]);
                    Some(n.encode())
                }
                _ => None,
            },
            PE_ISIM => {
                let mut n = Node::of(pe)?;
                for (tag, what, recs, shape) in [
                    (ISIM_IMPI, "EF.IMPI", vec![tlv::tlv(0x80, impi.as_bytes())], Shape::Transparent(None)),
                    (ISIM_IMPU, "EF.IMPU", impus.clone(), Shape::Linear(None, 1)),
                    (ISIM_DOMAIN, "EF.DOMAIN", vec![tlv::tlv(0x80, domain.as_bytes())], Shape::Transparent(None)),
                ] {
                    let f = n.get(tag).ok_or_else(|| BuildError(format!("base profile: ISIM without {what}")))?.to_vec();
                    // a second IMPU only where the base has room for it
                    let recs = if tag == ISIM_IMPU { fit_records(&f, recs)? } else { recs };
                    n.put(tag, write_file(&f, what, shape, &recs)?, &[]);
                }
                // the ISIM's EF.AD has the same operation mode byte
                if carrier.normal_mode {
                    if let Some(f) = n.get(ISIM_AD).map(|f| f.to_vec()) {
                        if let Some(mut ad) = effective_content(&f, Some(3), Some(&[0x00, 0x00, 0x00]))?.filter(|c| !c.is_empty() && c[0] != 0x00) {
                            ad[0] = 0x00;
                            n.put(ISIM_AD, write_file(&f, "EF.AD", Shape::Transparent(Some(3)), &[ad])?, &[]);
                        }
                    }
                }
                Some(n.encode())
            }
            PE_OPT_ISIM if !pcscf.is_empty() => {
                let mut n = Node::of(pe)?;
                if let Some(f) = n.get(OPTISIM_PCSCF).map(|f| f.to_vec()) {
                    n.put(OPTISIM_PCSCF, write_file(&f, "EF.P-CSCF", Shape::Linear(None, 1), &pcscf)?, &[]);
                }
                Some(n.encode())
            }
            PE_DF_5GS if suci_settings => {
                let mut n = Node::of(pe)?;
                // the settings depend on it: an eUICC must not leave it out
                mandate(&mut n)?;
                if let Some(c) = &suci_info {
                    match n.get(DF5GS_SUCI).map(|f| f.to_vec()) {
                        Some(f) => {
                            let active = check_transparent(&f, "EF.SUCI_Calc_Info", [0x4F, 0x07], None)?;
                            if !active && !by_usim {
                                return err("the base profile's EF.SUCI_Calc_Info is deactivated: the phone cannot read it");
                            }
                            n.put(DF5GS_SUCI, write_file(&f, "EF.SUCI_Calc_Info", Shape::Transparent(None), std::slice::from_ref(c))?, &[]);
                        }
                        // when the USIM computes the SUCI the phone does not use it
                        None if by_usim => {}
                        None => return err("SUCI settings are set but the base profile's DF.5GS has no EF.SUCI_Calc_Info"),
                    }
                }
                let f = n.get(DF5GS_ROUTING).map(|f| f.to_vec());
                match (&routing, f) {
                    (Some(r), Some(f)) => {
                        check_transparent(&f, "EF.Routing_Indicator", [0x4F, 0x0A], Some(4))?;
                        n.put(DF5GS_ROUTING, write_file(&f, "EF.Routing_Indicator", Shape::Transparent(Some(4)), &[r.to_vec()])?, &[]);
                    }
                    (Some(_), None) => return err("a routing indicator is set but the base profile's DF.5GS has no EF.Routing_Indicator"),
                    // SUCI needs a usable routing indicator: the base's then
                    (None, f) => {
                        let usable = match &f {
                            Some(f) => {
                                check_transparent(f, "EF.Routing_Indicator", [0x4F, 0x0A], Some(4))?;
                                effective_content(f, Some(4), Some(&ROUTING_DEFAULT))?.as_deref().and_then(decode_routing_indicator).is_some()
                            }
                            None => false,
                        };
                        if !usable {
                            return err("the base profile has no usable routing indicator (DF.5GS/EF.Routing_Indicator): set one");
                        }
                    }
                }
                wrote_5gs = true;
                Some(n.encode())
            }
            PE_DF_SAIP if by_usim => {
                let mut n = Node::of(pe)?;
                mandate(&mut n)?;
                let f = n.get(DFSAIP_SUCI).ok_or_else(|| BuildError("the USIM computes the SUCI but the base profile's DF.SAIP has no EF.SUCI_Calc_Info for it".into()))?.to_vec();
                check_transparent(&f, "DF.SAIP/EF.SUCI_Calc_Info", [0x4F, 0x01], None)?;
                n.put(DFSAIP_SUCI, write_file(&f, "DF.SAIP/EF.SUCI_Calc_Info", Shape::Transparent(None), std::slice::from_ref(suci_info.as_ref().unwrap()))?, &[]);
                wrote_saip = true;
                Some(n.encode())
            }
            PE_AKA => {
                let r = set_aka(pe.raw, &sub.ki, &sub.opc)?;
                wrote_aka |= r.is_some();
                r
            }
            PE_PIN if !pins.is_empty() => {
                let (raw, found) = set_codes(pe.raw, &pins)?;
                pins_found.extend(found);
                Some(raw)
            }
            PE_PUK if !puks.is_empty() => {
                let (raw, found) = set_codes(pe.raw, &puks)?;
                puks_found.extend(found);
                Some(raw)
            }
            _ => None,
        };
        match edited {
            Some(e) => out.extend_from_slice(&e),
            None => out.extend_from_slice(pe.raw),
        }
    }
    if !(wrote_imsi && wrote_iccid && wrote_aka) {
        return err("the base profile lacks the MF, the USIM or its authentication parameters");
    }
    if suci_settings && !wrote_5gs {
        return err("SUCI settings are set but the base profile has no DF.5GS (5G files): use a 5G base profile, e.g. a TS.48 v5 SUCI profile");
    }
    if by_usim && !wrote_saip {
        return err("the USIM computes the SUCI but the base profile has no DF.SAIP: let the phone compute it, or use a base profile with DF.SAIP");
    }
    for (k, name) in [(PIN1, "PIN1"), (PIN2, "PIN2"), (ADM1, "ADM1")] {
        if pins.iter().any(|(r, _)| *r == k) && !pins_found.contains(&k) {
            return err(format!("the base profile has no {name} to set"));
        }
    }
    for (given, k, name) in [(sub.puk1.is_some(), puk1_ref, "PUK1"), (sub.puk2.is_some(), puk2_ref, "PUK2")] {
        if given && !puks_found.contains(&k) {
            return err(format!("the base profile has no {name} to set"));
        }
    }
    // the result must still be a profile we accept, with no other subscriber's identity
    let s = saip::summarize(&out)?;
    if s.imsis.is_empty() || s.imsis.iter().any(|i| *i != sub.imsi) || s.header.as_ref().map(|h| h.iccid.as_str()) != Some(sub.iccid.as_str()) {
        return err("the built profile does not show the expected ICCID and IMSI");
    }
    if !s.cdma_imsis.is_empty() || s.pe_tags.iter().any(|t| matches!(*t, PE_CSIM | saip::PE_OPT_CSIM | PE_CDMA)) {
        return err("the built profile still has a CSIM");
    }
    if !s.well_formed || !s.has_end || s.imsi_unclear || s.imsi_aliased || s.gfm_touches_imsi {
        return err("the built profile is not one the platform accepts (structure, or another way to write EF.IMSI)");
    }
    Ok(out)
}

/// The (PIN key reference, unblocking PUK reference) pairs of the PIN PEs.
fn unblock_refs(pes: &[Tlv<'_>], skip: &std::collections::HashSet<usize>) -> Result<Vec<(i64, i64)>, BuildError> {
    let mut out = Vec::new();
    for (_, pe) in pes.iter().enumerate().filter(|(i, p)| p.tag == PE_PIN && !skip.contains(i)) {
        if let Some(list) = code_list(&Node::of(pe)?)? {
            for (_, e) in &list.kids {
                if let Some(u) = Node::parse(e)?.get(0x82) {
                    out.push((key_ref(e)?, tlv::decode_int(tlv::parse_exact(u)?.value)?));
                }
            }
        }
    }
    Ok(out)
}

/// The temporary file IDs of the USIM and ISIM ADFs (`[2]` → descriptor → `83`).
/// The temporary file IDs of the USIM and ISIM ADFs.
#[derive(Default)]
struct Adfs {
    usim: Vec<[u8; 2]>,
    isim: Vec<[u8; 2]>,
}

/// The temporary file ID of an application's ADF (`[2]` → descriptor → `83`).
fn adf_fid(pe: &Tlv<'_>) -> Result<Option<[u8; 2]>, BuildError> {
    let Some(adf) = Node::of(pe)?.get(0xA2).map(|a| a.to_vec()) else { return Ok(None) };
    let Some(fd) = Node::parse(&adf)?.get(0xA1).map(|f| f.to_vec()) else { return Ok(None) };
    let Some(id) = Node::parse(&fd)?.get(0x83).map(|i| i.to_vec()) else { return Ok(None) };
    Ok(<[u8; 2]>::try_from(tlv::parse_exact(&id)?.value).ok())
}

fn adf_fids(pes: &[Tlv<'_>]) -> Result<Adfs, BuildError> {
    let mut a = Adfs::default();
    for pe in pes {
        let v = match pe.tag {
            PE_USIM => &mut a.usim,
            PE_ISIM => &mut a.isim,
            _ => continue,
        };
        v.push(adf_fid(pe)?.ok_or_else(|| BuildError("base profile: an application ADF without its temporary file ID".into()))?);
    }
    Ok(a)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dir {
    Unknown,
    Mf,
    Usim,
    Isim,
    /// DF.5GS and DF.SAIP of a USIM.
    Usim5gs,
    UsimSaip,
    Other,
}

/// Which files besides the always personalised ones count: EF.DIR (when the
/// CSIM's record is removed), EF.UST and the SUCI files (with SUCI settings).
#[derive(Clone, Copy)]
struct Watched {
    ef_dir: bool,
    suci: bool,
}

/// The files the builder writes, by directory.
fn personalised(dir: Dir, fid: [u8; 2], w: Watched) -> bool {
    match dir {
        Dir::Mf => fid == [0x2F, 0xE2] || (w.ef_dir && fid == [0x2F, 0x00]),
        Dir::Usim => matches!(fid, [0x6F, 0x07] | [0x6F, 0x78] | [0x6F, 0xAD] | [0x6F, 0x46] | [0x6F, 0x40]) || (w.suci && fid == [0x6F, 0x38]),
        Dir::Isim => matches!(fid, [0x6F, 0x02] | [0x6F, 0x03] | [0x6F, 0x04] | [0x6F, 0x09] | [0x6F, 0xAD]),
        Dir::Usim5gs => w.suci && matches!(fid, [0x4F, 0x07] | [0x4F, 0x0A]),
        Dir::UsimSaip => w.suci && fid == [0x4F, 0x01],
        Dir::Unknown => [Dir::Mf, Dir::Usim, Dir::Isim, Dir::Usim5gs, Dir::UsimSaip].into_iter().any(|d| personalised(d, fid, w)),
        Dir::Other => false,
    }
}

/// The directory of a path of DF file IDs (from the MF, `3F00` optional).
fn dir_of(dfs: &[[u8; 2]], adfs: &Adfs) -> Dir {
    let dfs = match dfs.first() {
        Some([0x3F, 0x00]) => &dfs[1..],
        _ => dfs,
    };
    if dfs.iter().any(|c| *c == [0x7F, 0xFF] || *c == [0x3F, 0xFF]) {
        Dir::Unknown
    } else if dfs.is_empty() {
        Dir::Mf
    } else if dfs.len() == 1 && adfs.usim.contains(&dfs[0]) {
        Dir::Usim
    } else if dfs.len() == 1 && adfs.isim.contains(&dfs[0]) {
        Dir::Isim
    } else if dfs.len() == 2 && adfs.usim.contains(&dfs[0]) && dfs[1] == [0x5F, 0xC0] {
        Dir::Usim5gs
    } else if dfs.len() == 2 && adfs.usim.contains(&dfs[0]) && dfs[1] == [0x5F, 0xD0] {
        Dir::UsimSaip
    } else {
        Dir::Other
    }
}

/// Link files to personalised files: (directory path, or any directory for
/// links of template elements, file ID) → target.
type Links = Vec<(Option<Vec<[u8; 2]>>, [u8; 2], (Dir, [u8; 2]))>;

/// Whether a genericFileManagement PE creates or fills (directly or through a
/// link, created here or in an earlier element) a file the builder
/// personalises.  The directory is followed through the file paths; a write
/// that cannot be placed counts.
fn gfm_writes_personalised(pe: &Tlv<'_>, adfs: &Adfs, w: Watched, links: &mut Links) -> Result<bool, BuildError> {
    let is_df = |c: &[u8; 2]| matches!(c[0], 0x3F | 0x5F | 0x7F);
    let fids = |v: &[u8]| -> Option<Vec<[u8; 2]>> {
        v.len().is_multiple_of(2).then(|| {
            let mut p: Vec<[u8; 2]> = v.chunks(2).map(|c| [c[0], c[1]]).collect();
            if p.first() == Some(&[0x3F, 0x00]) {
                p.remove(0);
            }
            p
        })
    };
    let unknown = |p: &[[u8; 2]]| p.iter().any(|c| *c == [0x7F, 0xFF] || *c == [0x3F, 0xFF]);
    // the file a fill of `fid` in directory `path` writes (a link: its target)
    let resolve = |links: &Links, path: &Option<Vec<[u8; 2]>>, fid: [u8; 2]| -> (Dir, [u8; 2]) {
        match path {
            None => (Dir::Unknown, fid),
            Some(p) => links.iter().find(|(lp, lf, _)| lp.as_ref().map(|l| l == p).unwrap_or(true) && *lf == fid).map(|(_, _, t)| *t).unwrap_or((dir_of(p, adfs), fid)),
        }
    };
    // the current directory (None: not known), the file a fill writes
    let (mut path, mut target, mut selected) = (None::<Vec<[u8; 2]>>, None::<(Dir, [u8; 2])>, false);
    for part in pe.children() {
        let part = part?;
        if part.tag != 0xA1 {
            continue;
        }
        for fm in part.children() {
            for op in fm?.children() {
                let op = op?;
                match op.tag {
                    0x80 if !op.is_constructed() => {
                        selected = true;
                        let Some(mut p) = fids(op.value) else { return Ok(true) };
                        if p.len() == 1 && !is_df(&p[0]) {
                            // an EF of the current directory
                            target = Some(resolve(links, &path, p[0]));
                            continue;
                        }
                        let ef = match p.last() {
                            Some(l) if !is_df(l) => p.pop(),
                            _ => None,
                        };
                        path = (!unknown(&p)).then_some(p);
                        target = ef.map(|f| resolve(links, &path, f));
                    }
                    0x62 if op.is_constructed() => {
                        selected = true;
                        let fcp = Node::of(&op)?;
                        let val = |n: &Node, t: u32| -> Result<Option<Vec<u8>>, BuildError> { Ok(n.get(t).map(tlv::parse_exact).transpose()?.map(|x| x.value.to_vec())) };
                        let df = val(&fcp, 0x82)?.and_then(|d| d.first().copied()).map(|b| b & 0xBF == 0x38).unwrap_or(false);
                        let Some(fid) = val(&fcp, 0x83)?.and_then(|f| <[u8; 2]>::try_from(f.as_slice()).ok()) else { return Ok(true) };
                        if df {
                            // a DF that is a link (an alias of another DF): with
                            // SUCI settings, where its files lead is not followed
                            let prop = fcp.get(0xA5).map(Node::parse).transpose()?;
                            if w.suci && (fcp.get(0xC7).is_some() || prop.as_ref().map(|p| p.get(0xC7).is_some()).unwrap_or(false)) {
                                return Ok(true);
                            }
                            // the created DF becomes the current one
                            path = path.map(|mut p| {
                                p.push(fid);
                                p
                            });
                            target = None;
                            continue;
                        }
                        let dir = path.as_ref().map(|p| dir_of(p, adfs)).unwrap_or(Dir::Unknown);
                        // the template creates these files: another one in their place is a write
                        if personalised(dir, fid, w) {
                            return Ok(true);
                        }
                        // a link path, in the FCP or in its proprietary information
                        let prop = fcp.get(0xA5).map(Node::parse).transpose()?;
                        let link = match val(&fcp, 0xC7)? {
                            Some(l) => Some(l),
                            None => prop.as_ref().map(|p| val(p, 0xC7)).transpose()?.flatten(),
                        };
                        target = match link.filter(|l| !l.is_empty()) {
                            Some(l) => {
                                let Some(mut lp) = fids(&l) else { return Ok(true) };
                                let Some(f) = lp.pop() else { return Ok(true) };
                                let t = if unknown(&lp) { (Dir::Unknown, f) } else { (dir_of(&lp, adfs), f) };
                                if personalised(t.0, t.1, w) {
                                    match &path {
                                        Some(p) => links.push((Some(p.clone()), fid, t)),
                                        // where the link is cannot be told: neither can a later write to it
                                        None => return Ok(true),
                                    }
                                }
                                Some(t)
                            }
                            None => Some((dir, fid)),
                        };
                    }
                    0x81 | 0x02 if !op.is_constructed() => {
                        // a fill before any selection writes the previous PE's current file
                        if !selected || target.map(|(d, f)| personalised(d, f, w)).unwrap_or(false) {
                            return Ok(true);
                        }
                    }
                    _ => return Ok(true),
                }
            }
        }
    }
    Ok(false)
}

/// Links of template elements (a File whose descriptor has a link path) to a
/// personalised file: followed by later file management in any directory; a
/// fill through one is refused.
fn template_links(pes: &[Tlv<'_>], skip: &std::collections::HashSet<usize>, adfs: &Adfs, w: Watched) -> Result<Links, BuildError> {
    let mut links = Links::new();
    for (i, pe) in pes.iter().enumerate() {
        let template = matches!(pe.tag, 0xB0..=0xBE) || (0xBF1F..=0xBF2F).contains(&pe.tag);
        if !template || skip.contains(&i) {
            continue;
        }
        for (_, f) in &Node::of(pe)?.kids {
            let Ok(file) = Node::parse(f) else { continue };
            let Some(fd) = file.get(0xA1).map(Node::parse).transpose()? else { continue };
            let link = match fd.get(0xC7) {
                Some(l) => Some(l.to_vec()),
                None => fd.get(0xA5).map(Node::parse).transpose()?.and_then(|p| p.get(0xC7).map(|l| l.to_vec())),
            };
            let Some(link) = link else { continue };
            let v = tlv::parse_exact(&link)?.value.to_vec();
            if v.len() < 2 || v.len() % 2 != 0 {
                continue;
            }
            let mut lp: Vec<[u8; 2]> = v.chunks(2).map(|c| [c[0], c[1]]).collect();
            let target_fid = lp.pop().unwrap();
            // a template DF that is an alias of another DF: where its files lead is not followed
            if w.suci && matches!(target_fid[0], 0x3F | 0x5F | 0x7F) {
                return err("the base profile has a template directory linked to another");
            }
            let t = (dir_of(&lp, adfs), target_fid);
            if !personalised(t.0, t.1, w) {
                continue;
            }
            if file.kids.iter().any(|(t, _)| *t == 0x82 || *t == 0x83) {
                return err("the base profile writes a personalised file through a link: not supported");
            }
            match fd.get(0x83).map(tlv::parse_exact).transpose()?.and_then(|x| <[u8; 2]>::try_from(x.value).ok()) {
                Some(fid) => links.push((None, fid, t)),
                // the link's own file ID comes from the template: not followed
                None if w.suci => return err("the base profile links a template file to a SUCI file"),
                None => {}
            }
        }
    }
    Ok(links)
}

/// What leaving the CSIM out takes: its PEs (the CSIM's NAA group, as in
/// pySim's `remove_naas_of_type`) and the RFM PEs for its ADF.
struct CsimPlan {
    remove: std::collections::HashSet<usize>,
    aid: Option<Vec<u8>>,
}

fn csim_plan(pes: &[Tlv<'_>]) -> Result<CsimPlan, BuildError> {
    let mut remove = std::collections::HashSet::new();
    let (mut aid, mut adf) = (None::<Vec<u8>>, None::<[u8; 2]>);
    let mut in_csim = false;
    for (i, pe) in pes.iter().enumerate() {
        match pe.tag {
            PE_CSIM => {
                in_csim = true;
                remove.insert(i);
                if aid.is_none() {
                    let n = Node::of(pe)?;
                    let fd = n.get(0xA2).map(Node::parse).transpose()?.and_then(|f| f.get(0xA1).map(|x| x.to_vec())).map(|x| Node::parse(&x)).transpose()?;
                    let get = |t: u32| -> Result<Option<Vec<u8>>, BuildError> { Ok(fd.as_ref().and_then(|f| f.get(t)).map(tlv::parse_exact).transpose()?.map(|x| x.value.to_vec())) };
                    aid = get(0x84)?;
                    adf = get(0x83)?.and_then(|f| <[u8; 2]>::try_from(f.as_slice()).ok());
                    if aid.is_none() || adf.is_none() {
                        return err("base profile: the CSIM has no application identifier or ADF file ID");
                    }
                }
            }
            saip::PE_OPT_CSIM | PE_CDMA => {
                remove.insert(i);
            }
            // the CSIM's own PINs and authentication parameters follow it
            PE_PIN | PE_AKA if in_csim => {
                remove.insert(i);
            }
            saip::PE_GFM if in_csim => {
                // removed with the CSIM only if all it does is in the CSIM's ADF
                // (or the current one, or a file of the current directory)
                let (mut csim_paths, mut other_paths) = (false, false);
                for v in gfm_paths(pe)? {
                    match path_class(&v, adf) {
                        PathClass::Csim | PathClass::Current => csim_paths = true,
                        PathClass::Relative => {}
                        PathClass::Other => other_paths = true,
                    }
                }
                match (csim_paths, other_paths) {
                    (_, false) => {
                        remove.insert(i);
                    }
                    (false, true) => in_csim = false,
                    (true, true) => return err("a genericFileManagement element of the base profile writes both the CSIM and other files"),
                }
            }
            // PUKs, security domains, RFM, applications, ...: not the CSIM's group
            PE_PUK | 0xA6 | 0xA7 | 0xA8 | 0xA9 | saip::PE_END | PE_HEADER => {}
            // any other file system element ends the CSIM's group
            _ => in_csim = false,
        }
    }
    // nothing kept may refer to the removed CSIM
    if let (Some(a), Some(f)) = (&aid, adf) {
        for (i, pe) in pes.iter().enumerate() {
            if remove.contains(&i) {
                continue;
            }
            let uses = match pe.tag {
                saip::PE_GFM => gfm_paths(pe)?.iter().any(|v| path_class(v, Some(f)) == PathClass::Csim) || gfm_links(pe)?.iter().any(|v| path_class(v, Some(f)) == PathClass::Csim),
                // a PIN PE shared with the CSIM's ADF (filePath)
                PE_PIN => Node::of(pe)?.get(0xA1).map(Node::parse).transpose()?.and_then(|c| c.get(0x81).map(|x| x.to_vec())).map(|x| tlv::parse_exact(&x).map(|t| path_class(t.value, Some(f)) == PathClass::Csim)).transpose()?.unwrap_or(false),
                // AKA parameters mapped to the CSIM's
                PE_AKA => {
                    let cfg = Node::of(pe)?.get(0xA1).map(Node::parse).transpose()?;
                    let mapping = cfg.and_then(|c| c.get(0xA0).map(|m| m.to_vec())).map(|m| Node::parse(&m)).transpose()?;
                    mapping.and_then(|m| m.get(0x81).map(|s| s.to_vec())).map(|s| tlv::parse_exact(&s).map(|t| t.value == a.as_slice())).transpose()?.unwrap_or(false)
                }
                _ => false,
            };
            if uses {
                return err("an element of the base profile outside the CSIM refers to it: the CSIM cannot be left out");
            }
        }
    }
    if let Some(a) = &aid {
        for (i, pe) in pes.iter().enumerate().filter(|(_, p)| p.tag == 0xA7) {
            // PE-RFM: adfRFMAccess is an untagged SEQUENCE { adfAID [0], ... }
            let n = Node::of(pe)?;
            if let Some(acc) = n.get(0x30) {
                let target = Node::parse(acc)?.get(0x80).map(tlv::parse_exact).transpose()?.map(|t| t.value.to_vec());
                if target.as_deref() == Some(a.as_slice()) {
                    remove.insert(i);
                }
            }
        }
    }
    Ok(CsimPlan { remove, aid })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathClass {
    /// in the CSIM's ADF
    Csim,
    /// the current application (`7FFF`): the CSIM's within its group
    Current,
    /// one file ID of the current directory
    Relative,
    Other,
}

fn path_class(v: &[u8], csim_adf: Option<[u8; 2]>) -> PathClass {
    let v = v.strip_prefix(&[0x3F, 0x00][..]).unwrap_or(v);
    match v {
        [0x7F, 0xFF, ..] => PathClass::Current,
        [a, b, ..] if Some([*a, *b]) == csim_adf => PathClass::Csim,
        [a, _] if !matches!(a, 0x3F | 0x5F | 0x7F) => PathClass::Relative,
        _ => PathClass::Other,
    }
}

/// The file paths a genericFileManagement PE selects.
fn gfm_paths(pe: &Tlv<'_>) -> Result<Vec<Vec<u8>>, BuildError> {
    gfm_ops(pe, |op| (op.tag == 0x80 && !op.is_constructed()).then(|| Ok(op.value.to_vec())))
}

/// The link paths of the files a genericFileManagement PE creates.
fn gfm_links(pe: &Tlv<'_>) -> Result<Vec<Vec<u8>>, BuildError> {
    gfm_ops(pe, |op| {
        if op.tag != 0x62 || !op.is_constructed() {
            return None;
        }
        let r = (|| -> Result<Option<Vec<u8>>, BuildError> {
            let fcp = Node::of(op)?;
            let l = match fcp.get(0xC7) {
                Some(l) => Some(l.to_vec()),
                None => fcp.get(0xA5).map(Node::parse).transpose()?.and_then(|p| p.get(0xC7).map(|l| l.to_vec())),
            };
            Ok(l.map(|l| tlv::parse_exact(&l).map(|t| t.value.to_vec())).transpose()?)
        })();
        r.transpose()
    })
}

fn gfm_ops(pe: &Tlv<'_>, f: impl Fn(&Tlv<'_>) -> Option<Result<Vec<u8>, BuildError>>) -> Result<Vec<Vec<u8>>, BuildError> {
    let mut out = Vec::new();
    for part in pe.children() {
        let part = part?;
        if part.tag != 0xA1 {
            continue;
        }
        for fm in part.children() {
            for op in fm?.children() {
                if let Some(v) = f(&op?) {
                    out.push(v?);
                }
            }
        }
    }
    Ok(out)
}

/// EF.DIR without the record of the application `aid` (None: nothing to change
/// or not a plain linear file).
fn dir_without(file: &[u8], aid: &[u8]) -> Result<Option<Vec<u8>>, BuildError> {
    let Ok((rec_len, n)) = linear_shape(&Node::parse(file)?, "EF.DIR", None, 1) else { return Ok(None) };
    let Some(content) = effective_content(file, Some(rec_len * n), None)? else { return Ok(None) };
    let needle = [&[0x4F, aid.len() as u8][..], aid].concat();
    let mut recs: Vec<Vec<u8>> = content.chunks(rec_len).map(|r| r.to_vec()).collect();
    let mut changed = false;
    for r in recs.iter_mut() {
        if r.windows(needle.len()).any(|w| w == needle.as_slice()) {
            r.iter_mut().for_each(|b| *b = 0xFF);
            changed = true;
        }
    }
    if !changed {
        return Ok(None);
    }
    Ok(Some(write_file(file, "EF.DIR", Shape::Linear(Some(rec_len), recs.len()), &recs)?))
}

/// Keep only as many IMPU records as the base's EF.IMPU holds (at least one).
fn fit_records(file: &[u8], mut recs: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>, BuildError> {
    let (_, n) = linear_shape(&Node::parse(file)?, "EF.IMPU", None, 1)?;
    recs.truncate(n);
    Ok(recs)
}

/// A structurally complete base profile for tests: header, MF, USIM with
/// optional files, ISIM with optional files, PINs, PUKs, AKA (test algorithm), end.
#[doc(hidden)]
pub fn sample_base() -> Vec<u8> {
    sample_base_with(Some(1), Some(0x81))
}

/// The sample base, with the PUKs that unblock PIN1 and PIN2.
fn sample_base_with(pin1_puk: Option<u8>, pin2_puk: Option<u8>) -> Vec<u8> {
    use tlv::tlv as t;
    let hdr = |id: u8| t(0xA0, &[t(0x80, &[]), t(0x81, &[id])].concat()); // PEHeader { mandated, identification }
    let fd = |fid: [u8; 2], extra: &[u8]| t(0xA1, &[t(0x82, &[0x41, 0x21]), t(0x83, &fid), extra.to_vec()].concat());
    let fd_lf = |fid: [u8; 2], rec: u8, n: u8| t(0xA1, &[t(0x82, &[0x42, 0x21, 0x00, rec]), t(0x83, &fid), t(0x80, &[rec * n])].concat());
    let file = |parts: &[Vec<u8>]| parts.concat();
    let header = t(
        PE_HEADER,
        &[
            t(0x80, &[2]),
            t(0x81, &[3]),
            t(0x82, b"sample base"),
            t(0x83, &iccid_to_plain_bcd("8900000000000000001").unwrap()),
            t(0xA5, &[t(0x81, &[]), t(0x82, &[]), t(0x91, &[])].concat()),
            t(0xA6, &[]),
        ]
        .concat(),
    );
    let oid = |s: &str| t(0x81, &tlv::oid_from_string(s).unwrap());
    let mf = t(
        PE_MF,
        &[
            hdr(1),
            oid("2.23.143.1.2.1"),
            t(0xA2, &file(&[t(0xA1, &[t(0x82, &[0x78]), t(0x83, &[0x3F, 0x00])].concat())])),
            t(MF_ICCID, &file(&[fd([0x2F, 0xE2], &[]), t(0x83, &iccid_to_bcd("8900000000000000001").unwrap())])),
            t(0xA5, &file(&[t(0x83, &[0x61, 0x00])])),
            t(0xA6, &file(&[])),
        ]
        .concat(),
    );
    let puk = t(
        PE_PUK,
        &[hdr(2), t(0xA1, &[t(0x30, &[t(0x80, &[1]), t(0x81, b"11111111")].concat()), t(0x30, &[t(0x80, &[0x00, 0x81]), t(0x81, b"22222222")].concat())].concat())].concat(),
    );
    let int = |v: u8| if v & 0x80 != 0 { vec![0x00, v] } else { vec![v] };
    let pin_entry = |r: &[u8], v: &[u8; 8], puk: Option<u8>| t(0x30, &[t(0x80, r), t(0x81, v), puk.map(|p| t(0x82, &int(p))).unwrap_or_default()].concat());
    let pins_mf = t(PE_PIN, &[hdr(3), t(0xA1, &t(0xA0, &[pin_entry(&[1], b"0000\xFF\xFF\xFF\xFF", pin1_puk), pin_entry(&[0x0A], b"88888888", None)].concat()))].concat());
    let usim = t(
        PE_USIM,
        &[
            hdr(4),
            oid("2.23.143.1.2.4"),
            t(0xA2, &t(0xA1, &[t(0x83, &[0x7F, 0xD0]), t(0x84, &[0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0x49, 0xFF, 0x05, 0x89])].concat())),
            t(USIM_IMSI, &file(&[fd([0x6F, 0x07], &[]), t(0x83, &encode_ef_imsi("001010123456789").unwrap())])),
            t(0xA4, &[]),
            // services: 124 (subscription identifier privacy)
            t(USIM_UST, &file(&[fd([0x6F, 0x38], &t(0x80, &[0x11])), t(0x83, &[[0x00; 15].as_slice(), &[0x08, 0x00]].concat())])),
            t(USIM_SPN, &file(&[fd([0x6F, 0x46], &[]), t(0x83, &encode_spn("TEST").unwrap())])),
            t(USIM_ACC, &file(&[fd([0x6F, 0x78], &[]), t(0x83, &[0x00, 0x01])])),
            t(USIM_AD, &file(&[fd([0x6F, 0xAD], &[]), t(0x83, &[0x80, 0x00, 0x00, 0x02])])),
        ]
        .concat(),
    );
    let opt_usim = t(PE_OPT_USIM, &[hdr(5), oid("2.23.143.1.2.5"), t(OPTUSIM_MSISDN, &fd_lf([0x6F, 0x40], 0x1C, 2))].concat());
    // DF.5GS and DF.SAIP with their SUCI files (null scheme, routing indicator 0), as in TS.48 v5
    let df = |fid: [u8; 2]| t(0xA2, &t(0xA1, &[t(0x83, &fid), t(0x8B, &[0x6F, 0x06, 0x0D]), t(0xC6, &[0x81, 0x01, 0x0A, 0x0B])].concat()));
    let suci_file = |fid: [u8; 2]| t(0xA1, &[t(0x82, &[0x41, 0x21]), t(0x83, &fid), t(0x80, &[0x76]), t(0xA5, &[t(0xC0, &[0x40]), t(0xC1, &[0xA0, 0x02, 0x00, 0x00, 0xFF])].concat())].concat());
    let df_5gs = t(
        PE_DF_5GS,
        &[
            hdr(12),
            oid("2.23.143.1.2.13"),
            df([0x5F, 0xC0]),
            t(DF5GS_SUCI, &suci_file([0x4F, 0x07])),
            t(DF5GS_ROUTING, &t(0xA1, &[t(0x82, &[0x41, 0x21]), t(0x83, &[0x4F, 0x0A]), t(0xA5, &[t(0xC0, &[0x40]), t(0xC1, &[0xF0, 0xFF])].concat())].concat())),
        ]
        .concat(),
    );
    let df_saip = t(PE_DF_SAIP, &[hdr(13), oid("2.23.143.1.2.14"), df([0x5F, 0xD0]), t(DFSAIP_SUCI, &suci_file([0x4F, 0x01]))].concat());
    let pins_usim = t(PE_PIN, &[hdr(6), t(0xA1, &t(0xA0, &pin_entry(&[0x00, 0x81], b"1111\xFF\xFF\xFF\xFF", pin2_puk)))].concat());
    let aka_body = |id: u8| {
        t(
            PE_AKA,
            &[
                hdr(id),
                t(0xA1, &t(0xA1, &[t(0x80, &[3]), t(0x81, &[1]), t(0x82, &[0x11; 16]), t(0x83, &[0x22; 16]), t(0x84, &[0; 5]), t(0x87, &[1])].concat())),
            ]
            .concat(),
        )
    };
    let isim = t(
        PE_ISIM,
        &[
            hdr(8),
            oid("2.23.143.1.2.6"),
            t(0xA2, &t(0xA1, &[t(0x83, &[0x7F, 0xD1]), t(0x84, &[0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x04, 0xFF, 0x49, 0xFF, 0x05, 0x89])].concat())),
            t(ISIM_IMPI, &file(&[t(0xA1, &[t(0x82, &[0x41, 0x21]), t(0x83, &[0x6F, 0x02]), t(0x80, &[0x20])].concat()), t(0x83, &tlv::tlv(0x80, b"test@test.3gpp.com"))])),
            t(ISIM_IMPU, &file(&[fd_lf([0x6F, 0x04], 0x40, 3), t(0x83, &tlv::tlv(0x80, b"sip:test@test.3gpp.com"))])),
            t(ISIM_DOMAIN, &file(&[t(0xA1, &[t(0x82, &[0x41, 0x21]), t(0x83, &[0x6F, 0x03]), t(0x80, &[0x20])].concat())])),
            t(0xA6, &file(&[fd([0x6F, 0x07], &[]), t(0x83, &[0x01, 0, 0, 0, 0, 0, 0])])),
            t(ISIM_AD, &file(&[fd([0x6F, 0xAD], &[]), t(0x83, &[0x80, 0x00, 0x02])])),
        ]
        .concat(),
    );
    let opt_isim = t(PE_OPT_ISIM, &[hdr(9), oid("2.23.143.1.2.7"), t(OPTISIM_PCSCF, &fd_lf([0x6F, 0x09], 0x20, 3))].concat());
    let pins_isim = t(PE_PIN, &[hdr(10), t(0xA1, &t(0xA0, &pin_entry(&[0x00, 0x81], b"1111\xFF\xFF\xFF\xFF", pin2_puk)))].concat());
    let end = t(saip::PE_END, &t(0xA0, &t(0x80, &[0])));
    [header, mf, puk, pins_mf, usim, opt_usim, pins_usim, aka_body(7), df_5gs, df_saip, isim, opt_isim, pins_isim, aka_body(11), end].concat()
}

/// (algorithm, Ki, OPc) of each akaParameter PE.
pub type AkaValues = Vec<(i64, Vec<u8>, Vec<u8>)>;

/// Read back (for tests) the Ki and OPc of every akaParameter PE.
#[doc(hidden)]
pub fn aka_values(upp: &[u8]) -> Result<AkaValues, BuildError> {
    let mut out = Vec::new();
    for pe in saip::split_pes(upp)? {
        if pe.tag != PE_AKA {
            continue;
        }
        let n = Node::of(&pe)?;
        let Some(cfg) = n.get(0xA1) else { continue };
        let Some(p) = Node::parse(cfg)?.get(0xA1).map(|p| p.to_vec()) else { continue };
        let p = Node::parse(&p)?;
        let v = |t: u32| -> Result<Vec<u8>, BuildError> { Ok(p.get(t).map(|r| tlv::parse_exact(r).map(|x| x.value.to_vec())).transpose()?.unwrap_or_default()) };
        out.push((tlv::decode_int(&v(0x80)?)?, v(0x82)?, v(0x83)?));
    }
    Ok(out)
}

/// Read back (for tests and display) a file of a template PE: its content.
#[doc(hidden)]
pub fn file_content(upp: &[u8], pe_tag: u32, field: u32) -> Result<Option<Vec<u8>>, BuildError> {
    for pe in saip::split_pes(upp)? {
        if pe.tag == pe_tag {
            if let Some(f) = Node::of(&pe)?.get(field) {
                return plain_content(f);
            }
        }
    }
    Ok(None)
}

/// Read back (for tests) the values of the PIN / PUK entries: (PE tag, key reference, value).
#[doc(hidden)]
pub fn code_values(upp: &[u8]) -> Result<Vec<(u32, i64, Vec<u8>)>, BuildError> {
    let mut out = Vec::new();
    for pe in saip::split_pes(upp)? {
        if pe.tag != PE_PIN && pe.tag != PE_PUK {
            continue;
        }
        if let Some(list) = code_list(&Node::of(&pe)?)? {
            for (_, e) in &list.kids {
                let n = Node::parse(e)?;
                let v = n.get(0x81).map(|r| tlv::parse_exact(r).map(|t| t.value.to_vec())).transpose()?.unwrap_or_default();
                out.push((pe.tag, key_ref(e)?, v));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sub() -> Subscriber {
        Subscriber {
            iccid: "8944000000000000017".into(),
            imsi: "001010000000017".into(),
            ki: Zeroizing::new([0xA5; 16]),
            opc: Zeroizing::new([0x5A; 16]),
            msisdn: Some("+15551234567".into()),
            ..Default::default()
        }
    }

    #[test]
    fn sample_base_is_accepted() {
        let b = sample_base();
        let s = saip::summarize(&b).unwrap();
        assert!(s.well_formed && s.has_end && !s.imsi_unclear && !s.imsi_aliased, "{s:?}");
        let i = inspect(&b).unwrap();
        assert_eq!(i.apps, ["usim", "isim"]);
        assert_eq!(i.algorithms, ["usim-test", "usim-test"]);
        assert_eq!((i.mnc_len, i.operation_mode), (Some(2), Some(0x80)));
        assert!(i.has_msisdn_file && i.has_pcscf_file && i.has_spn_file);
        assert_eq!(i.pins, [1, 10, 0x81]);
        assert_eq!(i.puks, [1, 0x81]);
    }

    #[test]
    fn builds_a_subscriber() {
        let b = sample_base();
        let mut s = sub();
        s.pin1 = encode_pin("1234");
        s.pin2 = encode_pin("5678");
        s.puk1 = encode_puk("12345678");
        s.adm1 = encode_adm("0123456789ABCDEF");
        let carrier = Carrier { spn: Some("Private LTE".into()), mnc_len: None, normal_mode: true, ims_domain: None, pcscf: vec!["pcscf.example.net".into(), "10.0.0.5".into()], ..Default::default() };
        let u = build(&b, &carrier, &s).unwrap();
        let sum = saip::summarize(&u).unwrap();
        assert_eq!(sum.header.unwrap().iccid, "8944000000000000017");
        assert_eq!(sum.imsis, ["001010000000017"]);
        assert!(sum.well_formed && sum.has_end && !sum.imsi_unclear && !sum.imsi_aliased);
        // every AKA: Milenage with the default constants
        let aka = aka_values(&u).unwrap();
        assert_eq!(aka.len(), 2);
        for (alg, k, opc) in &aka {
            assert_eq!((*alg, k.as_slice(), opc.as_slice()), (1, &[0xA5u8; 16][..], &[0x5Au8; 16][..]));
        }
        assert!(!u.windows(16).any(|w| w == [0x11; 16]), "old Ki left");
        let header = Node::parse(saip::split_pes(&u).unwrap()[0].raw).unwrap();
        let services = Node::parse(header.get(0xA5).unwrap()).unwrap();
        assert_eq!(services.kids.iter().map(|k| k.0).collect::<Vec<_>>(), [0x81, 0x82, 0x84]);
        // files
        assert_eq!(file_content(&u, PE_MF, MF_ICCID).unwrap().unwrap(), iccid_to_bcd("8944000000000000017").unwrap());
        assert_eq!(file_content(&u, PE_USIM, USIM_ACC).unwrap().unwrap(), [0x00, 0x80]);
        assert_eq!(file_content(&u, PE_USIM, USIM_AD).unwrap().unwrap(), [0x00, 0x00, 0x00, 0x02]);
        assert_eq!(file_content(&u, PE_USIM, USIM_SPN).unwrap().unwrap(), encode_spn("Private LTE").unwrap());
        let msisdn = file_content(&u, PE_OPT_USIM, OPTUSIM_MSISDN).unwrap().unwrap();
        assert_eq!(msisdn.len(), 2 * 0x1C);
        assert_eq!(&msisdn[14..28], &[0x07, 0x91, 0x51, 0x55, 0x21, 0x43, 0x65, 0xF7, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        assert!(msisdn[28..].iter().all(|b| *b == 0xFF));
        let impi = file_content(&u, PE_ISIM, ISIM_IMPI).unwrap().unwrap();
        let want = b"001010000000017@ims.mnc001.mcc001.3gppnetwork.org";
        assert_eq!(&impi[..2], &[0x80, want.len() as u8]);
        assert_eq!(&impi[2..2 + want.len()], want);
        assert!(impi.len() >= 2 + want.len() && impi[2 + want.len()..].iter().all(|b| *b == 0xFF));
        let impu = file_content(&u, PE_ISIM, ISIM_IMPU).unwrap().unwrap();
        assert_eq!(impu.len(), 3 * 0x40);
        assert!(impu[2..].starts_with(b"sip:001010000000017@ims.mnc001.mcc001.3gppnetwork.org"));
        assert_eq!(&impu[0x40..0x40 + 2 + 16], &[&[0x80, 16][..], b"tel:+15551234567"].concat()[..]);
        assert!(impu[0x80..].iter().all(|b| *b == 0xFF), "the base's other IMPUs are cleared");
        let dom = file_content(&u, PE_ISIM, ISIM_DOMAIN).unwrap().unwrap();
        assert_eq!(&dom[..2 + 33], &[&[0x80, 33][..], b"ims.mnc001.mcc001.3gppnetwork.org"].concat()[..]);
        let pcscf = file_content(&u, PE_OPT_ISIM, OPTISIM_PCSCF).unwrap().unwrap();
        assert_eq!(&pcscf[..20], &[&[0x80, 18, 0x00][..], b"pcscf.example.net"].concat()[..]);
        assert_eq!(&pcscf[0x20..0x20 + 7], &[0x80, 5, 0x01, 10, 0, 0, 5]);
        // PINs, ADM, PUK; PIN2 left alone
        let codes = code_values(&u).unwrap();
        assert!(codes.contains(&(PE_PIN, 1, b"1234\xFF\xFF\xFF\xFF".to_vec())));
        assert!(codes.contains(&(PE_PIN, 0x0A, vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF])));
        assert_eq!(codes.iter().filter(|c| c.1 == 0x81 && c.0 == PE_PIN && c.2 == b"5678\xFF\xFF\xFF\xFF").count(), 2);
        assert!(codes.contains(&(PE_PUK, 1, b"12345678".to_vec())));
        assert!(codes.contains(&(PE_PUK, 0x81, b"22222222".to_vec())));
        // the untouched PEs keep their bytes
        let (bp, up) = (saip::split_pes(&b).unwrap(), saip::split_pes(&u).unwrap());
        assert_eq!(bp.len(), up.len());
        assert_eq!(bp.last().unwrap().raw, up.last().unwrap().raw);
    }

    #[test]
    fn given_ims_identities_and_growth() {
        let b = sample_base();
        let mut s = sub();
        let long = format!("{}@{}", "a".repeat(40), "very-long-home-domain.example.org");
        s.impi = Some(long.clone());
        s.impu = Some("sip:+15551234567@ims.example.org".into());
        let c = Carrier { ims_domain: Some("ims.example.org".into()), mnc_len: Some(3), ..Default::default() };
        let u = build(&b, &c, &s).unwrap();
        // EF.IMPI grew to hold the long IMPI
        let impi = file_content(&u, PE_ISIM, ISIM_IMPI).unwrap().unwrap();
        assert_eq!(impi.len(), 2 + long.len());
        // a given IMPU: no tel: URI added
        let impu = file_content(&u, PE_ISIM, ISIM_IMPU).unwrap().unwrap();
        assert!(impu[0x40..].iter().all(|b| *b == 0xFF));
        assert_eq!(file_content(&u, PE_USIM, USIM_AD).unwrap().unwrap(), [0x80, 0x00, 0x00, 0x03]);
        assert_eq!(&file_content(&u, PE_ISIM, ISIM_DOMAIN).unwrap().unwrap()[2..17], b"ims.example.org");
        // an IMPU longer than 255 bytes does not fit a record
        s.impu = Some(format!("sip:{}@x.org", "b".repeat(250)));
        assert!(build(&b, &c, &s).is_err());
    }

    #[test]
    fn errors_name_no_values() {
        let b = sample_base();
        let mut s = sub();
        s.imsi = "00101".into();
        let e = build(&b, &Carrier::default(), &s).unwrap_err().0;
        assert!(!e.contains("00101"), "{e}");
        let mut s = sub();
        s.msisdn = Some("+1555-CALL".into());
        let e = build(&b, &Carrier::default(), &s).unwrap_err().0;
        assert!(!e.contains("CALL"), "{e}");
        let mut s = sub();
        s.puk2 = encode_puk("87654321");
        assert!(build(&b, &Carrier::default(), &s).is_ok());
        assert!(encode_puk("1234").is_none() && encode_pin("12a4").is_none() && encode_adm("0123456789ABCDEG").is_none());
        // no such PIN in the base
        let mut s = sub();
        s.adm1 = encode_adm("12345678");
        let no_adm: Vec<u8> = {
            let pes = saip::split_pes(&b).unwrap();
            pes.iter().filter(|p| !(p.tag == PE_PIN && p.raw.windows(8).any(|w| w == b"88888888"))).flat_map(|p| p.raw.to_vec()).collect()
        };
        assert!(build(&no_adm, &Carrier::default(), &s).unwrap_err().0.contains("ADM1"));
        // P-CSCF without the file
        let no_opt: Vec<u8> = saip::split_pes(&b).unwrap().iter().filter(|p| p.tag != PE_OPT_ISIM).flat_map(|p| p.raw.to_vec()).collect();
        let c = Carrier { pcscf: vec!["p.example.net".into()], ..Default::default() };
        assert!(build(&no_opt, &c, &sub()).unwrap_err().0.contains("P-CSCF"));
        assert!(build(&b, &Carrier { pcscf: vec!["bad host!".into()], ..Default::default() }, &sub()).is_err());
        assert!(build(&b, &Carrier { spn: Some("a name that is far too long".into()), ..Default::default() }, &sub()).is_err());
    }

    #[test]
    fn puks_follow_the_pins_unblocking_references() {
        // PIN1 is unblocked by PUK 0x81 and PIN2 by PUK 1 in this base
        let b = sample_base_with(Some(0x81), Some(1));
        let mut s = sub();
        s.puk1 = encode_puk("11112222");
        let codes = code_values(&build(&b, &Carrier::default(), &s).unwrap()).unwrap();
        assert!(codes.contains(&(PE_PUK, 0x81, b"11112222".to_vec())) && codes.contains(&(PE_PUK, 1, b"11111111".to_vec())));
        // both PINs on one PUK: PUK2 would overwrite PUK1
        let b = sample_base_with(Some(1), Some(1));
        s.puk2 = encode_puk("33334444");
        assert!(build(&b, &Carrier::default(), &s).unwrap_err().0.contains("share one PUK"));
        // also when only PUK2 is given: it would change PIN1's PUK
        let mut s2 = sub();
        s2.puk2 = encode_puk("33334444");
        assert!(build(&b, &Carrier::default(), &s2).unwrap_err().0.contains("share one PUK"));
        // PIN1 without an unblocking reference has no PUK: PUK1 is refused (not written to PIN2's)
        let b = sample_base_with(None, Some(1));
        let mut s = sub();
        s.puk1 = encode_puk("11112222");
        assert!(build(&b, &Carrier::default(), &s).unwrap_err().0.contains("PIN1 has no PUK"));
        // a base that names no PUKs at all: the usual references
        let b = sample_base_with(None, None);
        let codes = code_values(&build(&b, &Carrier::default(), &s).unwrap()).unwrap();
        assert!(codes.contains(&(PE_PUK, 1, b"11112222".to_vec())));
    }

    #[test]
    fn file_sizes_are_bounded() {
        use tlv::tlv as t;
        let file = |fd: Vec<u8>| t(ISIM_IMPU, &t(0xA1, &fd));
        // a short record over a large declared file: the content would be huge
        let f = file([t(0x82, &[0x42, 0x21, 0x00, 0x01]), t(0x80, &[0xFF, 0xFF])].concat());
        assert!(write_file(&f, "EF.X", Shape::Linear(None, 1), &[vec![0x80; 200]]).unwrap_err().0.contains("too large"));
        // a size of more than two bytes
        let f = file([t(0x82, &[0x42, 0x21, 0x00, 0x40]), t(0x80, &[0x01, 0x00, 0x00])].concat());
        assert!(write_file(&f, "EF.X", Shape::Linear(None, 1), &[vec![0x80; 2]]).is_err());
        let f = file([t(0x82, &[0x41, 0x21]), t(0x80, &[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])].concat());
        assert!(write_file(&f, "EF.X", Shape::Transparent(None), &[vec![0x80; 2]]).is_err());
    }

    #[test]
    fn file_management_that_rewrites_personalised_files_is_refused() {
        use tlv::tlv as t;
        let gfm = |ops: Vec<Vec<u8>>| t(saip::PE_GFM, &[t(0xA0, &t(0x81, &[1])), t(0xA1, &t(0x30, &ops.concat()))].concat());
        let create = |fid: [u8; 2], extra: Vec<u8>| t(0x62, &[t(0x82, &[0x41, 0x21]), t(0x83, &fid), extra].concat());
        let usim = Some([0x7F, 0xD0]);
        let isim = Some([0x7F, 0xD1]);
        let adfs = Adfs { usim: usim.into_iter().collect(), isim: isim.into_iter().collect() };
        let watched = Watched { ef_dir: true, suci: false };
        let check = |pe: Vec<u8>| gfm_writes_personalised(&tlv::parse_exact(&pe).unwrap(), &adfs, watched, &mut Links::new()).unwrap();
        // DF.TELECOM's EF.MSISDN (as in TS.48) is not the USIM's
        assert!(!check(gfm(vec![t(0x80, &[0x7F, 0x10]), create([0x6F, 0x40], vec![]), t(0x81, &[0xFF; 4])])));
        assert!(!check(gfm(vec![t(0x80, &[0x7F, 0xD0, 0x5F, 0x50]), create([0x4F, 0x81], vec![]), t(0x81, &[1])])));
        // the USIM's EF.SPN, the MF's EF.ICCID, the ISIM's EF.IMPU
        assert!(check(gfm(vec![t(0x80, &[0x7F, 0xD0]), create([0x6F, 0x46], vec![])])));
        assert!(check(gfm(vec![t(0x80, &[0x7F, 0xD0, 0x6F, 0x78]), t(0x81, &[0x00, 0x01])])));
        assert!(check(gfm(vec![t(0x80, &[]), t(0x80, &[0x2F, 0xE2]), t(0x81, &[0x98; 10])])));
        assert!(check(gfm(vec![t(0x80, &[0x7F, 0xD1]), t(0x80, &[0x6F, 0x04]), t(0x81, &[0x80, 1, b'x'])])));
        // where it cannot be placed: a fill before any selection, the current DF, a link
        assert!(check(gfm(vec![t(0x81, &[0])])));
        assert!(check(gfm(vec![t(0x80, &[0x7F, 0xFF]), t(0x80, &[0x6F, 0xAD]), t(0x81, &[0])])));
        // a link to a personalised file (TS.48: DF.TELECOM/EF.MSISDN) is fine; a fill through it is not
        assert!(!check(gfm(vec![t(0x80, &[0x7F, 0x10]), create([0x6F, 0x40], t(0xC7, &[0x7F, 0xD0, 0x6F, 0x40]))])));
        assert!(check(gfm(vec![t(0x80, &[0x7F, 0x10]), create([0x6F, 0x99], t(0xC7, &[0x7F, 0xD1, 0x6F, 0x02])), t(0x81, &[0x80, 0x00])])));
        // and such a base is refused as a whole
        let mut b = sample_base();
        let end = saip::split_pes(&b).unwrap().last().unwrap().raw.len();
        let tail = b.split_off(b.len() - end);
        b.extend(gfm(vec![t(0x80, &[0x7F, 0xD0]), t(0x80, &[0x6F, 0x46]), t(0x81, &[0x00, b'X'])]));
        b.extend(tail);
        assert!(inspect(&b).unwrap_err().0.contains("genericFileManagement"));
    }

    /// `base` with `pe` replacing the PE with tag `tag`, or (tag 0) the extra PEs inserted before the end.
    fn edited(base: &[u8], tag: u32, pes: Vec<Vec<u8>>) -> Vec<u8> {
        inserted(base, tag, pes, saip::PE_END)
    }

    /// ... or (tag 0) inserted before the first PE with tag `before`.
    fn inserted(base: &[u8], tag: u32, pes: Vec<Vec<u8>>, before: u32) -> Vec<u8> {
        let all = saip::split_pes(base).unwrap();
        let mut out = Vec::new();
        let mut done = false;
        for p in &all {
            if p.tag == before && tag == 0 && !done {
                done = true;
                pes.iter().for_each(|x| out.extend_from_slice(x));
            }
            if tag != 0 && p.tag == tag {
                pes.iter().for_each(|x| out.extend_from_slice(x));
                continue;
            }
            out.extend_from_slice(p.raw);
        }
        out
    }

    fn hdr(id: u8) -> Vec<u8> {
        tlv::tlv(0xA0, &[tlv::tlv(0x80, &[]), tlv::tlv(0x81, &[id])].concat())
    }

    #[test]
    fn record_files_with_a_five_byte_descriptor() {
        use tlv::tlv as t;
        // EF.MSISDN: 18-byte records, the count in the descriptor, no size
        let opt = t(PE_OPT_USIM, &[hdr(5), t(0x81, &tlv::oid_from_string("2.23.143.1.2.5").unwrap()), t(OPTUSIM_MSISDN, &t(0xA1, &[t(0x82, &[0x42, 0x21, 0x00, 0x12, 0x02]), t(0x83, &[0x6F, 0x40])].concat()))].concat());
        let b = edited(&sample_base(), PE_OPT_USIM, vec![opt]);
        let u = build(&b, &Carrier::default(), &sub()).unwrap();
        let m = file_content(&u, PE_OPT_USIM, OPTUSIM_MSISDN).unwrap().unwrap();
        assert_eq!(m.len(), 2 * 18);
        assert_eq!(&m[4..14], &[0x07, 0x91, 0x51, 0x55, 0x21, 0x43, 0x65, 0xF7, 0xFF, 0xFF]);
        // a descriptor that is not a record file's
        let opt = t(PE_OPT_USIM, &[hdr(5), t(0x81, &tlv::oid_from_string("2.23.143.1.2.5").unwrap()), t(OPTUSIM_MSISDN, &t(0xA1, &t(0x82, &[0x41, 0x21])))].concat());
        let b = edited(&sample_base(), PE_OPT_USIM, vec![opt]);
        assert!(build(&b, &Carrier::default(), &sub()).unwrap_err().0.contains("not a linear fixed file"));
        // nor a cyclic one
        let opt = t(PE_OPT_USIM, &[hdr(5), t(0x81, &tlv::oid_from_string("2.23.143.1.2.5").unwrap()), t(OPTUSIM_MSISDN, &t(0xA1, &t(0x82, &[0x46, 0x21, 0x00, 0x1C])))].concat());
        assert!(build(&edited(&sample_base(), PE_OPT_USIM, vec![opt]), &Carrier::default(), &sub()).is_err());
        // a declared size that does not fit the records is corrected
        let opt = t(PE_OPT_USIM, &[hdr(5), t(0x81, &tlv::oid_from_string("2.23.143.1.2.5").unwrap()), t(OPTUSIM_MSISDN, &t(0xA1, &[t(0x82, &[0x42, 0x21, 0x00, 0x1C]), t(0x80, &[0x0A])].concat()))].concat());
        let u = build(&edited(&sample_base(), PE_OPT_USIM, vec![opt]), &Carrier::default(), &sub()).unwrap();
        let pe = saip::split_pes(&u).unwrap().into_iter().find(|p| p.tag == PE_OPT_USIM).unwrap().raw.to_vec();
        let f = Node::parse(Node::parse(&pe).unwrap().get(OPTUSIM_MSISDN).unwrap()).unwrap();
        let fd = Node::parse(f.get(0xA1).unwrap()).unwrap();
        assert_eq!(fd.get(0x80).unwrap(), t(0x80, &[0x1C]).as_slice());
        assert_eq!(file_content(&u, PE_OPT_USIM, OPTUSIM_MSISDN).unwrap().unwrap().len(), 0x1C);
    }

    #[test]
    fn more_csim_and_link_cases() {
        use tlv::tlv as t;
        let aid = [0xA0, 0x00, 0x00, 0x03, 0x43, 0x10, 0x02, 0xF3, 0x10, 0xFF, 0xFF, 0x89, 0x02, 0x00, 0x00, 0xFF];
        let csim = |fid: Option<[u8; 2]>| {
            let mut fd = Vec::new();
            if let Some(f) = fid {
                fd.extend(t(0x83, &f));
            }
            fd.extend(t(0x84, &aid));
            t(PE_CSIM, &[hdr(20), t(0x81, &tlv::oid_from_string("2.23.143.1.2.10").unwrap()), t(0xA2, &t(0xA1, &fd))].concat())
        };
        let gfm = |id: u8, ops: Vec<Vec<u8>>| t(saip::PE_GFM, &[hdr(id), t(0xA1, &t(0x30, &ops.concat()))].concat());
        let create = |fid: [u8; 2], extra: Vec<u8>| t(0x62, &[t(0x82, &[0x41, 0x21]), t(0x83, &fid), t(0x80, &[2]), extra].concat());
        // the CSIM's own file management: by its ADF, the current one, a relative EF
        let own = gfm(23, vec![t(0x80, &[0x7F, 0xE0]), create([0x6F, 0x99], vec![]), t(0x80, &[0x6F, 0x99]), t(0x81, &[0, 0])]);
        let current = gfm(24, vec![t(0x80, &[0x7F, 0xFF, 0x6F, 0x5A]), t(0x81, &[0])]);
        let b = inserted(&sample_base(), 0, vec![csim(Some([0x7F, 0xE0])), own, current], PE_ISIM);
        let u = build(&b, &Carrier::default(), &sub()).unwrap();
        assert!(!saip::split_pes(&u).unwrap().iter().any(|p| p.tag == saip::PE_GFM));
        // file management after another application that still uses the CSIM's ADF
        let b = inserted(&sample_base(), 0, vec![csim(Some([0x7F, 0xE0]))], PE_ISIM);
        let late = gfm(25, vec![t(0x80, &[0x7F, 0xE0]), create([0x6F, 0x98], vec![])]);
        assert!(inspect(&edited(&b, 0, vec![late])).unwrap_err().0.contains("refers to it"));
        // a CSIM without its ADF file ID
        let b = inserted(&sample_base(), 0, vec![csim(None)], PE_ISIM);
        assert!(inspect(&b).unwrap_err().0.contains("ADF file ID"));
        // a link to a personalised file created where the directory is not known
        let unknown = gfm(26, vec![t(0x80, &[0x7F, 0xFF]), create([0x6F, 0x99], t(0xC7, &[0x7F, 0xD1, 0x6F, 0x02]))]);
        assert!(inspect(&edited(&sample_base(), 0, vec![unknown])).unwrap_err().0.contains("genericFileManagement"));
        // a template element's link to a personalised file, filled later anywhere
        let sb = sample_base();
        let pes = saip::split_pes(&sb).unwrap();
        let mut opt = Node::of(pes.iter().find(|p| p.tag == PE_OPT_USIM).unwrap()).unwrap();
        opt.put(0xA8, t(0xA8, &t(0xA1, &[t(0x82, &[0x42, 0x21, 0x00, 0x1C]), t(0x83, &[0x6F, 0x44]), t(0xC7, &[0x7F, 0xD0, 0x6F, 0x40])].concat())), &(0x80..=0xBE).collect::<Vec<u32>>());
        let b = edited(&sample_base(), PE_OPT_USIM, vec![opt.encode().to_vec()]);
        assert!(inspect(&b).is_ok());
        let fill = gfm(27, vec![t(0x80, &[0x7F, 0x10, 0x6F, 0x44]), t(0x81, &[0xFF; 28])]);
        assert!(inspect(&edited(&b, 0, vec![fill])).unwrap_err().0.contains("genericFileManagement"));
        // an ISIM without its ADF file ID; an IoT element
        let mut isim = Node::of(pes.iter().find(|p| p.tag == PE_ISIM).unwrap()).unwrap();
        isim.put(0xA2, t(0xA2, &t(0xA1, &t(0x84, &[0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x04]))), &[]);
        assert!(inspect(&edited(&sample_base(), PE_ISIM, vec![isim.encode().to_vec()])).unwrap_err().0.contains("temporary file ID"));
        let iot = t(PE_IOT, &hdr(28));
        assert!(inspect(&edited(&sample_base(), 0, vec![iot])).unwrap_err().0.contains("IoT"));
    }

    #[test]
    fn a_csim_is_left_out_but_not_what_follows_it() {
        use tlv::tlv as t;
        let aid = [0xA0, 0x00, 0x00, 0x03, 0x43, 0x10, 0x02, 0xF3, 0x10, 0xFF, 0xFF, 0x89, 0x02, 0x00, 0x00, 0xFF];
        let csim = t(PE_CSIM, &[hdr(20), t(0x81, &tlv::oid_from_string("2.23.143.1.2.10").unwrap()), t(0xA2, &t(0xA1, &[t(0x83, &[0x7F, 0xE0]), t(0x84, &aid)].concat()))].concat());
        // its own PIN2, unblocked by another PUK than the USIM's
        let pin = t(PE_PIN, &[hdr(21), t(0xA1, &t(0xA0, &t(0x30, &[t(0x80, &[0x00, 0x81]), t(0x81, b"2222\xFF\xFF\xFF\xFF"), t(0x82, &[0x00, 0x82])].concat())))].concat());
        let cdma = t(PE_CDMA, &[hdr(22), t(0x80, &[0x33; 8])].concat());
        let gfm = |id: u8, path: [u8; 2]| t(saip::PE_GFM, &[hdr(id), t(0xA1, &t(0x30, &[t(0x80, &path), t(0x62, &[t(0x82, &[0x41, 0x21]), t(0x83, &[0x6F, 0x99]), t(0x80, &[2])].concat())].concat()))].concat());
        // after it: a DF-SAIP element and file management elsewhere; then (as
        // in TS.48) the ISIM, whose PIN and AKA elements follow it
        let saip_df = t(0xBD, &[hdr(24), t(0x81, &tlv::oid_from_string("2.23.143.1.2.13").unwrap())].concat());
        let b = inserted(&sample_base(), 0, vec![csim, pin, cdma, gfm(23, [0x7F, 0xE0]), saip_df], PE_ISIM);
        let b = edited(&b, 0, vec![gfm(25, [0x7F, 0x10])]);
        let mut s = sub();
        s.puk2 = encode_puk("87654321");
        let u = build(&b, &Carrier::default(), &s).unwrap();
        let tags: Vec<u32> = saip::split_pes(&u).unwrap().iter().map(|p| p.tag).collect();
        assert!(!tags.iter().any(|t| matches!(*t, PE_CSIM | PE_CDMA)), "{tags:x?}");
        assert!(tags.contains(&0xBD), "the DF-SAIP element stays: {tags:x?}");
        assert_eq!(tags.iter().filter(|t| **t == saip::PE_GFM).count(), 1, "only the CSIM's file management goes");
        assert_eq!(tags.iter().filter(|t| **t == PE_PIN).count(), 3, "the CSIM's PIN goes, the ISIM's stays");
        assert_eq!(aka_values(&u).unwrap().len(), 2, "the ISIM's AKA stays");
        assert!(code_values(&u).unwrap().contains(&(PE_PUK, 0x81, b"87654321".to_vec())));
        // file management for the CSIM and for other files at once cannot be split
        let mixed = t(saip::PE_GFM, &[hdr(23), t(0xA1, &t(0x30, &[t(0x80, &[0x7F, 0xE0]), t(0x80, &[0x7F, 0x10])].concat()))].concat());
        let csim2 = t(PE_CSIM, &[hdr(20), t(0x81, &tlv::oid_from_string("2.23.143.1.2.10").unwrap()), t(0xA2, &t(0xA1, &[t(0x83, &[0x7F, 0xE0]), t(0x84, &aid)].concat()))].concat());
        let b = edited(&sample_base(), 0, vec![csim2, mixed]);
        assert!(inspect(&b).unwrap_err().0.contains("both the CSIM"));
    }

    #[test]
    fn the_bases_number_and_mnc_length_are_not_carried_over() {
        use tlv::tlv as t;
        let oid = t(0x81, &tlv::oid_from_string("2.23.143.1.2.5").unwrap());
        // a base with a number in EF.MSISDN: a row without one clears it
        let opt = t(PE_OPT_USIM, &[hdr(5), oid.clone(), t(OPTUSIM_MSISDN, &[t(0xA1, &[t(0x82, &[0x42, 0x21, 0x00, 0x1C]), t(0x80, &[0x38])].concat()), t(0x83, &msisdn_record("+49123456789", 0x1C).unwrap())].concat())].concat());
        let b = edited(&sample_base(), PE_OPT_USIM, vec![opt]);
        let mut s = sub();
        s.msisdn = None;
        let u = build(&b, &Carrier::default(), &s).unwrap();
        assert!(file_content(&u, PE_OPT_USIM, OPTUSIM_MSISDN).unwrap().unwrap().iter().all(|x| *x == 0xFF));
        // EF.MSISDN not created: no file, and a number does not fail
        let opt = t(PE_OPT_USIM, &[hdr(5), oid, t(OPTUSIM_MSISDN, &t(0x80, &[]))].concat());
        let b = edited(&sample_base(), PE_OPT_USIM, vec![opt]);
        assert!(!inspect(&b).unwrap().has_msisdn_file);
        assert!(build(&b, &Carrier::default(), &sub()).is_ok());
        // EF.AD from a fill pattern, MNC length 3: kept (and the IMS domain uses it)
        let b = sample_base();
        let pes = saip::split_pes(&b).unwrap();
        let usim = pes.iter().find(|p| p.tag == PE_USIM).unwrap();
        let mut n = Node::of(usim).unwrap();
        n.put(USIM_AD, t(USIM_AD, &t(0xA1, &[t(0x82, &[0x41, 0x21]), t(0x83, &[0x6F, 0xAD]), t(0xA5, &t(0xC1, &[0x80, 0x00, 0x00, 0x03]))].concat())), &[]);
        let b = edited(&b, PE_USIM, vec![n.encode().to_vec()]);
        assert_eq!(inspect(&b).unwrap().mnc_len, Some(3));
        let mut s = sub();
        s.imsi = "001001000000017".into();
        let u = build(&b, &Carrier { normal_mode: true, ..Default::default() }, &s).unwrap();
        assert_eq!(file_content(&u, PE_USIM, USIM_AD).unwrap().unwrap(), [0x00, 0x00, 0x00, 0x03]);
        assert_eq!(&file_content(&u, PE_ISIM, ISIM_DOMAIN).unwrap().unwrap()[2..35], b"ims.mnc001.mcc001.3gppnetwork.org");
        // the written file no longer carries the pattern; the ISIM's EF.AD is in normal mode too
        assert!(!saip::split_pes(&u).unwrap().iter().find(|p| p.tag == PE_USIM).unwrap().raw.windows(2).any(|w| w == [0xC1, 0x04]));
        assert_eq!(file_content(&u, PE_ISIM, ISIM_AD).unwrap().unwrap(), [0x00, 0x00, 0x02]);
    }

    #[test]
    fn ef_ad_follows_the_template_defaults() {
        use tlv::tlv as t;
        let usim_with = |ad: Option<Vec<u8>>| {
            let b = sample_base();
            let pes = saip::split_pes(&b).unwrap();
            let mut n = Node::of(pes.iter().find(|p| p.tag == PE_USIM).unwrap()).unwrap();
            n.remove(USIM_AD);
            if let Some(f) = ad {
                n.put(USIM_AD, f, &(0x80..=0xBE).collect::<Vec<u32>>());
            }
            edited(&b, PE_USIM, vec![n.encode().to_vec()])
        };
        // no EF.AD element: the template's (MNC length 2) unless the template sets 3
        let b = usim_with(None);
        assert_eq!(inspect(&b).unwrap().mnc_len, None);
        let u = build(&b, &Carrier { mnc_len: Some(3), normal_mode: true, ..Default::default() }, &sub()).unwrap();
        assert_eq!(file_content(&u, PE_USIM, USIM_AD).unwrap().unwrap(), [0x00, 0x00, 0x00, 0x03]);
        let u = build(&b, &Carrier { normal_mode: true, ..Default::default() }, &sub()).unwrap();
        assert_eq!(file_content(&u, PE_USIM, USIM_AD).unwrap(), None);
        // an EF.AD element without content keeps the template's default
        let b = usim_with(Some(t(USIM_AD, &[])));
        assert_eq!(inspect(&b).unwrap().mnc_len, Some(2));
        let u = build(&b, &Carrier { normal_mode: true, ..Default::default() }, &sub()).unwrap();
        assert_eq!(file_content(&u, PE_USIM, USIM_AD).unwrap().unwrap(), [0x00, 0x00, 0x00, 0x02]);
    }

    #[test]
    fn edited_files_are_guarded_too() {
        use tlv::tlv as t;
        let gfm = |ops: Vec<Vec<u8>>| t(saip::PE_GFM, &[t(0xA0, &t(0x81, &[31])), t(0xA1, &t(0x30, &ops.concat()))].concat());
        // the ISIM's EF.AD (put in normal mode)
        let b = edited(&sample_base(), 0, vec![gfm(vec![t(0x80, &[0x7F, 0xD1, 0x6F, 0xAD]), t(0x81, &[0x80, 0x00, 0x02])])]);
        assert!(inspect(&b).unwrap_err().0.contains("genericFileManagement"));
        // EF.DIR: only when the CSIM's record is removed from it
        let dir_write = gfm(vec![t(0x80, &[0x2F, 0x00]), t(0x81, &[0x61, 0x00])]);
        assert!(inspect(&edited(&sample_base(), 0, vec![dir_write.clone()])).is_ok());
        let aid = [0xA0, 0x00, 0x00, 0x03, 0x43, 0x10, 0x02, 0xF3, 0x10, 0xFF, 0xFF, 0x89, 0x02, 0x00, 0x00, 0xFF];
        let csim = t(PE_CSIM, &[hdr(20), t(0x81, &tlv::oid_from_string("2.23.143.1.2.10").unwrap()), t(0xA2, &t(0xA1, &[t(0x83, &[0x7F, 0xE0]), t(0x84, &aid)].concat()))].concat());
        let b = inserted(&sample_base(), 0, vec![csim], PE_ISIM);
        assert!(inspect(&edited(&b, 0, vec![dir_write])).unwrap_err().0.contains("genericFileManagement"));
    }

    #[test]
    fn writes_through_links_are_followed() {
        use tlv::tlv as t;
        let gfm = |ops: Vec<Vec<u8>>| t(saip::PE_GFM, &[t(0xA0, &t(0x81, &[30])), t(0xA1, &t(0x30, &ops.concat()))].concat());
        let link = |l: &[u8], in_prop: bool| {
            let c7 = t(0xC7, l);
            let extra = if in_prop { t(0xA5, &c7) } else { c7 };
            t(0x62, &[t(0x82, &[0x42, 0x21, 0x00, 0x1C]), t(0x83, &[0x6F, 0x40]), extra].concat())
        };
        for in_prop in [false, true] {
            // DF.TELECOM/EF.MSISDN linked to the USIM's, then selected and filled
            let b = edited(&sample_base(), 0, vec![gfm(vec![t(0x80, &[0x7F, 0x10]), link(&[0x7F, 0xD0, 0x6F, 0x40], in_prop), t(0x80, &[0x6F, 0x40]), t(0x81, &[0xFF; 28])])]);
            assert!(inspect(&b).unwrap_err().0.contains("genericFileManagement"), "{in_prop}");
            // selected and filled in a later element
            let b = edited(&sample_base(), 0, vec![gfm(vec![t(0x80, &[0x7F, 0x10]), link(&[0x7F, 0xD0, 0x6F, 0x40], in_prop)]), gfm(vec![t(0x80, &[0x7F, 0x10, 0x6F, 0x40]), t(0x81, &[0xFF; 28])])]);
            assert!(inspect(&b).unwrap_err().0.contains("genericFileManagement"), "{in_prop}");
        }
        // the link alone is fine
        let b = edited(&sample_base(), 0, vec![gfm(vec![t(0x80, &[0x7F, 0x10]), link(&[0x7F, 0xD0, 0x6F, 0x40], false)])]);
        assert!(inspect(&b).is_ok());
    }

    #[test]
    fn effective_contents() {
        use tlv::tlv as t;
        // TS.48's EF.DIR: records written with offsets over FF
        let f = t(0xA5, &[t(0xA1, &[t(0x82, &[0x42, 0x21, 0x00, 0x04]), t(0x80, &[12])].concat()), t(0x83, &[1, 2]), t(0x82, &[2]), t(0x83, &[3]), t(0x82, &[3]), t(0x83, &[4])].concat());
        assert_eq!(effective_content(&f, None, None).unwrap().unwrap(), [1, 2, 0xFF, 0xFF, 3, 0xFF, 0xFF, 0xFF, 4, 0xFF, 0xFF, 0xFF]);
        // a fill pattern; a template default size
        let f = t(0xA5, &[t(0xA1, &t(0xA5, &t(0xC1, &[0x80, 0x01, 0x00]))), t(0x83, &[9])].concat());
        assert_eq!(effective_content(&f, Some(5), None).unwrap().unwrap(), [9, 0x01, 0x00, 0x00, 0x00]);
        // past the end; no size
        let f = t(0xA5, &[t(0xA1, &t(0x80, &[2])), t(0x83, &[1, 2, 3])].concat());
        assert!(effective_content(&f, None, None).is_err());
        assert_eq!(effective_content(&t(0xA5, &t(0x83, &[1])), None, None).unwrap(), None);
    }

    #[test]
    fn spn_encodings() {
        assert_eq!(encode_spn("A@_$").unwrap()[..5], [0x00, 0x41, 0x00, 0x11, 0x02]);
        let u = encode_spn("中国").unwrap();
        assert_eq!(&u[..6], &[0x00, 0x80, 0x4E, 0x2D, 0x56, 0xFD]);
        assert!(u[6..].iter().all(|b| *b == 0xFF));
        assert!(encode_spn(&"x".repeat(17)).is_none());
    }

    fn key_a() -> Vec<u8> {
        // RFC 7748 §6.1: Alice's X25519 public key
        hex::decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a").unwrap()
    }

    fn key_b() -> Vec<u8> {
        // a compressed P-256 point (the generator)
        hex::decode("036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296").unwrap()
    }

    #[test]
    fn suci_encodings() {
        // pySim's EF_SUCI_Calc_Info format: A0 (scheme, key index)..., A1 (80 id, 81 key)...
        let s = Suci { scheme: SUCI_PROFILE_A, key_id: 10, public_key: key_a(), by_usim: false };
        let c = encode_suci_calc_info(&s).unwrap();
        assert_eq!(hex::encode(&c[..11]), "a0020101a12580010a8120");
        assert_eq!(&c[11..], &key_a()[..]);
        assert_eq!(decode_suci_calc_info(&c), Some((vec![1], vec![10])));
        let mut padded = c.clone();
        padded.extend([0xFF; 40]);
        assert_eq!(decode_suci_calc_info(&padded), Some((vec![1], vec![10])));
        let b = Suci { scheme: SUCI_PROFILE_B, key_id: 255, public_key: key_b(), by_usim: true };
        assert_eq!(hex::encode(&encode_suci_calc_info(&b).unwrap()[..11]), "a0020201a1268001ff8121");
        // the null scheme: no key list (TS.48 v5 writes it so)
        assert_eq!(encode_suci_calc_info(&Suci { scheme: SUCI_NULL, key_id: 0, public_key: vec![], by_usim: false }).unwrap(), [0xA0, 0x02, 0x00, 0x00]);
        assert_eq!(decode_suci_calc_info(&[0xA0, 0x02, 0x00, 0x00, 0xFF, 0xFF]), Some((vec![0], vec![])));
        assert_eq!(decode_suci_calc_info(&[0xA0, 0x02, 0x00, 0x00, 0xA1, 0x00, 0xFF]), Some((vec![0], vec![])), "pySim's empty list");
        // malformed: a key index past the list, a key for the null scheme, an empty
        // scheme list, an identifier without its key, data after the lists
        let one_key = [&[0xA1, 0x06, 0x80, 0x01, 0x0A, 0x81, 0x01, 0x55][..]].concat();
        for bad in [
            [&[0xA0, 0x02, 0x01, 0x02][..], &one_key].concat(),
            [&[0xA0, 0x02, 0x01, 0x00][..], &one_key].concat(),
            [&[0xA0, 0x02, 0x00, 0x01][..], &one_key].concat(),
            vec![0xA0, 0x02, 0x01, 0x01],
            vec![0xA0, 0x00, 0xFF],
            vec![0xA0, 0x02, 0x01, 0x01, 0xA1, 0x03, 0x80, 0x01, 0x0A],
            [&[0xA0, 0x02, 0x01, 0x01][..], &one_key, &[0x00]].concat(),
        ] {
            assert_eq!(decode_suci_calc_info(&bad), None, "{}", hex::encode(&bad));
        }
        assert_eq!(decode_suci_calc_info(&[&[0xA0, 0x04, 0x01, 0x01, 0x00, 0x00][..], &one_key, &[0xFF]].concat()), Some((vec![1, 0], vec![10])));
        // key identifier 0 is the null scheme's
        assert!(encode_suci_calc_info(&Suci { scheme: SUCI_PROFILE_A, key_id: 0, public_key: key_a(), by_usim: false }).is_err());
        // a key that does not fit its scheme, the null scheme computed by the USIM, an unknown scheme
        for bad in [
            Suci { scheme: SUCI_PROFILE_A, key_id: 1, public_key: key_b(), by_usim: false },
            Suci { scheme: SUCI_PROFILE_B, key_id: 1, public_key: key_a(), by_usim: false },
            Suci { scheme: SUCI_PROFILE_B, key_id: 1, public_key: [&[0x04][..], &[1; 32]].concat(), by_usim: false },
            Suci { scheme: SUCI_NULL, key_id: 0, public_key: key_a(), by_usim: false },
            Suci { scheme: SUCI_NULL, key_id: 0, public_key: vec![], by_usim: true },
            Suci { scheme: 3, key_id: 0, public_key: vec![], by_usim: false },
        ] {
            assert!(encode_suci_calc_info(&bad).is_err(), "{bad:?}");
        }
        // routing indicator: BCD, first digit low, F padding, 2 RFU bytes
        assert_eq!(encode_routing_indicator("0"), Some([0xF0, 0xFF, 0xFF, 0xFF]));
        assert_eq!(encode_routing_indicator("0123"), Some([0x10, 0x32, 0xFF, 0xFF]));
        assert_eq!(encode_routing_indicator("17"), Some([0x71, 0xFF, 0xFF, 0xFF]));
        for bad in ["", "12345", "1a", "+1", "١"] {
            assert_eq!(encode_routing_indicator(bad), None, "{bad}");
        }
        for r in ["0", "17", "123", "0123"] {
            assert_eq!(decode_routing_indicator(&encode_routing_indicator(r).unwrap()).as_deref(), Some(r));
        }
        assert_eq!(decode_routing_indicator(&[0xFF, 0xFF]), None);
        // digits after the filler, other nibbles, too short
        for bad in [&[0xF1, 0x32, 0xFF, 0xFF][..], &[0x1F, 0x32], &[0x10, 0x3A], &[0x10]] {
            assert_eq!(decode_routing_indicator(bad), None, "{bad:02x?}");
        }
    }

    fn header_services(upp: &[u8]) -> Vec<u32> {
        let pes = saip::split_pes(upp).unwrap();
        let h = Node::of(pes.iter().find(|p| p.tag == PE_HEADER).unwrap()).unwrap();
        Node::parse(h.get(0xA5).unwrap()).unwrap().kids.iter().map(|(t, _)| *t).collect()
    }

    #[test]
    fn suci_is_written() {
        let b = sample_base();
        let i = inspect(&b).unwrap();
        assert!(i.has_suci_files && i.has_usim_suci_file && !i.gfm_writes_suci);
        assert_eq!((i.suci_schemes.clone(), i.suci_key_ids.clone(), i.suci_services, i.routing_indicator.clone()), (vec![0], vec![], Some((true, false)), Some("0".into())));
        // computed by the phone: DF.5GS only, service 124 without 125, no eUICC services
        let carrier = Carrier { suci: Some(Suci { scheme: SUCI_PROFILE_A, key_id: 7, public_key: key_a(), by_usim: false }), routing_indicator: Some("17".into()), ..Default::default() };
        let upp = build(&b, &carrier, &sub()).unwrap();
        let info = file_content(&upp, PE_DF_5GS, DF5GS_SUCI).unwrap().unwrap();
        assert_eq!(info.len(), 0x76, "the base's size, padded with FF");
        assert_eq!(&info[..43], &encode_suci_calc_info(carrier.suci.as_ref().unwrap()).unwrap()[..]);
        assert!(info[43..].iter().all(|b| *b == 0xFF));
        assert_eq!(file_content(&upp, PE_DF_5GS, DF5GS_ROUTING).unwrap().unwrap(), [0x71, 0xFF, 0xFF, 0xFF]);
        assert_eq!(file_content(&upp, PE_DF_SAIP, DFSAIP_SUCI).unwrap(), None, "the USIM's copy is left as it was");
        let ust = file_content(&upp, PE_USIM, USIM_UST).unwrap().unwrap();
        assert!(service(&ust, 124) && !service(&ust, 125));
        assert!(!header_services(&upp).iter().any(|t| matches!(t, 0x95..=0x97)));
        let i = inspect(&upp).unwrap();
        assert_eq!((i.suci_schemes, i.suci_key_ids, i.suci_services, i.routing_indicator), (vec![1], vec![7], Some((true, false)), Some("17".into())));
        // computed by the USIM: DF.SAIP too, service 125, get-identity and profile-b-p256
        let carrier = Carrier { suci: Some(Suci { scheme: SUCI_PROFILE_B, key_id: 2, public_key: key_b(), by_usim: true }), ..Default::default() };
        let upp = build(&b, &carrier, &sub()).unwrap();
        let usim_copy = file_content(&upp, PE_DF_SAIP, DFSAIP_SUCI).unwrap().unwrap();
        assert_eq!(&usim_copy[..44], &encode_suci_calc_info(carrier.suci.as_ref().unwrap()).unwrap()[..]);
        assert_eq!(file_content(&upp, PE_DF_5GS, DF5GS_ROUTING).unwrap(), None, "no routing indicator given: the base's");
        let ust = file_content(&upp, PE_USIM, USIM_UST).unwrap().unwrap();
        assert!(service(&ust, 124) && service(&ust, 125));
        let services = header_services(&upp);
        assert!(services.contains(&0x95) && services.contains(&0x97) && !services.contains(&0x96), "{services:x?}");
        let mut sorted = services.clone();
        sorted.sort();
        assert_eq!(services, sorted, "services stay in definition order");
        // and back to the phone: the eUICC services go again
        let carrier = Carrier { suci: Some(Suci { scheme: SUCI_NULL, key_id: 0, public_key: vec![], by_usim: false }), ..Default::default() };
        let again = build(&upp, &carrier, &sub()).unwrap();
        assert!(!header_services(&again).iter().any(|t| matches!(t, 0x95..=0x97)));
        assert!(!service(&file_content(&again, PE_USIM, USIM_UST).unwrap().unwrap(), 125));
        // without SUCI settings nothing of this changes
        let plain = build(&b, &Carrier::default(), &sub()).unwrap();
        assert_eq!(file_content(&plain, PE_DF_5GS, DF5GS_SUCI).unwrap(), None);
    }

    #[test]
    fn suci_needs_the_5g_files() {
        let b = sample_base();
        let a = Carrier { suci: Some(Suci { scheme: SUCI_PROFILE_A, key_id: 1, public_key: key_a(), by_usim: false }), ..Default::default() };
        let usim = Carrier { suci: Some(Suci { scheme: SUCI_PROFILE_A, key_id: 1, public_key: key_a(), by_usim: true }), ..Default::default() };
        // no DF.5GS
        let no_5gs = edited(&b, PE_DF_5GS, vec![]);
        assert!(build(&no_5gs, &a, &sub()).unwrap_err().0.contains("no DF.5GS"));
        assert!(build(&no_5gs, &Carrier { routing_indicator: Some("1".into()), ..Default::default() }, &sub()).unwrap_err().0.contains("no DF.5GS"));
        assert!(build(&no_5gs, &Carrier::default(), &sub()).is_ok());
        // no DF.SAIP: the phone can compute it, the USIM cannot
        let no_saip = edited(&b, PE_DF_SAIP, vec![]);
        assert!(build(&no_saip, &a, &sub()).is_ok());
        assert!(build(&no_saip, &usim, &sub()).unwrap_err().0.contains("no DF.SAIP"));
        // no EF.UST
        let pes = saip::split_pes(&b).unwrap();
        let mut u = Node::of(pes.iter().find(|p| p.tag == PE_USIM).unwrap()).unwrap();
        u.remove(USIM_UST);
        let no_ust = edited(&b, PE_USIM, vec![u.encode().to_vec()]);
        assert!(build(&no_ust, &a, &sub()).unwrap_err().0.contains("EF.UST"));
        // EF.UST partly written, without its size: the template's (14 bytes for
        // 2.23.143.1.2.4), FF where not written (the template has no default value)
        let partial = tlv::tlv(USIM_UST, &tlv::tlv(0x83, &[0x00; 4]));
        u.put(USIM_UST, partial, &(0x80..=0xBE).collect::<Vec<u32>>());
        let partial_ust = edited(&b, PE_USIM, vec![u.encode().to_vec()]);
        assert_eq!(inspect(&partial_ust).unwrap().suci_services, Some((false, false)), "14 bytes end at service 112");
        let upp = build(&partial_ust, &a, &sub()).unwrap();
        let ust = file_content(&upp, PE_USIM, USIM_UST).unwrap().unwrap();
        assert_eq!(ust.len(), 16, "grown to hold service 124");
        assert_eq!(&ust[..4], &[0; 4]);
        assert!(ust[4..14].iter().all(|b| *b == 0xFF), "FF where the base wrote nothing");
        assert_eq!(&ust[14..], &[0x00, 0x08], "only 124 in the added bytes");
        // an unknown USIM template and no size: not known
        u.put(0x81, tlv::tlv(0x81, &tlv::oid_from_string("2.23.143.1.2.99").unwrap()), &[]);
        let unknown = edited(&b, PE_USIM, vec![u.encode().to_vec()]);
        assert!(build(&unknown, &a, &sub()).unwrap_err().0.contains("size of the base profile's EF.UST is not known"));
        // a routing indicator alone, while the base does not enable SUCI (service 124)
        let pes = saip::split_pes(&b).unwrap();
        let mut u = Node::of(pes.iter().find(|p| p.tag == PE_USIM).unwrap()).unwrap();
        u.put(USIM_UST, tlv::tlv(USIM_UST, &[tlv::tlv(0xA1, &[tlv::tlv(0x83, &[0x6F, 0x38]), tlv::tlv(0x80, &[0x11])].concat()), tlv::tlv(0x83, &[0x00; 17])].concat()), &[]);
        let no_124 = edited(&b, PE_USIM, vec![u.encode().to_vec()]);
        let ri = Carrier { routing_indicator: Some("1".into()), ..Default::default() };
        assert!(build(&no_124, &ri, &sub()).unwrap_err().0.contains("does not enable 5G SUCI"));
        assert!(build(&no_124, &Carrier { suci: Some(Suci { scheme: SUCI_NULL, key_id: 0, public_key: vec![], by_usim: false }), ..ri.clone() }, &sub()).is_ok());
        assert!(build(&b, &ri, &sub()).is_ok(), "the sample base enables it");
        // a bad routing indicator
        assert!(build(&b, &Carrier { routing_indicator: Some("12345".into()), ..Default::default() }, &sub()).unwrap_err().0.contains("routing indicator"));
    }

    #[test]
    fn file_management_of_the_suci_files() {
        use tlv::tlv as t;
        let gfm = |ops: Vec<Vec<u8>>| t(saip::PE_GFM, &[t(0xA0, &t(0x81, &[40])), t(0xA1, &t(0x30, &ops.concat()))].concat());
        let b = sample_base();
        let a = Carrier { suci: Some(Suci { scheme: SUCI_PROFILE_A, key_id: 1, public_key: key_a(), by_usim: false }), ..Default::default() };
        for (what, ops) in [
            ("EF.UST", vec![t(0x80, &[0x7F, 0xD0, 0x6F, 0x38]), t(0x81, &[0xFF])]),
            ("DF.5GS/EF.SUCI_Calc_Info", vec![t(0x80, &[0x7F, 0xD0, 0x5F, 0xC0, 0x4F, 0x07]), t(0x81, &[0xA0, 0x02, 0x00, 0x00])]),
            ("DF.5GS/EF.Routing_Indicator", vec![t(0x80, &[0x3F, 0x00, 0x7F, 0xD0, 0x5F, 0xC0]), t(0x80, &[0x4F, 0x0A]), t(0x81, &[0x21])]),
            ("DF.SAIP/EF.SUCI_Calc_Info", vec![t(0x80, &[0x7F, 0xD0, 0x5F, 0xD0, 0x4F, 0x01]), t(0x81, &[0xA0])]),
            ("through the current ADF", vec![t(0x80, &[0x7F, 0xFF, 0x5F, 0xC0, 0x4F, 0x07]), t(0x81, &[0xA0])]),
        ] {
            let with = edited(&b, 0, vec![gfm(ops)]);
            let i = inspect(&with).unwrap();
            assert!(i.gfm_writes_suci, "{what}");
            // usable without SUCI settings, refused with them
            assert!(build_with(&with, &i, &Carrier::default(), &sub()).is_ok(), "{what}");
            assert!(build_with(&with, &i, &a, &sub()).unwrap_err().0.contains("genericFileManagement"), "{what}");
        }
        // other 5G files are not watched
        let with = edited(&b, 0, vec![gfm(vec![t(0x80, &[0x7F, 0xD0, 0x5F, 0xC0, 0x4F, 0x01]), t(0x81, &[0xFF])])]);
        assert!(!inspect(&with).unwrap().gfm_writes_suci);
    }

    /// `base` with the PE of type `tag` changed by `f`.
    fn with_pe(base: &[u8], tag: u32, f: impl Fn(&mut Node)) -> Vec<u8> {
        let pes = saip::split_pes(base).unwrap();
        let mut n = Node::of(pes.iter().find(|p| p.tag == tag).unwrap()).unwrap();
        f(&mut n);
        edited(base, tag, vec![n.encode().to_vec()])
    }

    /// A file of a template PE with these FCP elements (the base's other elements dropped).
    fn file_with(fcp: Vec<Vec<u8>>, extra: Vec<Vec<u8>>) -> Vec<u8> {
        [tlv::tlv(0xA1, &fcp.concat()), extra.concat()].concat()
    }

    #[test]
    fn suci_base_checks() {
        use tlv::tlv as t;
        let b = sample_base();
        let me = Carrier { suci: Some(Suci { scheme: SUCI_PROFILE_A, key_id: 1, public_key: key_a(), by_usim: false }), ..Default::default() };
        let usim = Carrier { suci: Some(Suci { scheme: SUCI_PROFILE_A, key_id: 1, public_key: key_a(), by_usim: true }), ..Default::default() };
        let fails = |base: &[u8], c: &Carrier, msg: &str| {
            let e = build(base, c, &sub()).unwrap_err().0;
            assert!(e.contains(msg), "{msg}: {e}");
        };
        // optional DF.5GS / DF.SAIP elements are made mandatory (an eUICC must not leave
        // them out, and the settings with them), their templates listed in the header
        let optional = |n: &mut Node| n.put(0xA0, t(0xA0, &t(0x81, &[12])), &[]);
        let base = with_pe(&with_pe(&b, PE_DF_5GS, optional), PE_DF_SAIP, optional);
        let is_mandated = |upp: &[u8], tag: u32| {
            let pes = saip::split_pes(upp).unwrap();
            let n = Node::of(pes.iter().find(|p| p.tag == tag).unwrap()).unwrap();
            Node::parse(n.get(0xA0).unwrap()).unwrap().pos(0x80).is_some()
        };
        let gfste = |upp: &[u8]| -> Vec<String> {
            let pes = saip::split_pes(upp).unwrap();
            let h = Node::of(pes.iter().find(|p| p.tag == PE_HEADER).unwrap()).unwrap();
            Node::parse(h.get(0xA6).unwrap()).unwrap().kids.iter().map(|(_, r)| tlv::oid_to_string(tlv::parse_exact(r).unwrap().value).unwrap()).collect()
        };
        let upp = build(&base, &me, &sub()).unwrap();
        assert!(is_mandated(&upp, PE_DF_5GS) && !is_mandated(&upp, PE_DF_SAIP), "the phone does not need DF.SAIP");
        assert_eq!(gfste(&upp), ["2.23.143.1.2.13"]);
        let upp = build(&base, &usim, &sub()).unwrap();
        assert!(is_mandated(&upp, PE_DF_5GS) && is_mandated(&upp, PE_DF_SAIP));
        assert_eq!(gfste(&upp), ["2.23.143.1.2.13", "2.23.143.1.2.14"]);
        assert_eq!(gfste(&build(&upp, &usim, &sub()).unwrap()), ["2.23.143.1.2.13", "2.23.143.1.2.14"], "listed once");
        assert!(!is_mandated(&build(&base, &Carrier::default(), &sub()).unwrap(), PE_DF_5GS), "without SUCI settings: as the base");
        // the field's file is not the expected one, or not a transparent file, or a link
        let file_id = |n: &mut Node| n.put(DF5GS_SUCI, t(DF5GS_SUCI, &file_with(vec![t(0x82, &[0x41, 0x21]), t(0x83, &[0x4F, 0x09]), t(0x80, &[0x40])], vec![])), &[]);
        fails(&with_pe(&b, PE_DF_5GS, file_id), &me, "has file ID 4F09 instead of 4F07");
        let linear = |n: &mut Node| n.put(DF5GS_SUCI, t(DF5GS_SUCI, &file_with(vec![t(0x82, &[0x42, 0x21, 0x00, 0x40]), t(0x83, &[0x4F, 0x07]), t(0x80, &[0x40])], vec![])), &[]);
        fails(&with_pe(&b, PE_DF_5GS, linear), &me, "not a transparent file");
        let link = |n: &mut Node| n.put(DF5GS_SUCI, t(DF5GS_SUCI, &file_with(vec![t(0x83, &[0x4F, 0x07]), t(0x80, &[0x40]), t(0xC7, &[0x7F, 0xD0, 0x6F, 0x38])], vec![])), &[]);
        fails(&with_pe(&b, PE_DF_5GS, link), &me, "is a link");
        let big_routing = |n: &mut Node| n.put(DF5GS_ROUTING, t(DF5GS_ROUTING, &file_with(vec![t(0x83, &[0x4F, 0x0A]), t(0x80, &[0x08])], vec![])), &[]);
        fails(&with_pe(&b, PE_DF_5GS, big_routing), &me, "not 4 bytes");
        // deactivated: the phone cannot read it; the USIM does not need it
        let deactivated = |n: &mut Node| n.put(DF5GS_SUCI, t(DF5GS_SUCI, &file_with(vec![t(0x82, &[0x41, 0x21]), t(0x83, &[0x4F, 0x07]), t(0x8A, &[0x04]), t(0x80, &[0x40])], vec![])), &[]);
        fails(&with_pe(&b, PE_DF_5GS, deactivated), &me, "deactivated");
        assert!(build(&with_pe(&b, PE_DF_5GS, deactivated), &usim, &sub()).is_ok());
        // computed by the USIM: the phone's copy may be absent; the base's copy in use is then the USIM's
        let no_me_copy = with_pe(&b, PE_DF_5GS, |n| n.remove(DF5GS_SUCI));
        fails(&no_me_copy, &me, "has no EF.SUCI_Calc_Info");
        let upp = build(&no_me_copy, &usim, &sub()).unwrap();
        let i = inspect(&upp).unwrap();
        assert_eq!((i.suci_schemes, i.suci_key_ids, i.suci_services), (vec![1], vec![1], Some((true, true))));
        // SUCI needs a usable routing indicator: the base's, or one set
        let no_routing = with_pe(&b, PE_DF_5GS, |n| n.remove(DF5GS_ROUTING));
        fails(&no_routing, &me, "no usable routing indicator");
        let unset = with_pe(&b, PE_DF_5GS, |n| n.put(DF5GS_ROUTING, t(DF5GS_ROUTING, &file_with(vec![t(0x83, &[0x4F, 0x0A]), t(0xA5, &t(0xC1, &[0xFF]))], vec![])), &[]));
        fails(&unset, &me, "no usable routing indicator");
        assert!(build(&unset, &Carrier { routing_indicator: Some("1".into()), ..me.clone() }, &sub()).is_ok());
        // one USIM only
        let pes = saip::split_pes(&b).unwrap();
        let usim_pe = pes.iter().find(|p| p.tag == PE_USIM).unwrap().raw.to_vec();
        let two = inserted(&b, 0, vec![usim_pe], PE_DF_5GS);
        fails(&two, &me, "one USIM");
    }

    #[test]
    fn linked_directories_count_as_suci_writes() {
        use tlv::tlv as t;
        let gfm = |ops: Vec<Vec<u8>>| t(saip::PE_GFM, &[t(0xA0, &t(0x81, &[41])), t(0xA1, &t(0x30, &ops.concat()))].concat());
        // a DF that is an alias of DF.5GS, then a write under it
        let alias = gfm(vec![t(0x80, &[0x7F, 0xD0]), t(0x62, &[t(0x82, &[0x78]), t(0x83, &[0x5F, 0x99]), t(0xC7, &[0x7F, 0xD0, 0x5F, 0xC0])].concat()), t(0x80, &[0x4F, 0x07]), t(0x81, &[0xA0])]);
        let with = edited(&sample_base(), 0, vec![alias]);
        let i = inspect(&with).unwrap();
        assert!(i.gfm_writes_suci);
        let a = Carrier { suci: Some(Suci { scheme: SUCI_PROFILE_A, key_id: 1, public_key: key_a(), by_usim: false }), ..Default::default() };
        assert!(build_with(&with, &i, &a, &sub()).unwrap_err().0.contains("genericFileManagement"));
        assert!(build_with(&with, &i, &Carrier::default(), &sub()).is_ok());
    }
}
