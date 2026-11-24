//! Minimal BER-TLV / DER codec.
//!
//! Decoding is strict DER: definite, minimally encoded lengths, no
//! truncation, no trailing garbage where a single object is expected, tags of
//! at most three bytes, canonical BOOLEAN/INTEGER/BIT STRING values.  Every decoded object keeps a reference to its exact original
//! encoding (`raw`), because SGP.22 signs and verifies sub-objects as the bytes
//! that were received, never a re-encoding.
//!
//! Tags are represented as the big-endian integer of their raw tag bytes, e.g.
//! `0x5A`, `0x5F37`, `0xBF38`.

use crate::Error;

/// One decoded TLV, borrowing from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    /// Raw tag bytes as integer (`0xBF38`, `0x80`, ...).
    pub tag: u32,
    /// The complete original encoding: tag, length and value.
    pub raw: &'a [u8],
    /// The value (contents) bytes.
    pub value: &'a [u8],
}

impl<'a> Tlv<'a> {
    /// Whether the constructed bit is set in the first tag byte.
    pub fn is_constructed(&self) -> bool {
        self.raw[0] & 0x20 != 0
    }

    /// Iterate over the TLVs contained in the value.
    pub fn children(&self) -> Children<'a> {
        Children { rest: self.value }
    }

    /// Length of the header (tag + length bytes).
    pub fn header_len(&self) -> usize {
        self.raw.len() - self.value.len()
    }

    /// The tag and length bytes only.
    pub fn header(&self) -> &'a [u8] {
        &self.raw[..self.header_len()]
    }

    /// Expect a specific tag.
    pub fn expect(self, tag: u32) -> Result<Self, Error> {
        if self.tag == tag {
            Ok(self)
        } else {
            Err(Error::UnexpectedTag { expected: tag, found: self.tag })
        }
    }
}

/// Parse the tag at the start of `input`; returns (tag, number of bytes).
fn parse_tag(input: &[u8]) -> Result<(u32, usize), Error> {
    let first = *input.first().ok_or(Error::Truncated)?;
    if first & 0x1F != 0x1F {
        return Ok((first as u32, 1));
    }
    // multi-byte tag
    let mut tag = first as u32;
    let mut i = 1;
    loop {
        let b = *input.get(i).ok_or(Error::Truncated)?;
        // DER: no leading 0x80 padding, and the long form only for numbers >= 31
        if i == 1 && (b == 0x80 || (b & 0x80 == 0 && b < 0x1F)) {
            return Err(Error::TagTooLong);
        }
        tag = (tag << 8) | b as u32;
        i += 1;
        if b & 0x80 == 0 {
            break;
        }
        if i >= 3 {
            return Err(Error::TagTooLong);
        }
    }
    Ok((tag, i))
}

/// Parse a definite length; returns (length, number of bytes).
fn parse_len(input: &[u8]) -> Result<(usize, usize), Error> {
    let first = *input.first().ok_or(Error::Truncated)?;
    if first < 0x80 {
        return Ok((first as usize, 1));
    }
    if first == 0x80 {
        return Err(Error::IndefiniteLength);
    }
    let n = (first & 0x7F) as usize;
    if n > 4 {
        return Err(Error::LengthTooLong);
    }
    let bytes = input.get(1..1 + n).ok_or(Error::Truncated)?;
    let mut len = 0usize;
    for b in bytes {
        len = (len << 8) | *b as usize;
    }
    // DER: the long form only when needed, without leading zero bytes
    if len < 0x80 || bytes[0] == 0 {
        return Err(Error::NonMinimalLength);
    }
    Ok((len, 1 + n))
}

/// Parse a single TLV from the start of `input`, returning it and the remainder.
pub fn parse_one(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), Error> {
    let (tag, tlen) = parse_tag(input)?;
    let (len, llen) = parse_len(&input[tlen..])?;
    let hdr = tlen + llen;
    let end = hdr.checked_add(len).ok_or(Error::Truncated)?;
    if end > input.len() {
        return Err(Error::Truncated);
    }
    Ok((Tlv { tag, raw: &input[..end], value: &input[hdr..end] }, &input[end..]))
}

/// Parse exactly one TLV; trailing bytes are an error.
pub fn parse_exact(input: &[u8]) -> Result<Tlv<'_>, Error> {
    let (tlv, rest) = parse_one(input)?;
    if !rest.is_empty() {
        return Err(Error::TrailingData);
    }
    Ok(tlv)
}

/// Parse exactly one TLV with the given tag.
pub fn parse_tagged(input: &[u8], tag: u32) -> Result<Tlv<'_>, Error> {
    parse_exact(input)?.expect(tag)
}

/// Iterator over consecutive TLVs.
#[derive(Debug, Clone)]
pub struct Children<'a> {
    rest: &'a [u8],
}

impl<'a> Children<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Children { rest: data }
    }

    /// Collect all children, failing on malformed content.
    pub fn all(self) -> Result<Vec<Tlv<'a>>, Error> {
        self.collect()
    }
}

impl<'a> Iterator for Children<'a> {
    type Item = Result<Tlv<'a>, Error>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        match parse_one(self.rest) {
            Ok((tlv, rest)) => {
                self.rest = rest;
                Some(Ok(tlv))
            }
            Err(e) => {
                self.rest = &[];
                Some(Err(e))
            }
        }
    }
}

/// A sequential reader over the children of a constructed value, for
/// decoding SEQUENCE types field by field.
pub struct Reader<'a> {
    items: Vec<Tlv<'a>>,
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(value: &'a [u8]) -> Result<Self, Error> {
        Ok(Reader { items: Children::new(value).all()?, pos: 0 })
    }

    /// Peek at the tag of the next item.
    pub fn peek_tag(&self) -> Option<u32> {
        self.items.get(self.pos).map(|t| t.tag)
    }

    /// Take the next item, requiring the given tag.
    pub fn required(&mut self, tag: u32) -> Result<Tlv<'a>, Error> {
        match self.items.get(self.pos) {
            Some(t) if t.tag == tag => {
                self.pos += 1;
                Ok(*t)
            }
            Some(t) => Err(Error::UnexpectedTag { expected: tag, found: t.tag }),
            None => Err(Error::MissingField(tag)),
        }
    }

    /// Take the next item if it has the given tag.
    pub fn optional(&mut self, tag: u32) -> Option<Tlv<'a>> {
        match self.items.get(self.pos) {
            Some(t) if t.tag == tag => {
                self.pos += 1;
                Some(*t)
            }
            _ => None,
        }
    }

    /// Take the next item whatever its tag.
    pub fn any(&mut self) -> Result<Tlv<'a>, Error> {
        let t = self.items.get(self.pos).copied().ok_or(Error::MissingField(0))?;
        self.pos += 1;
        Ok(t)
    }

    /// Skip everything that is left (extensibility: unknown trailing fields).
    pub fn rest(&mut self) -> &[Tlv<'a>] {
        let r = &self.items[self.pos..];
        self.pos = self.items.len();
        r
    }

    /// Find an item anywhere in the remaining items with the given tag,
    /// skipping unknown ones (for extensible types where we only care about
    /// some fields).
    pub fn find(&mut self, tag: u32) -> Option<Tlv<'a>> {
        while let Some(t) = self.items.get(self.pos) {
            self.pos += 1;
            if t.tag == tag {
                return Some(*t);
            }
        }
        None
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.items.len()
    }
}

// ---------------------------------------------------------------------------
// Encoding

/// Encode the tag bytes.
pub fn encode_tag(tag: u32, out: &mut Vec<u8>) {
    if tag > 0xFFFF {
        out.push((tag >> 16) as u8);
    }
    if tag > 0xFF {
        out.push((tag >> 8) as u8);
    }
    out.push(tag as u8);
}

/// Encode a DER (minimal) length.
pub fn encode_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.extend_from_slice(&[0x81, len as u8]);
    } else if len < 0x10000 {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    } else if len < 0x100_0000 {
        out.extend_from_slice(&[0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]);
    } else {
        out.extend_from_slice(&[0x84, (len >> 24) as u8, (len >> 16) as u8, (len >> 8) as u8, len as u8]);
    }
}

/// Returns the encoded length bytes.
pub fn len_bytes(len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(5);
    encode_len(len, &mut v);
    v
}

/// Encode a complete TLV.
pub fn tlv(tag: u32, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    encode_tag(tag, &mut out);
    encode_len(value.len(), &mut out);
    out.extend_from_slice(value);
    out
}

/// Encode a TLV whose value is the concatenation of `parts`.
pub fn tlv_parts(tag: u32, parts: &[&[u8]]) -> Vec<u8> {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = Vec::with_capacity(len + 6);
    encode_tag(tag, &mut out);
    encode_len(len, &mut out);
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

/// Header (tag + length) only, for streaming encodings like BPP segments.
pub fn header(tag: u32, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(6);
    encode_tag(tag, &mut out);
    encode_len(len, &mut out);
    out
}

// ---------------------------------------------------------------------------
// Primitive value helpers

/// Decode a DER INTEGER value (two's complement) of up to 8 bytes.
pub fn decode_int(value: &[u8]) -> Result<i64, Error> {
    if value.is_empty() || value.len() > 8 {
        return Err(Error::InvalidInteger);
    }
    if value.len() > 1 && ((value[0] == 0x00 && value[1] & 0x80 == 0) || (value[0] == 0xFF && value[1] & 0x80 != 0)) {
        return Err(Error::InvalidInteger);
    }
    let mut v: i64 = if value[0] & 0x80 != 0 { -1 } else { 0 };
    for b in value {
        v = (v << 8) | *b as i64;
    }
    Ok(v)
}

/// Encode an INTEGER value (minimal two's complement).
pub fn encode_int(v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        let b = bytes[start];
        let next = bytes[start + 1];
        if (b == 0x00 && next & 0x80 == 0) || (b == 0xFF && next & 0x80 != 0) {
            start += 1;
        } else {
            break;
        }
    }
    bytes[start..].to_vec()
}

/// Decode a BOOLEAN value.
pub fn decode_bool(value: &[u8]) -> Result<bool, Error> {
    match value {
        [0x00] => Ok(false),
        [0xFF] => Ok(true),
        _ => Err(Error::InvalidBoolean),
    }
}

/// Decode a UTF8String value.
pub fn decode_utf8(value: &[u8]) -> Result<String, Error> {
    String::from_utf8(value.to_vec()).map_err(|_| Error::InvalidUtf8)
}

/// Decode a BIT STRING value into (unused_bits, bytes).
pub fn decode_bit_string(value: &[u8]) -> Result<(u8, &[u8]), Error> {
    let (&unused, data) = value.split_first().ok_or(Error::InvalidBitString)?;
    if unused > 7 || (data.is_empty() && unused != 0) {
        return Err(Error::InvalidBitString);
    }
    // DER: the unused bits are zero
    if let Some(last) = data.last() {
        if last & ((1u8 << unused) - 1) != 0 {
            return Err(Error::InvalidBitString);
        }
    }
    Ok((unused, data))
}

/// Encode a named-bit BIT STRING value from a single leading byte, removing
/// trailing zero bits as DER requires (this matches what asn1tools / pySim
/// produce for NotificationEvent values).
pub fn encode_named_bits_byte(b: u8) -> Vec<u8> {
    if b == 0 {
        return vec![0x00];
    }
    let unused = b.trailing_zeros() as u8;
    vec![unused, b]
}

/// Format an OBJECT IDENTIFIER value as dotted string.
pub fn oid_to_string(value: &[u8]) -> Result<String, Error> {
    if value.is_empty() {
        return Err(Error::InvalidOid);
    }
    let mut arcs: Vec<u64> = Vec::new();
    let mut cur: u64 = 0;
    let mut in_progress = false;
    for &b in value {
        if cur > (u64::MAX >> 7) || (b == 0x80 && !in_progress) {
            return Err(Error::InvalidOid);
        }
        cur = (cur << 7) | (b & 0x7F) as u64;
        in_progress = true;
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let (a0, a1) = if cur < 40 {
                    (0, cur)
                } else if cur < 80 {
                    (1, cur - 40)
                } else {
                    (2, cur - 80)
                };
                arcs.push(a0);
                arcs.push(a1);
            } else {
                arcs.push(cur);
            }
            cur = 0;
            in_progress = false;
        }
    }
    if in_progress {
        return Err(Error::InvalidOid);
    }
    Ok(arcs.iter().map(|a| a.to_string()).collect::<Vec<_>>().join("."))
}

/// Encode a dotted OID string into its value bytes.
/// Arcs are canonical decimal numbers (no sign, no leading zeros).
pub fn oid_from_string(s: &str) -> Result<Vec<u8>, Error> {
    let arcs: Vec<u64> = s
        .split('.')
        .map(|p| {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || (p.len() > 1 && p.starts_with('0')) {
                return Err(Error::InvalidOid);
            }
            p.parse::<u64>().map_err(|_| Error::InvalidOid)
        })
        .collect::<Result<_, _>>()?;
    if arcs.len() < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40) {
        return Err(Error::InvalidOid);
    }
    // the first two arcs share a subidentifier: it must not overflow
    let first = arcs[0].checked_mul(40).and_then(|v| v.checked_add(arcs[1])).ok_or(Error::InvalidOid)?;
    let mut out = Vec::new();
    let mut push = |mut v: u64| {
        let mut tmp = vec![(v & 0x7F) as u8];
        v >>= 7;
        while v > 0 {
            tmp.push(((v & 0x7F) as u8) | 0x80);
            v >>= 7;
        }
        tmp.reverse();
        out.extend_from_slice(&tmp);
    };
    push(first);
    for a in &arcs[2..] {
        push(*a);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_and_lengths() {
        let data = tlv(0xBF38, &[1, 2, 3]);
        assert_eq!(data, vec![0xBF, 0x38, 0x03, 1, 2, 3]);
        let t = parse_exact(&data).unwrap();
        assert_eq!(t.tag, 0xBF38);
        assert_eq!(t.value, &[1, 2, 3]);
        let big = vec![0u8; 300];
        let enc = tlv(0x5F37, &big);
        assert_eq!(&enc[..5], &[0x5F, 0x37, 0x82, 0x01, 0x2C]);
        assert_eq!(parse_exact(&enc).unwrap().value.len(), 300);
    }

    #[test]
    fn malformed_does_not_panic() {
        for input in [
            &[][..],
            &[0x30],
            &[0x30, 0x80, 0x00, 0x00],
            &[0x30, 0x85, 1, 1, 1, 1, 1],
            &[0x30, 0x05, 1],
            &[0xBF, 0xFF, 0xFF, 0x01, 0x00],
            &[0x30, 0x82, 0xFF],
            &[0x04, 0x81, 0x01, 0x00],       // non-minimal length
            &[0x04, 0x82, 0x00, 0x81, 0x00], // leading zero in length
        ] {
            assert!(parse_exact(input).is_err(), "{input:02x?}");
        }
        assert!(matches!(parse_exact(&[0x04, 0x00, 0x00]), Err(Error::TrailingData)));
    }

    #[test]
    fn ints() {
        for v in [0i64, 1, 127, 128, 255, 256, -1, -128, -129, 65535, i64::MAX, i64::MIN] {
            assert_eq!(decode_int(&encode_int(v)).unwrap(), v, "{v}");
        }
        assert_eq!(encode_int(128), vec![0x00, 0x80]);
        assert_eq!(encode_int(1), vec![0x01]);
        assert!(decode_int(&[0x00, 0x01]).is_err());
        assert!(decode_int(&[0xFF, 0x80]).is_err());
        assert!(decode_bool(&[0x01]).is_err());
        assert!(decode_bit_string(&[0x07, 0x81]).is_err());
        assert!(decode_bit_string(&[0x07, 0x80]).is_ok());
    }

    #[test]
    fn oids() {
        for s in ["2.23.146.1.2.1.4", "1.2.840.10045.4.3.2", "2.999.10", "2.5.4.5"] {
            let v = oid_from_string(s).unwrap();
            assert_eq!(oid_to_string(&v).unwrap(), s);
        }
        // the largest first subidentifier, then one past it (no overflow, no wrap)
        assert!(oid_from_string("2.18446744073709551535").is_ok());
        assert!(oid_from_string("2.18446744073709551536").is_err());
        assert!(oid_from_string("2.18446744073709551600").is_err());
        // canonical arcs only
        for bad in ["2.00999.010", "+2.999", "2.+999", "2..1", "2.999.", "1.40", "3.1", "2"] {
            assert!(oid_from_string(bad).is_err(), "{bad}");
        }
        assert!(oid_from_string("2.0").is_ok());
    }

    #[test]
    fn named_bits() {
        assert_eq!(encode_named_bits_byte(0x80), vec![7, 0x80]);
        assert_eq!(encode_named_bits_byte(0x40), vec![6, 0x40]);
        assert_eq!(encode_named_bits_byte(0x10), vec![4, 0x10]);
    }
}
