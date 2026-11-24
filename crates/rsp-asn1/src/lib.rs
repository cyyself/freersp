//! SGP.22 RSP data types needed by an ES9+ SM-DP+ (and by a test eUICC),
//! on top of a small strict BER-TLV/DER codec.
//!
//! The types are hand-written from `RSPDefinitions` (pySim
//! `pySim/esim/asn1/rsp/rsp.asn`).  Every decoded type that is covered by a
//! signature keeps the exact received bytes of the signed part, so signatures
//! are always verified over the original encoding.

pub mod bcd;
pub mod build;
pub mod saip;
pub mod sgp22;
pub mod tlv;

pub use sgp22::*;

/// Decoding errors.  Decoding never panics on malformed input.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("truncated TLV")]
    Truncated,
    #[error("non-minimal (non-DER) length encoding")]
    NonMinimalLength,
    #[error("indefinite length not allowed")]
    IndefiniteLength,
    #[error("length field too long")]
    LengthTooLong,
    #[error("tag too long")]
    TagTooLong,
    #[error("trailing data after TLV")]
    TrailingData,
    #[error("unexpected tag: expected {expected:#x}, found {found:#x}")]
    UnexpectedTag { expected: u32, found: u32 },
    #[error("missing mandatory field {0:#x}")]
    MissingField(u32),
    #[error("invalid INTEGER")]
    InvalidInteger,
    #[error("invalid BOOLEAN")]
    InvalidBoolean,
    #[error("invalid UTF8String")]
    InvalidUtf8,
    #[error("invalid BIT STRING")]
    InvalidBitString,
    #[error("invalid OBJECT IDENTIFIER")]
    InvalidOid,
    #[error("invalid value: {0}")]
    InvalidValue(&'static str),
    #[error("invalid SAIP profile package: {0}")]
    InvalidUpp(&'static str),
}
