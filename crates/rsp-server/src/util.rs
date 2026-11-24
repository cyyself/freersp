//! Small helpers: time, identifiers, log-safe tags.

use std::time::{SystemTime, UNIX_EPOCH};

/// Current unix time in seconds.
pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// RFC 3339 rendering of a unix timestamp.
pub fn fmt_time(t: i64) -> String {
    if t <= 0 {
        return String::new();
    }
    if t > MAX_TIME {
        return format!("@{t}");
    }
    let mut s = String::new();
    use std::fmt::Write;
    // humantime's Display fails (instead of panicking via to_string) for out-of-range values
    match write!(s, "{}", humantime::format_rfc3339_seconds(UNIX_EPOCH + std::time::Duration::from_secs(t as u64))) {
        Ok(()) => s,
        Err(_) => format!("@{t}"),
    }
}

/// Latest accepted timestamp (9999-12-31T23:59:59Z).
pub const MAX_TIME: i64 = 253402300799;

/// Parse an expiry: a duration from now (`7d`, `12h`, `30m`) or an RFC 3339
/// time; it must lie in the future and before year 10000.
pub fn parse_expiry(s: &str) -> anyhow::Result<i64> {
    let s = s.trim();
    let t = if let Ok(d) = humantime::parse_duration(s) {
        i64::try_from(d.as_secs()).ok().and_then(|d| now().checked_add(d))
    } else if let Ok(t) = humantime::parse_rfc3339_weak(s) {
        t.duration_since(UNIX_EPOCH).ok().and_then(|d| i64::try_from(d.as_secs()).ok())
    } else {
        anyhow::bail!("cannot parse expiry {s:?}: use a duration like 7d / 12h or an RFC 3339 time")
    };
    match t {
        Some(t) if t <= MAX_TIME => Ok(t),
        _ => anyhow::bail!("expiry {s:?} is out of range"),
    }
}

const MID_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// A random matching ID: 25 symbols from a 32-symbol alphabet (125 bits),
/// grouped with dashes: `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX`.
pub fn generate_matching_id() -> String {
    let bytes: [u8; 25] = rsp_crypto::random_bytes();
    let mut s = String::with_capacity(29);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && i % 5 == 0 {
            s.push('-');
        }
        s.push(MID_ALPHABET[(*b & 0x1F) as usize] as char);
    }
    s
}

/// Matching IDs must be [A-Z0-9-] (SGP.22 allows more, lpac only these).
pub fn is_valid_matching_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'-')
}

/// A log-safe tag for a matching ID: short prefix plus a hash.
pub fn mid_tag(mid: &str) -> String {
    let h = rsp_crypto::sha256(&[b"rsp-server matching id", mid.as_bytes()]);
    // a short literal prefix only for long IDs, so it never reveals a short one
    let prefix: String = if mid.chars().count() >= 16 { mid.chars().take(3).collect() } else { String::new() };
    format!("{prefix}…#{}", hex::encode(&h[..4]))
}

/// Hash of a matching ID for storing in logs / sessions.
pub fn mid_hash(mid: &str) -> String {
    hex::encode(&rsp_crypto::sha256(&[b"rsp-server matching id", mid.as_bytes()])[..8])
}

/// Confirmation code hash as used by SGP.22: SHA-256(CC), hex.
pub fn cc_hash(cc: &str) -> String {
    hex::encode(rsp_crypto::sha256(&[cc.as_bytes()]))
}

/// The activation code string for an order.
/// The one-tap eSIM installation link for an activation code (iOS 17.4 and
/// later open it in the eSIM setup; elsewhere it shows Apple's page).
pub fn install_link(activation_code: &str) -> String {
    let mut s = String::from("https://esimsetup.apple.com/esim_qrcode_provisioning?carddata=");
    for b in activation_code.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => s.push(b as char),
            _ => s.push_str(&format!("%{b:02X}")),
        }
    }
    s
}

pub fn activation_code(smdp_address: &str, matching_id: &str, cc_required: bool) -> String {
    if cc_required {
        format!("LPA:1${smdp_address}${matching_id}$$1")
    } else {
        format!("LPA:1${smdp_address}${matching_id}")
    }
}

/// Random admin/API token.
pub fn generate_token() -> String {
    hex::encode(rsp_crypto::random_bytes::<24>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_ids() {
        let m = generate_matching_id();
        assert_eq!(m.len(), 29);
        assert!(is_valid_matching_id(&m));
        assert_ne!(m, generate_matching_id());
        assert!(!is_valid_matching_id("abc"));
        assert!(!is_valid_matching_id("../x"));
        assert!(!mid_tag(&m).contains(&m[5..]));
        assert!(!mid_tag("ABC").contains("ABC"));
    }

    #[test]
    fn expiry_bounds() {
        assert!(parse_expiry("7d").is_ok());
        assert!(parse_expiry("100000000y").is_err());
        assert!(parse_expiry("9999-12-31T23:59:59Z").is_ok());
        assert_eq!(fmt_time(MAX_TIME + 10), format!("@{}", MAX_TIME + 10));
    }

    #[test]
    fn ac() {
        assert_eq!(activation_code("a.example", "M-1", false), "LPA:1$a.example$M-1");
        assert_eq!(activation_code("a.example", "M-1", true), "LPA:1$a.example$M-1$$1");
    }
}
