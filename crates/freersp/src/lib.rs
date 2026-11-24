//! Helpers of the `freersp` command: the client of a platform's portal API
//! (as an organisation), input files, hidden prompts and reports.

pub mod client;
pub mod files;
pub mod report;
pub mod term;

/// Current unix time in seconds.
pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// RFC 3339 rendering of a unix timestamp (empty for 0 or less).
pub fn fmt_time(t: i64) -> String {
    if t <= 0 {
        return String::new();
    }
    if t > 253402300799 {
        return format!("@{t}");
    }
    use std::fmt::Write;
    let mut s = String::new();
    match write!(s, "{}", humantime::format_rfc3339_seconds(std::time::UNIX_EPOCH + std::time::Duration::from_secs(t as u64))) {
        Ok(()) => s,
        Err(_) => format!("@{t}"),
    }
}

/// `n` random bytes, hex (test file names).
#[cfg(test)]
pub(crate) fn random_hex(n: usize) -> String {
    use rand_core::RngCore;
    let mut b = vec![0u8; n];
    rand_core::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}
