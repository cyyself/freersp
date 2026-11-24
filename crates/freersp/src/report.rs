//! Output of the `freersp` commands, the same on the server and as an
//! organisation: activation codes with their QR codes, the results of a sheet
//! build and of "Generate AC".

use rsp_server::qr;
use anyhow::{bail, Result};
use std::path::{Path, PathBuf};

pub fn print_json<T: serde::Serialize>(v: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

pub fn csv_cell(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// `+08:00`, `-0530`, `8`, `UTC` → minutes east of UTC.
pub fn parse_tz(s: &str) -> Result<i32> {
    let s = s.trim();
    if s.eq_ignore_ascii_case("utc") || s.eq_ignore_ascii_case("z") || s == "0" {
        return Ok(0);
    }
    let (sign, rest) = match s.as_bytes().first() {
        Some(b'+') => (1, &s[1..]),
        Some(b'-') => (-1, &s[1..]),
        _ => (1, s),
    };
    let digits: String = rest.chars().filter(|c| *c != ':').collect();
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        bail!("time zone must look like +08:00");
    }
    let (h, m) = match digits.len() {
        1 | 2 => (digits.parse::<i32>()?, 0),
        3 | 4 => (digits[..digits.len() - 2].parse::<i32>()?, digits[digits.len() - 2..].parse::<i32>()?),
        _ => bail!("time zone must look like +08:00"),
    };
    if h > 14 || m > 59 {
        bail!("time zone must look like +08:00");
    }
    Ok(sign * (h * 60 + m))
}

/// Print an activation code, its QR code, and write the QR files.
pub fn print_ac_str(ac: &str, order_id: i64, qr_dir: Option<&Path>, terminal: bool) -> Result<()> {
    println!("{ac}");
    if terminal {
        println!("{}", qr::terminal(ac)?);
    }
    if let Some(dir) = qr_dir {
        let (p, s) = qr::write_files(dir, order_id, ac)?;
        eprintln!("wrote {} and {}", p.display(), s.display());
    }
    Ok(())
}

/// Print a "Generate AC" result (`template issue`, local or remote).
pub fn print_issue_report(r: &serde_json::Value, template: &str, json: bool, qr_dir: Option<&Path>, terminal: bool) -> Result<()> {
    if json {
        print_json(r)?;
    }
    if let Some(errors) = r["errors"].as_array() {
        if !json {
            for e in errors {
                eprintln!("{}", e["error"].as_str().unwrap_or(""));
            }
        }
        bail!("nothing was added");
    }
    let x = &r["results"][0];
    let s = |k: &str| x[k].as_str().unwrap_or("").to_string();
    if x["ok"] != true && s("code_error").is_empty() {
        bail!("{}", s("error"));
    }
    if !json {
        eprintln!("added {} (IMSI {}) from template {template}", s("iccid"), s("imsi"));
    }
    if !s("code_error").is_empty() {
        bail!("{}", s("code_error"));
    }
    if let Some(order_id) = x["order_id"].as_i64() {
        let ac = s("activation_code");
        if json {
            // the QR files all the same
            if let Some(dir) = qr_dir {
                qr::write_files(dir, order_id, &ac)?;
            }
            return Ok(());
        }
        eprintln!("order #{order_id} created");
        print_ac_str(&ac, order_id, qr_dir, terminal)?;
        println!("install link: {}", s("install_link"));
    }
    Ok(())
}

/// Print a sheet build report (`template build`, local or remote).
pub fn print_build_report(r: &serde_json::Value, dry_run: bool, out: Option<PathBuf>) -> Result<()> {
    for i in r["ignored_columns"].as_array().into_iter().flatten() {
        eprintln!("ignored column {i}");
    }
    if let Some(errors) = r["errors"].as_array() {
        for e in errors {
            match e["line"].as_i64() {
                Some(0) | None => eprintln!("{}", e["error"].as_str().unwrap_or("")),
                Some(l) => eprintln!("line {l}: {}", e["error"].as_str().unwrap_or("")),
            }
        }
        bail!("{}", r["error"].as_str().unwrap_or("the sheet has errors"));
    }
    if dry_run {
        println!("{} row(s) checked: all can be imported", r["would_import"]);
        return Ok(());
    }
    let mut csv = String::from("line,iccid,imsi,group,activation_code,error\n");
    for x in r["results"].as_array().into_iter().flatten() {
        let s = |k: &str| x[k].as_str().unwrap_or("").to_string();
        let err = [s("error"), s("code_error")].into_iter().filter(|e| !e.is_empty()).collect::<Vec<_>>().join("; ");
        if x["ok"] == true {
            println!("imported {}  {}  {}", s("iccid"), s("imsi"), s("activation_code"));
        } else if !s("code_error").is_empty() {
            eprintln!("line {}: {} {}", x["line"], s("iccid"), s("code_error"));
        } else {
            eprintln!("line {}: {err}", x["line"]);
        }
        csv.push_str(&[x["line"].to_string(), s("iccid"), s("imsi"), s("group"), s("activation_code"), err].iter().map(|c| csv_cell(c)).collect::<Vec<_>>().join(","));
        csv.push('\n');
    }
    println!("{} imported, {} failed, {} activation code(s), {} code(s) failed", r["imported"], r["failed"], r["codes"], r["codes_failed"]);
    if let Some(o) = out {
        // activation codes: readable by the owner only, also when the file existed
        qr::write_private(&o, csv.as_bytes())?;
        println!("results written to {}", o.display());
    }
    if r["failed"].as_u64().unwrap_or(0) > 0 || r["codes_failed"].as_u64().unwrap_or(0) > 0 {
        bail!("some rows were not imported or have no activation code");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_zones() {
        assert_eq!(parse_tz("+08:00").unwrap(), 480);
        assert_eq!(parse_tz("-0530").unwrap(), -330);
        assert_eq!(parse_tz("UTC").unwrap(), 0);
        // never a panic on text that is not ASCII digits
        for bad in ["€", "+€", "1€", "+0€:00", "ab:cd", "+25:00"] {
            assert!(parse_tz(bad).is_err(), "{bad}");
        }
    }

    /// The results (activation codes) are private even when --out names an
    /// existing, world-readable file.
    #[cfg(unix)]
    #[test]
    fn results_replace_an_existing_file_privately() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("freersp-report-{}-{}", std::process::id(), crate::random_hex(4)));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("codes.csv");
        std::fs::write(&out, "old\n").unwrap();
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o644)).unwrap();
        let r = serde_json::json!({"results": [{"line": 2, "ok": true, "iccid": "8944000000000000017", "imsi": "001010000000017", "activation_code": "LPA:1$x$Y"}], "imported": 1, "failed": 0, "codes": 1, "codes_failed": 0});
        print_build_report(&r, false, Some(out.clone())).unwrap();
        assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(std::fs::read_to_string(&out).unwrap().contains("LPA:1$x$Y"));
        std::fs::remove_dir_all(&dir).ok();
    }
}
