//! `veuicc`: test PKI generation, virtual card management and an lpac
//! wrapper that serves lpac's `stdio` APDU driver from a virtual card.

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use veuicc::apdu::ApduHandler;
use veuicc::pki::{make_eid, Pki, PkiOptions};
use veuicc::Card;

#[derive(Parser)]
#[command(name = "veuicc", about = "Virtual SGP.22 eUICC for SM-DP+ testing (with lpac's stdio APDU driver)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Test PKI management.
    Pki {
        #[command(subcommand)]
        cmd: PkiCmd,
    },
    /// Virtual card management.
    Card {
        #[command(subcommand)]
        cmd: CardCmd,
    },
    /// Write a synthetic UPP (header PE with the ICCID + opaque PEs) for tests.
    SynthUpp {
        #[arg(long)]
        iccid: String,
        #[arg(long)]
        out: PathBuf,
        /// Number and size of filler PEs.
        #[arg(long, default_value_t = 8)]
        pes: usize,
        #[arg(long, default_value_t = 1200)]
        pe_size: usize,
        /// Add a USIM PE with this IMSI in EF.IMSI.
        #[arg(long)]
        imsi: Option<String>,
    },
    /// Write a complete base profile for templates (MF, USIM, ISIM; tests only).
    SampleBase {
        #[arg(long)]
        out: PathBuf,
    },
    /// Run lpac with its APDU driver connected to a virtual card:
    /// `veuicc lpac --card DIR -- profile download -a 'LPA:1$...'`
    Lpac {
        /// Card directory.
        #[arg(long)]
        card: PathBuf,
        /// lpac executable (default: $LPAC or `lpac`).
        #[arg(long)]
        lpac: Option<String>,
        /// Kill lpac when an ES10 command with this tag (hex, e.g. BF21) reaches the card.
        #[arg(long)]
        abort_on: Option<String>,
        /// Make the next profile installation fail with this SGP.22 ErrorReason.
        #[arg(long)]
        fail_install: Option<i64>,
        /// Append ES10 command/response pairs (hex) to this file.
        #[arg(long)]
        trace: Option<PathBuf>,
        /// Arguments for lpac.
        #[arg(last = true)]
        args: Vec<String>,
    },
}

#[derive(Subcommand)]
enum PkiCmd {
    /// Generate a private test PKI (CI, DPauth, DPpb, DPtls, DSauth, EUM).
    Init {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "RSP Test")]
        name: String,
        /// EID prefix (IIN) the EUM may issue.
        #[arg(long, default_value = veuicc::pki::DEFAULT_IIN)]
        iin: String,
        /// SM-DP+ OID (subjectAltName registeredID of DPauth/DPpb).
        #[arg(long, default_value = veuicc::pki::DEFAULT_SMDP_OID)]
        smdp_oid: String,
        /// DNS names for the DPtls certificate.
        #[arg(long = "tls-name", default_values_t = vec!["localhost".to_string(), "testsmdpplus1.example.com".to_string()])]
        tls_names: Vec<String>,
        /// EUM certificate variant: `o` (nameConstraints) or `new` (permittedEins).
        #[arg(long, default_value = "o")]
        eum_variant: String,
    },
}

#[derive(Subcommand)]
enum CardCmd {
    /// Create a new virtual card directory.
    New {
        #[arg(long)]
        pki: PathBuf,
        #[arg(long)]
        card: PathBuf,
        /// EID (32 digits); default: generated from the PKI's IIN.
        #[arg(long)]
        eid: Option<String>,
        /// Additional CI certificates to trust (DER/PEM).
        #[arg(long)]
        trust_ci: Vec<String>,
    },
    /// Show card state (profiles, pending notifications).
    Show {
        card: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Pki { cmd: PkiCmd::Init { out, name, iin, smdp_oid, tls_names, eum_variant } } => {
            let names: Vec<&str> = tls_names.iter().map(|s| s.as_str()).collect();
            let pki = Pki::generate(&PkiOptions { name: &name, iin: &iin, smdp_oid: &smdp_oid, tls_names: &names, eum_variant_o: eum_variant != "new" });
            pki.write(&out)?;
            println!("test PKI written to {}", out.display());
        }
        Cmd::Card { cmd: CardCmd::New { pki, card, eid, trust_ci } } => {
            let pki = Pki::load(&pki)?;
            let eid = match eid {
                Some(e) => e,
                None => {
                    let r: [u8; 11] = rsp_crypto::random_bytes();
                    let body: String = r.iter().map(|b| format!("{:02}", b % 100)).collect();
                    make_eid(&pki.iin, &body)
                }
            };
            let mut extra = Vec::new();
            for f in trust_ci {
                let data = std::fs::read(&f).with_context(|| f.clone())?;
                extra.push(rsp_crypto::keys::cert_der_from_bytes(&data));
            }
            let mut c = veuicc::new_card(&pki, &eid, &extra);
            c.save_to(&card)?;
            println!("{eid}");
        }
        Cmd::Card { cmd: CardCmd::Show { card, json } } => {
            let c = Card::load(&card)?;
            if json {
                let v = serde_json::json!({
                    "eid": c.state.eid,
                    "profiles": c.state.profiles,
                    "notifications": c.state.notifications.iter().map(|n| serde_json::json!({
                        "seq": n.seq, "operation": rsp_asn1::pmo::name(n.operation), "address": n.address, "iccid": n.iccid,
                    })).collect::<Vec<_>>(),
                });
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                println!("EID {}", c.state.eid);
                for p in &c.state.profiles {
                    println!("  profile {} {} {} ({})", p.iccid, if p.enabled { "enabled " } else { "disabled" }, p.name, p.spn);
                }
                for n in &c.state.notifications {
                    println!("  notification seq={} {} -> {} iccid={}", n.seq, rsp_asn1::pmo::name(n.operation).unwrap_or("?"), n.address, n.iccid.as_deref().unwrap_or("-"));
                }
            }
        }
        Cmd::SynthUpp { iccid, out, pes, pe_size, imsi } => {
            let upp = match imsi {
                Some(i) => rsp_asn1::saip::synthetic_upp_with_imsi(&iccid, &i, pes, pe_size),
                None => rsp_asn1::saip::synthetic_upp(&iccid, "veuicc synthetic", pes, pe_size),
            };
            std::fs::write(&out, upp)?;
        }
        Cmd::SampleBase { out } => {
            std::fs::write(&out, rsp_asn1::build::sample_base())?;
        }
        Cmd::Lpac { card, lpac, abort_on, fail_install, trace, args } => {
            let code = run_lpac(&card, lpac, abort_on, fail_install, trace, &args)?;
            std::process::exit(code);
        }
    }
    Ok(())
}

fn run_lpac(card_dir: &std::path::Path, lpac: Option<String>, abort_on: Option<String>, fail_install: Option<i64>, trace: Option<PathBuf>, args: &[String]) -> Result<i32> {
    let mut card = Card::load(card_dir)?;
    card.fail_next_install = fail_install;
    let abort_tag = match abort_on {
        Some(t) => Some(u32::from_str_radix(t.trim_start_matches("0x"), 16).context("--abort-on must be a hex tag")?),
        None => None,
    };
    let exe = lpac.or_else(|| std::env::var("LPAC").ok()).unwrap_or_else(|| "lpac".into());
    let mut child = Command::new(&exe)
        .args(args)
        .env("LPAC_APDU", "stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("starting {exe}"))?;
    let mut child_in = child.stdin.take().unwrap();
    let child_out = BufReader::new(child.stdout.take().unwrap());
    let mut handler = ApduHandler::new(&mut card).with_hook(Box::new(move |tag| abort_tag != Some(tag)));
    handler.keep_trace = trace.is_some();
    let stdout = std::io::stdout();
    for line in child_out.lines() {
        let line = line?;
        match serde_json::from_str::<Value>(&line) {
            Ok(v) if v["type"] == "apdu" => {
                let reply = handler.handle_lpac_request(&v["payload"]);
                if handler.aborted {
                    let _ = child.kill();
                    let _ = child.wait();
                    eprintln!("veuicc: aborted lpac at ES10 command {}", abort_tag.map(|t| format!("{t:X}")).unwrap_or_default());
                    write_trace(&trace, &handler.trace)?;
                    drop(handler);
                    card.save()?;
                    return Ok(99);
                }
                writeln!(child_in, "{reply}")?;
                child_in.flush()?;
            }
            _ => {
                let mut o = stdout.lock();
                writeln!(o, "{line}")?;
            }
        }
    }
    let status = child.wait()?;
    write_trace(&trace, &handler.trace)?;
    drop(handler);
    card.save()?;
    if status.code().is_none() {
        bail!("lpac terminated by signal");
    }
    Ok(status.code().unwrap())
}

fn write_trace(path: &Option<PathBuf>, trace: &[(String, String)]) -> Result<()> {
    if let Some(p) = path {
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(p)?;
        for (c, r) in trace {
            writeln!(f, "{c} {r}")?;
        }
    }
    Ok(())
}
