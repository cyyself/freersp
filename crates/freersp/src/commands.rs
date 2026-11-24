//! The commands as an organisation of a platform, through the portal's tenant
//! API with the organisation's API key: the same output as on the server.

use crate::{Cmd, IssueArgs, NotifCmd, OrderCmd, ProfileCmd, SessionCmd, TemplateCmd};
use anyhow::{bail, Context, Result};
use http::Method;
use base64::Engine;
use freersp::client::{query, seg, Body, Login, Remote};
use freersp::files::{collect_ders, find_meta, parse_key, read_base, MAX_SHEET_BYTES};
use freersp::report::{parse_tz, print_ac_str, print_build_report, print_issue_report, print_json};
use freersp::term::read_keys;
use freersp::{fmt_time, now};
use serde_json::{json, Value};
use zeroize::Zeroizing;

fn st(v: &Value) -> &str {
    v.as_str().unwrap_or("-")
}

fn opt(v: &Value) -> Option<&str> {
    v.as_str()
}

fn num(v: &Value) -> i64 {
    v.as_i64().unwrap_or(0)
}

fn order_ref(v: &Value) -> String {
    v.as_i64().map(|o| format!("#{o}")).unwrap_or_else(|| "-".into())
}

fn time(v: &Value) -> String {
    v.as_i64().map(fmt_time).unwrap_or_else(|| "-".into())
}

fn profile_row(p: &Value) {
    println!("{:<20}  {:<10} {:<24} eid={} msisdn={} order={}", st(&p["iccid"]), st(&p["state"]), st(&p["name"]), st(&p["eid"]), st(&p["msisdn"]), order_ref(&p["order_id"]));
}

/// Run one command against the platform.
pub fn run(l: &Login, tenant: Option<&str>, cmd: Cmd) -> Result<()> {
    let server_only = match &cmd {
        Cmd::Db { .. } => Some("db"),
        Cmd::Tenant { .. } => Some("tenant"),
        Cmd::User { .. } => Some("user"),
        Cmd::Outbox { .. } => Some("outbox"),
        Cmd::Sessions { cmd: SessionCmd::Expire } => Some("sessions expire"),
        _ => None,
    };
    if let Some(c) = server_only {
        bail!("`freersp {c}` works on the platform's server (its database), not as an organisation through {}; there, give -c CONFIG (or `freersp logout`)", l.server);
    }
    let r = Remote::connect(l)?;
    if let Some(t) = tenant {
        if t != r.org {
            bail!("the API key belongs to organisation {}, not {t}", r.org);
        }
    }
    match cmd {
        Cmd::Whoami => {
            let w = &r.whoami()?;
            println!("platform:     {}", r.server());
            println!("organisation: {} ({}, {})", st(&w["organisation"]["name"]), r.org, st(&w["organisation"]["status"]));
            println!("API key:      {:?}, role {}", st(&w["key"]["name"]), st(&w["key"]["role"]));
            println!("SM-DP+:       {}", st(&w["smdp_address"]));
            Ok(())
        }
        Cmd::Profile { cmd } => profile(&r, cmd),
        Cmd::Order { cmd } => order(&r, cmd),
        Cmd::Template { cmd } => template(&r, cmd),
        Cmd::Notifications { cmd } => notifications(&r, cmd),
        Cmd::Sessions { cmd: SessionCmd::List { state, limit, json } } => {
            let v = r.get(&format!("sessions{}", query(&[("state", state), ("limit", Some(limit.to_string()))])))?;
            if json {
                return print_json(&v["sessions"]);
            }
            for s in v["sessions"].as_array().into_iter().flatten() {
                println!("{}  {:<13} eid={} iccid={} order={} created={} {}", st(&s["transaction_id"]), st(&s["state"]), st(&s["eid"]), st(&s["iccid"]), order_ref(&s["order_id"]), time(&s["created_at"]), opt(&s["error"]).unwrap_or(""));
            }
            Ok(())
        }
        Cmd::Requests { function, ip, eid, order, failed, limit, json } => {
            let order_id = match &order {
                Some(o) => Some(order_id(&r, o)?.to_string()),
                None => None,
            };
            let q = query(&[("function", function), ("remote_addr", ip), ("eid", eid), ("order_id", order_id), ("result", failed.then(|| "failed".into())), ("limit", Some(limit.to_string()))]);
            let v = r.get(&format!("requests{q}"))?;
            if json {
                return print_json(&v["requests"]);
            }
            for x in v["requests"].as_array().into_iter().flatten().rev() {
                println!(
                    "{}  {:<22} {:<10} {:<15} eid={} order={} iccid={} tid={} {}ms {}",
                    time(&x["at"]),
                    st(&x["function"]),
                    st(&x["result"]),
                    st(&x["remote_addr"]),
                    st(&x["eid"]),
                    order_ref(&x["order_id"]),
                    st(&x["iccid"]),
                    st(&x["transaction_id"]),
                    num(&x["duration_ms"]),
                    opt(&x["message"]).unwrap_or("")
                );
            }
            Ok(())
        }
        Cmd::Events { iccid, order, limit, json } => {
            let profile_id = match &iccid {
                Some(i) => Some(num(&r.get(&format!("profiles/{}", seg(i)))?["profile"]["id"]).to_string()),
                None => None,
            };
            let order_id = match &order {
                Some(o) => Some(order_id(&r, o)?.to_string()),
                None => None,
            };
            let v = r.get(&format!("events{}", query(&[("profile_id", profile_id), ("order_id", order_id), ("limit", Some(limit.to_string()))])))?;
            if json {
                return print_json(&v["events"]);
            }
            for e in v["events"].as_array().into_iter().flatten().rev() {
                print_event(e);
            }
            Ok(())
        }
        // refused above, or run before the platform is chosen
        Cmd::Db { .. } | Cmd::Tenant { .. } | Cmd::User { .. } | Cmd::Outbox { .. } | Cmd::Sessions { cmd: SessionCmd::Expire } => unreachable!(),
        Cmd::Login | Cmd::Logout | Cmd::GenMasterKey { .. } | Cmd::GenToken { .. } | Cmd::HashPassword { .. } | Cmd::GenAdminTls { .. } | Cmd::Certs { .. } | Cmd::Man { .. } => unreachable!(),
    }
}

fn print_event(e: &Value) {
    println!(
        "{}  {:<12} {:<14} {} {} {}",
        time(&e["at"]),
        st(&e["actor"]),
        st(&e["action"]),
        opt(&e["iccid"]).unwrap_or(""),
        e["order_id"].as_i64().map(|o| format!("order#{o}")).unwrap_or_default(),
        opt(&e["detail"]).unwrap_or("")
    );
}

fn order_id(r: &Remote, key: &str) -> Result<i64> {
    r.get(&format!("orders/{}", seg(key.trim_start_matches('#'))))?["order"]["id"].as_i64().context("unexpected answer")
}

// ---------------------------------------------------------------- profiles

/// Upload UPPs in batches (each body built in zeroizing memory: UPPs hold keys).
fn import(r: &Remote, paths: &[std::path::PathBuf], meta: &Option<std::path::PathBuf>, spn: Option<String>) -> Result<()> {
    let files = collect_ders(paths)?;
    if files.is_empty() {
        bail!("no .der files found");
    }
    let single = files.len() == 1;
    let (mut ok, mut failed) = (0, 0);
    let mut batch: Vec<(String, Zeroizing<Vec<u8>>, Value)> = Vec::new();
    let mut size = 0usize;
    let mut flush = |batch: &mut Vec<(String, Zeroizing<Vec<u8>>, Value)>| -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let need: usize = batch.iter().map(|(n, u, m)| u.len() * 4 / 3 + n.len() * 2 + m.to_string().len() + 64).sum::<usize>() + 256;
        let mut body = Zeroizing::new(Vec::with_capacity(need));
        body.extend_from_slice(b"{\"spn\":");
        serde_json::to_writer(&mut *body, &spn)?;
        body.extend_from_slice(b",\"files\":[");
        for (i, (name, upp, m)) in batch.iter().enumerate() {
            if i > 0 {
                body.push(b',');
            }
            body.extend_from_slice(b"{\"filename\":");
            serde_json::to_writer(&mut *body, name)?;
            body.extend_from_slice(b",\"meta\":");
            serde_json::to_writer(&mut *body, m)?;
            body.extend_from_slice(b",\"upp\":\"");
            let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(upp.as_slice()));
            body.extend_from_slice(b64.as_bytes());
            body.extend_from_slice(b"\"}");
        }
        body.extend_from_slice(b"]}");
        let v = r.json(Method::POST, "profiles/import", Body::JsonBytes(body))?;
        for x in v["results"].as_array().into_iter().flatten() {
            if x["ok"] == true {
                ok += 1;
                println!("imported {}  {}  ({})", st(&x["iccid"]), st(&x["name"]), st(&x["filename"]));
            } else {
                failed += 1;
                eprintln!("skipped {}: {}", st(&x["filename"]), st(&x["error"]));
            }
        }
        batch.clear();
        Ok(())
    };
    for f in &files {
        let upp = Zeroizing::new(std::fs::read(f).with_context(|| format!("reading {}", f.display()))?);
        // descriptive fields only: keys in a metadata file stay on this machine
        let m = find_meta(f, meta, single)?;
        size += upp.len();
        batch.push((f.display().to_string(), upp, m));
        if batch.len() >= 200 || size >= 8 * 1024 * 1024 {
            flush(&mut batch)?;
            size = 0;
        }
    }
    flush(&mut batch)?;
    println!("{ok} imported, {failed} skipped");
    if ok == 0 {
        bail!("nothing imported");
    }
    Ok(())
}

fn profile(r: &Remote, cmd: ProfileCmd) -> Result<()> {
    match cmd {
        ProfileCmd::Import { paths, meta, spn } => import(r, &paths, &meta, spn),
        ProfileCmd::List { state, search, eid, json } => {
            let mut rows: Vec<Value> = Vec::new();
            let mut total;
            loop {
                let q = query(&[("state", state.clone()), ("q", search.clone()), ("eid", eid.clone()), ("limit", Some("500".into())), ("offset", Some(rows.len().to_string()))]);
                let v = r.get(&format!("profiles{q}"))?;
                total = num(&v["total"]) as usize;
                let page = v["profiles"].as_array().cloned().unwrap_or_default();
                let n = page.len();
                rows.extend(page);
                if n == 0 || rows.len() >= total {
                    break;
                }
            }
            if json {
                return print_json(&rows);
            }
            for p in &rows {
                profile_row(p);
            }
            println!("{total} profile(s)");
            Ok(())
        }
        ProfileCmd::Show { iccid, json } => {
            let v = r.get(&format!("profiles/{}", seg(&iccid)))?;
            if json {
                return print_json(&v);
            }
            let p = &v["profile"];
            println!("ICCID      {}", st(&p["iccid"]));
            println!("tenant     {}", r.org);
            println!("name       {}", st(&p["name"]));
            println!("state      {}", st(&p["state"]));
            println!("EID        {}", st(&p["eid"]));
            println!("SPN        {}", st(&p["spn"]));
            println!("IMSI       {}", st(&p["imsi"]));
            println!("MSISDN     {}", st(&p["msisdn"]));
            println!("order      {}", order_ref(&p["order_id"]));
            println!("UPP        {} bytes", num(&p["upp_size"]));
            println!("created    {}", time(&p["created_at"]));
            println!("updated    {}", time(&p["updated_at"]));
            println!("\nhistory:");
            for e in v["events"].as_array().into_iter().flatten().rev() {
                println!("  {}  {:<12} {:<14} {}", time(&e["at"]), st(&e["actor"]), st(&e["action"]), opt(&e["detail"]).unwrap_or(""));
            }
            if let Some(ns) = v["notifications"].as_array().filter(|n| !n.is_empty()) {
                println!("\nnotifications:");
                for n in ns.iter().rev() {
                    println!(
                        "  {}  {:<5} {:<8} seq={} eid={} sig={} {} {}",
                        time(&n["received_at"]),
                        st(&n["kind"]),
                        st(&n["operation"]),
                        num(&n["seq_number"]),
                        st(&n["eid"]),
                        if n["signature_ok"] == true { "ok" } else { "BAD" },
                        opt(&n["final_result"]).unwrap_or(""),
                        opt(&n["flags"]).unwrap_or("")
                    );
                }
            }
            if let Some(ss) = v["sessions"].as_array().filter(|s| !s.is_empty()) {
                println!("\nsessions:");
                for s in ss.iter().rev() {
                    let ua = opt(&s["user_agent"]).map(|u| format!(" ua={u:?}")).unwrap_or_default();
                    println!("  {}  {} {:<13} eid={} from={}{ua} {}", time(&s["created_at"]), st(&s["transaction_id"]), st(&s["state"]), st(&s["eid"]), st(&s["remote_addr"]), opt(&s["error"]).unwrap_or(""));
                }
            }
            Ok(())
        }
        ProfileCmd::SetState { iccid, state, eid, force, note } => set_state(r, &iccid, &state, eid, force, note),
        ProfileCmd::Retire { iccid, note } => set_state(r, &iccid, "retired", None, false, note),
        ProfileCmd::Recycle { iccid, force, note } => set_state(r, &iccid, "available", None, force, note),
        ProfileCmd::Edit { iccid, name, spn, msisdn, imsi } => {
            let v = r.json(Method::PATCH, &format!("profiles/{}", seg(&iccid)), Body::Json(&json!({"name": name, "spn": spn, "msisdn": msisdn, "imsi": imsi})))?;
            profile_row(&v["profile"]);
            Ok(())
        }
        ProfileCmd::Remove { iccid } => {
            r.json(Method::DELETE, &format!("profiles/{}", seg(&iccid)), Body::Empty)?;
            println!("removed {iccid}");
            Ok(())
        }
    }
}

fn set_state(r: &Remote, iccid: &str, state: &str, eid: Option<String>, force: bool, note: Option<String>) -> Result<()> {
    let v = r.json(Method::POST, &format!("profiles/{}/state", seg(iccid)), Body::Json(&json!({"state": state, "eid": eid, "force": force, "note": note})))?;
    profile_row(&v["profile"]);
    Ok(())
}

// ---------------------------------------------------------------- orders

fn order(r: &Remote, cmd: OrderCmd) -> Result<()> {
    match cmd {
        OrderCmd::Create { single: _, pool, bundle, profiles, count, matching_id, max_downloads, bind_eid, expires, confirmation_code, note, qr: qr_dir, no_terminal_qr, json } => {
            let kind = if pool {
                "pool"
            } else if bundle {
                "bundle"
            } else {
                "single"
            };
            // as on the server: a single code without a selection takes one available profile
            let count = if profiles.is_none() && count.is_none() && kind == "single" { Some(1) } else { count };
            let body = json!({
                "kind": kind, "profile_spec": profiles, "count": count, "matching_id": matching_id, "max_downloads": max_downloads,
                "bound_eid": bind_eid, "expires": expires, "confirmation_code": confirmation_code, "note": note,
            });
            let v = r.json(Method::POST, "orders", Body::Json(&body))?;
            let o = &v["order"];
            if json {
                print_json(o)?;
                if let Some(d) = &qr_dir {
                    rsp_server::qr::write_files(d, num(&o["id"]), st(&o["activation_code"]))?;
                }
                return Ok(());
            }
            eprintln!("order #{} ({}) created", num(&o["id"]), st(&o["kind"]));
            print_ac_str(st(&o["activation_code"]), num(&o["id"]), qr_dir.as_deref(), !no_terminal_qr)
        }
        OrderCmd::List { all, json } => {
            let v = r.get(&format!("orders{}", query(&[("status", Some(if all { "all" } else { "active" }.into())), ("limit", Some("10000".into()))])))?;
            let rows = v["orders"].as_array().cloned().unwrap_or_default();
            if rows.len() >= 10_000 {
                eprintln!("note: only the newest 10000 orders are listed");
            }
            if json {
                return print_json(&rows);
            }
            for o in &rows {
                println!(
                    "#{:<4} {:<7} {:<9} {}  profiles={} left={} downloads={}/{} eid={} expires={} {}",
                    num(&o["id"]),
                    st(&o["kind"]),
                    st(&o["status"]),
                    st(&o["matching_id"]),
                    num(&o["profiles"]),
                    num(&o["remaining"]),
                    num(&o["downloads"]),
                    o["max_downloads"].as_i64().map(|m| m.to_string()).unwrap_or("∞".into()),
                    st(&o["bound_eid"]),
                    time(&o["expires_at"]),
                    opt(&o["note"]).unwrap_or("")
                );
            }
            println!("{} order(s)", rows.len());
            Ok(())
        }
        OrderCmd::Show { order, json } => {
            let v = r.get(&format!("orders/{}", seg(order.trim_start_matches('#'))))?;
            if json {
                return print_json(&v);
            }
            let o = &v["order"];
            println!("order #{} ({}, {})", num(&o["id"]), st(&o["kind"]), st(&o["status"]));
            println!("activation code  {}", st(&o["activation_code"]));
            println!("downloads        {}/{}", num(&o["downloads"]), o["max_downloads"].as_i64().map(|m| m.to_string()).unwrap_or("∞".into()));
            println!("bound EID        {}", st(&o["bound_eid"]));
            println!("confirmation     {}", if o["cc_required"] == true { "required" } else { "no" });
            println!("expires          {}", time(&o["expires_at"]));
            println!("revoked          {}", time(&o["revoked_at"]));
            println!("note             {}", st(&o["note"]));
            println!("\nprofiles:");
            for p in v["profiles"].as_array().into_iter().flatten() {
                println!("  {:>2}. {} {:<10} {} eid={}{}", p["position"], st(&p["iccid"]), st(&p["state"]), st(&p["name"]), st(&p["eid"]), if p["detached"] == true { " (detached)" } else { "" });
            }
            println!("\nhistory:");
            for e in v["events"].as_array().into_iter().flatten().rev() {
                println!("  {}  {:<12} {:<14} {} {}", time(&e["at"]), st(&e["actor"]), st(&e["action"]), opt(&e["iccid"]).unwrap_or(""), opt(&e["detail"]).unwrap_or(""));
            }
            Ok(())
        }
        OrderCmd::Revoke { order } => {
            let v = r.json(Method::POST, &format!("orders/{}/revoke", seg(order.trim_start_matches('#'))), Body::Json(&json!({})))?;
            println!("order #{} revoked at {}", num(&v["order"]["id"]), time(&v["order"]["revoked_at"]));
            Ok(())
        }
        OrderCmd::Push { order, eid } => {
            let v = r.json(Method::POST, &format!("orders/{}/push", seg(order.trim_start_matches('#'))), Body::Json(&json!({"eid": eid})))?;
            println!("order #{} pushed to EID {} (event #{})", num(&v["order"]["id"]), st(&v["push"]["eid"]), num(&v["push"]["id"]));
            Ok(())
        }
        OrderCmd::Unpush { order } => {
            let id = order_id(r, &order)?;
            let v = r.json(Method::DELETE, &format!("orders/{id}/push"), Body::Empty)?;
            println!("{} push(es) of order #{id} withdrawn", num(&v["withdrawn"]));
            Ok(())
        }
        OrderCmd::Pushes { eid, open, limit, json } => {
            let v = r.get(&format!("pushes{}", query(&[("eid", eid), ("open", open.then(|| "true".into())), ("limit", Some(limit.to_string()))])))?;
            if json {
                return print_json(&v["pushes"]);
            }
            println!("{:<6} {:<7} {:<34} {:<20} {:<10} REMOVED", "EVENT", "ORDER", "EID", "PUSHED", "FETCHED");
            for e in v["pushes"].as_array().into_iter().flatten() {
                let removed = e["deleted_at"].as_i64().map(|t| format!("{} ({})", fmt_time(t), opt(&e["delete_reason"]).unwrap_or(""))).unwrap_or_else(|| "-".into());
                println!("{:<6} {:<7} {:<34} {:<20} {:<10} {}", num(&e["id"]), order_ref(&e["order_id"]), st(&e["eid"]), time(&e["created_at"]), num(&e["retrievals"]), removed);
            }
            Ok(())
        }
        OrderCmd::Qr { order, out, no_terminal } => {
            let v = r.get(&format!("orders/{}", seg(order.trim_start_matches('#'))))?;
            print_ac_str(st(&v["order"]["activation_code"]), num(&v["order"]["id"]), out.as_deref(), !no_terminal)
        }
    }
}

// ---------------------------------------------------------------- templates

/// A template by name or #id among those the organisation sees.
fn find_template(r: &Remote, key: &str) -> Result<Value> {
    let v = r.get("templates")?;
    let id = key.strip_prefix('#').unwrap_or(key).parse::<i64>().ok();
    let found: Vec<&Value> = v["templates"].as_array().into_iter().flatten().filter(|t| t["id"].as_i64() == id || t["name"].as_str() == Some(key)).collect();
    match found.as_slice() {
        [t] => Ok((*t).clone()),
        [] => bail!("no template {key:?} (freersp template list)"),
        _ => bail!("several templates are called {key:?}: use #id"),
    }
}

fn template(r: &Remote, cmd: TemplateCmd) -> Result<()> {
    match cmd {
        TemplateCmd::List { json } => {
            let v = r.get("templates")?;
            if json {
                return print_json(&v["templates"]);
            }
            println!("{:<5} {:<8} {:<28} {:<16} {:<10} OP", "ID", "TENANT", "NAME", "APPS", "SHARED");
            for t in v["templates"].as_array().into_iter().flatten() {
                let apps = t["base"]["apps"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join("+")).unwrap_or_default();
                let owner = if t["own"] == true { r.org.clone() } else { "platform".into() };
                println!("{:<5} {:<8} {:<28} {:<16} {:<10} {}", num(&t["id"]), owner, st(&t["name"]), apps, if t["shared"] == true { "yes" } else { "" }, if t["has_op"] == true { "yes" } else { "" });
            }
            Ok(())
        }
        TemplateCmd::Create { name, base, spn, mnc_len, keep_operation_mode, ims_domain, pcscf, profile_name, service_provider, op_file, shared, g5 } => {
            let (suci, routing_indicator) = g5.settings()?;
            let base = read_base(&base)?;
            let op = match op_file {
                Some(f) => {
                    let text = Zeroizing::new(std::fs::read_to_string(&f).with_context(|| format!("reading {}", f.display()))?);
                    let k = parse_key(&text).ok_or_else(|| anyhow::anyhow!("{} must hold the OP as 32 hex digits", f.display()))?;
                    Some(Zeroizing::new(hex::encode(*k)))
                }
                None => None,
            };
            let settings = json!({"spn": spn, "mnc_len": mnc_len, "normal_mode": !keep_operation_mode, "ims_domain": ims_domain, "pcscf": pcscf, "profile_name": profile_name, "service_provider": service_provider, "suci": suci, "routing_indicator": routing_indicator});
            // the base and the OP are secrets: the body is built and dropped zeroized
            let mut body = Zeroizing::new(Vec::with_capacity(base.len() * 4 / 3 + 1024));
            body.extend_from_slice(b"{\"name\":");
            serde_json::to_writer(&mut *body, &name)?;
            body.extend_from_slice(b",\"settings\":");
            serde_json::to_writer(&mut *body, &settings)?;
            body.extend_from_slice(format!(",\"shared\":{shared},\"op\":").as_bytes());
            match &op {
                Some(o) => {
                    body.push(b'"');
                    body.extend_from_slice(o.as_bytes());
                    body.push(b'"');
                }
                None => body.extend_from_slice(b"null"),
            }
            body.extend_from_slice(b",\"base\":\"");
            let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(base.as_slice()));
            body.extend_from_slice(b64.as_bytes());
            body.extend_from_slice(b"\"}");
            let v = r.json(Method::POST, "templates", Body::JsonBytes(body))?;
            let t = &v["template"];
            println!("template #{} {:?} created ({})", num(&t["id"]), st(&t["name"]), t["base"]);
            Ok(())
        }
        TemplateCmd::Show { template, json } => {
            let t = find_template(r, &template)?;
            if json {
                return print_json(&t);
            }
            println!("template #{} {:?} ({}{})", num(&t["id"]), st(&t["name"]), if t["own"] == true { r.org.as_str() } else { "platform" }, if t["shared"] == true { ", shared" } else { "" });
            println!("settings: {}", serde_json::to_string_pretty(&t["settings"])?);
            println!("base profile: {}", serde_json::to_string_pretty(&t["base"])?);
            println!("OP stored: {}", if t["has_op"] == true { "yes" } else { "no" });
            Ok(())
        }
        TemplateCmd::Delete { template } => {
            let t = find_template(r, &template)?;
            r.json(Method::DELETE, &format!("templates/{}", num(&t["id"])), Body::Empty)?;
            println!("template #{} deleted", num(&t["id"]));
            Ok(())
        }
        TemplateCmd::Build { template, sheet, codes, dry_run, tz, group, out } => {
            let t = find_template(r, &template)?;
            let meta = std::fs::metadata(&sheet).with_context(|| format!("reading {}", sheet.display()))?;
            if meta.len() > MAX_SHEET_BYTES as u64 {
                bail!("{} is larger than {} bytes", sheet.display(), MAX_SHEET_BYTES);
            }
            let raw = Zeroizing::new(std::fs::read(&sheet)?);
            if std::str::from_utf8(&raw).is_err() {
                bail!("{} must be UTF-8 text (save it as CSV UTF-8 or tab-separated text)", sheet.display());
            }
            let q = query(&[("codes", Some(codes.to_string())), ("dry_run", Some(dry_run.to_string())), ("tz", Some(parse_tz(&tz)?.to_string())), ("group", group)]);
            let (status, v) = r.call(Method::POST, &format!("templates/{}/build{q}", num(&t["id"])), Body::Text(raw))?;
            if !status.is_success() && v.get("errors").is_none() {
                bail!("{}", v["error"].as_str().map(str::to_string).unwrap_or_else(|| format!("HTTP {status}")));
            }
            print_build_report(&v, dry_run, out)
        }
        TemplateCmd::Issue(a) => issue(r, *a),
    }
}

fn issue(r: &Remote, a: IssueArgs) -> Result<()> {
    let IssueArgs { template, iccid, imsi, keys_file, msisdn, impi, impu, pin1, pin2, puk1, puk2, adm1, name, group, confirmation_code, expires, tz, no_code, qr: qr_dir, no_terminal_qr, json } = a;
    let t = find_template(r, &template)?;
    let tz = parse_tz(&tz)?;
    let (ki, opc) = read_keys(keys_file.as_deref())?;
    let expire_time = expires.map(|e| match humantime::parse_duration(e.trim()) {
        Ok(d) => fmt_time(now().saturating_add(d.as_secs().min(i64::MAX as u64) as i64)),
        Err(_) => e,
    });
    // the body holds the keys: built in zeroizing memory
    let mut fields: Vec<(&str, Zeroizing<String>)> = vec![("iccid", Zeroizing::new(iccid)), ("imsi", Zeroizing::new(imsi)), ("ki", ki)];
    if let Some(o) = opc {
        fields.push(("opc", o));
    }
    let optional = [("msisdn", msisdn), ("impi", impi), ("impu", impu), ("pin1", pin1), ("pin2", pin2), ("puk1", puk1), ("puk2", puk2), ("adm1", adm1), ("name", name), ("group", group), ("cc", confirmation_code), ("expire_time", expire_time)];
    fields.extend(optional.into_iter().filter_map(|(k, v)| v.map(|v| (k, Zeroizing::new(v)))));
    let mut body = Zeroizing::new(Vec::with_capacity(4096));
    body.extend_from_slice(format!("{{\"code\":{},\"tz\":{tz}", !no_code).as_bytes());
    for (k, v) in &fields {
        body.extend_from_slice(format!(",\"{k}\":").as_bytes());
        // JSON string escaping of the value, without an intermediate copy
        serde_json::to_writer(&mut *body, v.as_str())?;
    }
    body.push(b'}');
    drop(fields);
    let (status, v) = r.call(Method::POST, &format!("templates/{}/issue", num(&t["id"])), Body::JsonBytes(body))?;
    if !status.is_success() && v.get("errors").is_none() {
        bail!("{}", v["error"].as_str().map(str::to_string).unwrap_or_else(|| format!("HTTP {status}")));
    }
    print_issue_report(&v, st(&t["name"]), json, qr_dir.as_deref(), !no_terminal_qr)
}

// ---------------------------------------------------------------- logs

fn notifications(r: &Remote, cmd: NotifCmd) -> Result<()> {
    match cmd {
        NotifCmd::List { eid, iccid, kind, limit, json } => {
            let v = r.get(&format!("notifications{}", query(&[("eid", eid), ("iccid", iccid), ("kind", kind), ("limit", Some(limit.to_string()))])))?;
            if json {
                return print_json(&v["notifications"]);
            }
            for n in v["notifications"].as_array().into_iter().flatten().rev() {
                println!(
                    "#{:<5} {}  {:<5} {:<8} seq={:<4} eid={} iccid={} sig={} {} {}",
                    num(&n["id"]),
                    time(&n["received_at"]),
                    st(&n["kind"]),
                    st(&n["operation"]),
                    num(&n["seq_number"]),
                    st(&n["eid"]),
                    st(&n["iccid"]),
                    if n["signature_ok"] == true { "ok" } else { "BAD" },
                    opt(&n["final_result"]).unwrap_or(""),
                    opt(&n["flags"]).unwrap_or("")
                );
            }
            Ok(())
        }
        NotifCmd::Show { id } => {
            let v = r.get(&format!("notifications/{id}/raw"))?;
            println!("{}", st(&v["hex"]));
            Ok(())
        }
    }
}
