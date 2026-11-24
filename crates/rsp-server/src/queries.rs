//! Read-only queries for the admin API, web console and CLI.

use crate::db::{self, Event, Notification, Order, Profile, Session, NOTIFICATION_COLS, ORDER_COLS, PROFILE_COLS, SESSION_COLS};
use crate::tenancy::Scope;
use anyhow::Result;
use crate::sql::{params_from_iter, Value as SqlValue, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Default, Clone, Deserialize)]
pub struct ProfileFilter {
    pub state: Option<String>,
    /// Search ICCID, name, EID, IMSI, MSISDN (substring).
    pub q: Option<String>,
    pub eid: Option<String>,
    pub order_id: Option<i64>,
    /// Only profiles not held by a live (unrevoked, unexpired) order.
    pub unassigned: Option<bool>,
    /// Exact group label.
    pub group: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

fn like(s: &str) -> String {
    format!("%{}%", s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"))
}

pub fn list_profiles(c: &Connection, scope: Scope, f: &ProfileFilter) -> Result<(Vec<Profile>, i64)> {
    let mut wh = Vec::new();
    let mut args: Vec<SqlValue> = Vec::new();
    scope.filter("tenant_id", &mut wh, &mut args);
    if let Some(s) = f.state.as_deref().filter(|s| !s.is_empty()) {
        let states: Vec<&str> = s.split(',').collect();
        wh.push(format!("state IN ({})", vec!["?"; states.len()].join(",")));
        args.extend(states.into_iter().map(|s| SqlValue::Text(s.to_string())));
    }
    if let Some(q) = f.q.as_deref().filter(|s| !s.is_empty()) {
        wh.push("(iccid LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\' OR eid LIKE ? ESCAPE '\\' OR imsi LIKE ? ESCAPE '\\' OR msisdn LIKE ? ESCAPE '\\')".into());
        for _ in 0..5 {
            args.push(SqlValue::Text(like(q)));
        }
    }
    if let Some(e) = f.eid.as_deref().filter(|s| !s.is_empty()) {
        wh.push("eid = ?".into());
        args.push(SqlValue::Text(e.to_ascii_uppercase()));
    }
    if let Some(o) = f.order_id {
        wh.push("id IN (SELECT profile_id FROM order_profiles WHERE order_id = ?)".into());
        args.push(SqlValue::Integer(o));
    }
    if let Some(g) = f.group.as_deref().filter(|s| !s.is_empty()) {
        wh.push("group_name = ?".into());
        args.push(SqlValue::Text(g.to_string()));
    }
    if f.unassigned == Some(true) {
        wh.push("(order_id IS NULL OR order_id IN (SELECT id FROM orders WHERE revoked_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at <= ?)))".into());
        args.push(SqlValue::Integer(crate::util::now()));
    }
    let wh = if wh.is_empty() { String::new() } else { format!("WHERE {}", wh.join(" AND ")) };
    let total: i64 = c.query_row(&format!("SELECT count(*) FROM profiles {wh}"), params_from_iter(args.iter()), |r| r.get(0))?;
    let limit = f.limit.unwrap_or(200).clamp(1, 10_000);
    let offset = f.offset.unwrap_or(0).max(0);
    let mut stmt = c.prepare(&format!("SELECT {PROFILE_COLS} FROM profiles {wh} ORDER BY iccid LIMIT {limit} OFFSET {offset}"))?;
    let rows = stmt.query_map(params_from_iter(args.iter()), Profile::from_row)?.collect::<crate::sql::Result<_>>()?;
    Ok((rows, total))
}

#[derive(Debug, Serialize)]
pub struct OrderSummary {
    #[serde(flatten)]
    pub order: Order,
    pub status: String,
    pub profiles: i64,
    pub remaining: i64,
    pub activation_code: String,
    /// the EID an open SM-DS push announces it to
    pub pushed_to: Option<String>,
}

pub fn order_summary(c: &Connection, o: Order, smdp_address: &str) -> Result<OrderSummary> {
    let profiles: i64 = c.query_row("SELECT count(*) FROM order_profiles WHERE order_id=?1", [o.id], |r| r.get(0))?;
    let remaining: i64 = c.query_row(
        "SELECT count(*) FROM profiles p JOIN order_profiles op ON op.profile_id=p.id WHERE op.order_id=?1 AND p.order_id=?1 AND p.state='available'",
        [o.id],
        |r| r.get(0),
    )?;
    let now = crate::util::now();
    let mut status = o.status(now).to_string();
    if status == "active" {
        // nothing left to hand out: no available profile and no unfinished download to retry
        let unfinished: i64 = c.query_row(
            "SELECT count(*) FROM profiles p JOIN order_profiles op ON op.profile_id=p.id WHERE op.order_id=?1 AND p.order_id=?1 AND p.state IN ('reserved','downloaded')",
            [o.id],
            |r| r.get(0),
        )?;
        if remaining == 0 && unfinished == 0 {
            status = "exhausted".into();
        }
    }
    let pushed_to: Option<String> = crate::sql::OptionalExtension::optional(c.query_row("SELECT eid FROM smds_events WHERE order_id=?1 AND deleted_at IS NULL LIMIT 1", [o.id], |r| r.get(0)))?;
    Ok(OrderSummary {
        pushed_to,
        activation_code: crate::util::activation_code(smdp_address, &o.matching_id, o.cc_required),
        status,
        profiles,
        remaining,
        order: o,
    })
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct OrderFilter {
    /// active | all
    pub status: Option<String>,
    pub q: Option<String>,
    pub limit: Option<i64>,
}

pub fn list_orders(c: &Connection, scope: Scope, f: &OrderFilter, smdp_address: &str) -> Result<Vec<OrderSummary>> {
    let limit = f.limit.unwrap_or(500).clamp(1, 10_000) as usize;
    // filter first, then limit (an old live order must stay findable)
    let mut stmt = c.prepare(&format!("SELECT {ORDER_COLS} FROM orders WHERE (tenant_id = ?1 OR ?1 IS NULL) ORDER BY id DESC"))?;
    let orders: Vec<Order> = stmt.query_map([scope.tenant()], Order::from_row)?.collect::<crate::sql::Result<_>>()?;
    let mut out = Vec::new();
    for o in orders {
        if out.len() >= limit {
            break;
        }
        if let Some(q) = f.q.as_deref().filter(|q| !q.is_empty()) {
            let q = q.to_ascii_uppercase();
            if !o.matching_id.contains(&q) && !o.note.as_deref().unwrap_or("").to_ascii_uppercase().contains(&q) && o.bound_eid.as_deref() != Some(q.as_str()) && o.id.to_string() != q {
                continue;
            }
        }
        let s = order_summary(c, o, smdp_address)?;
        match f.status.as_deref() {
            Some("all") | None | Some("") => {}
            Some(st) if st == s.status => {}
            Some(_) => continue,
        }
        out.push(s);
    }
    Ok(out)
}

/// Number of orders whose computed status is `active`.
pub fn count_active_orders(c: &Connection, scope: Scope, smdp_address: &str) -> Result<i64> {
    let mut stmt = c.prepare(&format!("SELECT {ORDER_COLS} FROM orders WHERE revoked_at IS NULL AND (tenant_id = ?1 OR ?1 IS NULL)"))?;
    let orders: Vec<Order> = stmt.query_map([scope.tenant()], Order::from_row)?.collect::<crate::sql::Result<_>>()?;
    let mut n = 0;
    for o in orders {
        if order_summary(c, o, smdp_address)?.status == "active" {
            n += 1;
        }
    }
    Ok(n)
}

pub fn order_profiles(c: &Connection, order_id: i64) -> Result<Vec<Value>> {
    let mut stmt = c.prepare(
        "SELECT op.position, p.iccid, p.name, p.state, p.eid, p.order_id FROM order_profiles op JOIN profiles p ON p.id = op.profile_id WHERE op.order_id=?1 ORDER BY op.position",
    )?;
    let rows = stmt
        .query_map([order_id], |r| {
            let current: Option<i64> = r.get(5)?;
            Ok(json!({
                "position": r.get::<_, i64>(0)?, "iccid": r.get::<_, String>(1)?, "name": r.get::<_, Option<String>>(2)?,
                "state": r.get::<_, String>(3)?, "eid": r.get::<_, Option<String>>(4)?, "detached": current != Some(order_id),
            }))
        })?
        .collect::<crate::sql::Result<_>>()?;
    Ok(rows)
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct NotificationFilter {
    pub profile_id: Option<i64>,
    pub eid: Option<String>,
    pub iccid: Option<String>,
    pub kind: Option<String>,
    pub operation: Option<String>,
    pub limit: Option<i64>,
}

pub fn list_notifications(c: &Connection, scope: Scope, f: &NotificationFilter) -> Result<Vec<Notification>> {
    let mut wh = Vec::new();
    let mut args: Vec<SqlValue> = Vec::new();
    scope.filter("tenant_id", &mut wh, &mut args);
    for (col, v) in [("eid", f.eid.as_ref().map(|e| e.to_ascii_uppercase())), ("iccid", f.iccid.clone()), ("kind", f.kind.clone()), ("operation", f.operation.clone())] {
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            wh.push(format!("{col} = ?"));
            args.push(SqlValue::Text(v));
        }
    }
    if let Some(p) = f.profile_id {
        wh.push("profile_id = ?".into());
        args.push(SqlValue::Integer(p));
    }
    let wh = if wh.is_empty() { String::new() } else { format!("WHERE {}", wh.join(" AND ")) };
    let limit = f.limit.unwrap_or(200).clamp(1, 10_000);
    let mut stmt = c.prepare(&format!("SELECT {NOTIFICATION_COLS} FROM notifications {wh} ORDER BY id DESC LIMIT {limit}"))?;
    let rows = stmt.query_map(params_from_iter(args.iter()), Notification::from_row)?.collect::<crate::sql::Result<_>>()?;
    Ok(rows)
}

pub fn notification_raw(c: &Connection, scope: Scope, id: i64) -> Result<Option<Vec<u8>>> {
    use crate::sql::OptionalExtension;
    Ok(c.query_row("SELECT raw FROM notifications WHERE id=?1 AND (tenant_id = ?2 OR ?2 IS NULL)", crate::params![id, scope.tenant()], |r| r.get(0)).optional()?)
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct SessionFilter {
    pub state: Option<String>,
    pub eid: Option<String>,
    pub profile_id: Option<i64>,
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct SessionView {
    #[serde(flatten)]
    pub session: Session,
    pub iccid: Option<String>,
}

pub fn list_sessions(c: &Connection, scope: Scope, f: &SessionFilter) -> Result<Vec<SessionView>> {
    let mut wh = Vec::new();
    let mut args: Vec<SqlValue> = Vec::new();
    scope.filter("s.tenant_id", &mut wh, &mut args);
    if let Some(s) = f.state.as_deref().filter(|s| !s.is_empty()) {
        wh.push("s.state = ?".to_string());
        args.push(SqlValue::Text(s.into()));
    }
    if let Some(e) = f.eid.as_deref().filter(|s| !s.is_empty()) {
        wh.push("s.eid = ?".into());
        args.push(SqlValue::Text(e.to_ascii_uppercase()));
    }
    if let Some(p) = f.profile_id {
        wh.push("s.profile_id = ?".into());
        args.push(SqlValue::Integer(p));
    }
    let wh = if wh.is_empty() { String::new() } else { format!("WHERE {}", wh.join(" AND ")) };
    let limit = f.limit.unwrap_or(200).clamp(1, 10_000);
    let cols = SESSION_COLS.split(", ").map(|c| format!("s.{c}")).collect::<Vec<_>>().join(", ");
    let mut stmt = c.prepare(&format!("SELECT {cols}, p.iccid FROM sessions s LEFT JOIN profiles p ON p.id = s.profile_id {wh} ORDER BY s.created_at DESC LIMIT {limit}"))?;
    let rows = stmt
        .query_map(params_from_iter(args.iter()), |r| Ok(SessionView { session: Session::from_row(r)?, iccid: r.get(SESSION_COLS.split(", ").count())? }))?
        .collect::<crate::sql::Result<_>>()?;
    Ok(rows)
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct EventFilter {
    pub profile_id: Option<i64>,
    pub order_id: Option<i64>,
    pub action: Option<String>,
    pub q: Option<String>,
    pub limit: Option<i64>,
}

pub fn list_events(c: &Connection, scope: Scope, f: &EventFilter) -> Result<Vec<Event>> {
    let mut wh = Vec::new();
    let mut args: Vec<SqlValue> = Vec::new();
    scope.filter("e.tenant_id", &mut wh, &mut args);
    if let Some(p) = f.profile_id {
        wh.push("e.profile_id = ?".to_string());
        args.push(SqlValue::Integer(p));
    }
    if let Some(o) = f.order_id {
        wh.push("e.order_id = ?".into());
        args.push(SqlValue::Integer(o));
    }
    if let Some(a) = f.action.as_deref().filter(|s| !s.is_empty()) {
        wh.push("e.action = ?".into());
        args.push(SqlValue::Text(a.into()));
    }
    if let Some(q) = f.q.as_deref().filter(|s| !s.is_empty()) {
        wh.push("(e.detail LIKE ? ESCAPE '\\' OR p.iccid LIKE ? ESCAPE '\\')".into());
        args.push(SqlValue::Text(like(q)));
        args.push(SqlValue::Text(like(q)));
    }
    let wh = if wh.is_empty() { String::new() } else { format!("WHERE {}", wh.join(" AND ")) };
    let limit = f.limit.unwrap_or(200).clamp(1, 10_000);
    let limit = limit.min(2000);
    let mut stmt = c.prepare(&format!(
        "SELECT e.id, e.at, e.profile_id, e.order_id, e.actor, e.action, e.detail, p.iccid, e.tenant_id FROM events e LEFT JOIN profiles p ON p.id = e.profile_id {wh} ORDER BY e.id DESC LIMIT {limit}"
    ))?;
    let rows = stmt.query_map(params_from_iter(args.iter()), Event::from_row)?.collect::<crate::sql::Result<_>>()?;
    Ok(rows)
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct RequestFilter {
    pub function: Option<String>,
    pub remote_addr: Option<String>,
    pub eid: Option<String>,
    pub order_id: Option<i64>,
    pub transaction_id: Option<String>,
    /// `ok` or `failed`
    pub result: Option<String>,
    pub limit: Option<i64>,
}

/// The ES9+ request log, newest first.
pub fn list_requests(c: &Connection, scope: Scope, f: &RequestFilter) -> Result<Vec<crate::db::Es9Request>> {
    let mut wh = Vec::new();
    let mut args: Vec<SqlValue> = Vec::new();
    scope.filter("tenant_id", &mut wh, &mut args);
    for (col, v) in [
        ("function", f.function.clone()),
        ("remote_addr", f.remote_addr.clone()),
        ("eid", f.eid.as_ref().map(|e| e.to_ascii_uppercase())),
        ("transaction_id", f.transaction_id.as_ref().map(|t| t.to_ascii_uppercase())),
    ] {
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            wh.push(format!("{col} = ?"));
            args.push(SqlValue::Text(v));
        }
    }
    if let Some(o) = f.order_id {
        wh.push("order_id = ?".into());
        args.push(SqlValue::Integer(o));
    }
    match f.result.as_deref() {
        Some("ok") => wh.push("result = 'ok'".into()),
        Some("failed") => wh.push("result <> 'ok'".into()),
        _ => {}
    }
    let wh = if wh.is_empty() { String::new() } else { format!("WHERE {}", wh.join(" AND ")) };
    let limit = f.limit.unwrap_or(200).clamp(1, 10_000);
    let mut stmt = c.prepare(&format!("SELECT {} FROM es9p_requests {wh} ORDER BY id DESC LIMIT {limit}", crate::db::ES9_REQUEST_COLS))?;
    let rows = stmt.query_map(params_from_iter(args.iter()), crate::db::Es9Request::from_row)?.collect::<crate::sql::Result<_>>()?;
    Ok(rows)
}

/// Dashboard numbers.
/// Dashboard numbers of the scope (`?2` in every query is the tenant or NULL).
pub fn stats(c: &Connection, scope: Scope, smdp_address: &str) -> Result<Value> {
    let tenant = scope.tenant();
    let mut by_state = serde_json::Map::new();
    for s in db::state::ALL {
        by_state.insert((*s).into(), json!(0));
    }
    let mut stmt = c.prepare("SELECT state, count(*) FROM profiles WHERE (tenant_id = ?1 OR ?1 IS NULL) GROUP BY state")?;
    for row in stmt.query_map([tenant], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
        let (s, n) = row?;
        by_state.insert(s, json!(n));
    }
    let total: i64 = c.query_row("SELECT count(*) FROM profiles WHERE (tenant_id = ?1 OR ?1 IS NULL)", [tenant], |r| r.get(0))?;
    let now = crate::util::now();
    let day = now - 86400;
    // `AND tenant_id = n` (an integer from the scope) keeps the tenant indexes usable
    let tf = match tenant {
        Some(t) => format!(" AND tenant_id = {t}"),
        None => String::new(),
    };
    let q = |sql: &str| -> Result<i64> { Ok(c.query_row(&sql.replace("{T}", &tf), [day], |r| r.get(0))?) };
    let orders_active = count_active_orders(c, scope, smdp_address)?;
    let orders_total: i64 = c.query_row("SELECT count(*) FROM orders WHERE (tenant_id = ?1 OR ?1 IS NULL)", [tenant], |r| r.get(0))?;
    let active_sessions: i64 =
        c.query_row("SELECT count(*) FROM sessions WHERE state IN ('initiated','authenticated','bpp_sent') AND (tenant_id = ?1 OR ?1 IS NULL)", [tenant], |r| r.get(0))?;
    // downloads per day for the last 14 days, in one grouped query per action
    let today = now - now.rem_euclid(86400);
    let start = today - 13 * 86400;
    let mut counts = [[0i64; 2]; 14];
    for (k, action) in ["bpp-sent", "installed"].iter().enumerate() {
        let mut stmt = c.prepare(&format!("SELECT (at - ?1) / 86400, count(*) FROM events WHERE action = ?2 AND at >= ?1{tf} GROUP BY 1"))?;
        for row in stmt.query_map(crate::params![start, action], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))? {
            let (d, n) = row?;
            if (0..14).contains(&d) {
                counts[d as usize][k] = n;
            }
        }
    }
    let series: Vec<Value> = (0..14)
        .map(|i| {
            let from = start + i as i64 * 86400;
            let day = crate::util::fmt_time(from.max(0)).get(..10).unwrap_or("-").to_string();
            json!({"day": day, "bpp_sent": counts[i][0], "installed": counts[i][1]})
        })
        .collect();
    Ok(json!({
        "profiles": {"total": total, "by_state": by_state},
        "orders": {"active": orders_active, "total": orders_total},
        "sessions": {"active": active_sessions},
        "last24h": {
            "bpp_sent": q("SELECT count(*) FROM events WHERE action='bpp-sent' AND at >= ?1{T}")?,
            "installed": q("SELECT count(*) FROM events WHERE action='installed' AND at >= ?1{T}")?,
            "notifications": q("SELECT count(*) FROM notifications WHERE received_at >= ?1{T}")?,
            "failures": q("SELECT count(*) FROM sessions WHERE state IN ('failed') AND updated_at >= ?1{T}")?,
            "refused": q("SELECT count(*) FROM es9p_requests WHERE function IN ('authenticateClient','getBoundProfilePackage') AND result <> 'ok' AND at >= ?1{T}")?,
            "requests": q("SELECT count(*) FROM es9p_requests WHERE at >= ?1{T}")?,
        },
        "daily": series,
    }))
}
