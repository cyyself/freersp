//! `freersp db copy --to URL`: every table of the SQLite database into an
//! empty PostgreSQL or MySQL database, ids kept.  UPPs stay encrypted as
//! they are: the target is used with the same master key.
//!
//! The copy reads in one transaction of the source (a consistent snapshot,
//! and no other writer meanwhile) and writes in one transaction of the
//! target: if it fails, the target is as it was.

use crate::db::Db;
use crate::sql::{params_from_iter, Connection, Kind, Value};
use anyhow::{bail, Context, Result};

/// The tables, parents first, each with the columns that order it.
const TABLES: &[(&str, &str)] = &[
    ("meta", "key"),
    ("tenants", "id"),
    ("users", "id"),
    ("api_keys", "id"),
    ("memberships", "tenant_id, user_id"),
    ("user_sessions", "token_hash"),
    ("email_tokens", "token_hash"),
    ("outbox", "id"),
    ("profile_templates", "id"),
    ("orders", "id"),
    ("profiles", "id"),
    ("order_profiles", "order_id, profile_id"),
    ("sessions", "transaction_id"),
    ("notifications", "id"),
    ("notification_seq", "eid, iccid"),
    ("events", "id"),
    ("deliveries", "id"),
    ("es9p_requests", "id"),
    ("smds_events", "id"),
    ("smds_sessions", "transaction_id"),
];

/// `meta` rows that belong to the database itself or to running servers,
/// not to its data: the schema version, SQLite's pending scrub, leases.
fn own_meta(key: &str) -> bool {
    key == "schema_version" || key == crate::store::META_SCRUB || key.starts_with("lease:")
}

/// The same, as SQL (for counting).
const OWN_META_SQL: &str = "key <> 'schema_version' AND key <> 'scrub' AND key NOT LIKE 'lease:%'";

/// Rows read and written at a time (fewer where rows hold profiles).
fn page(table: &str) -> usize {
    match table {
        "profiles" | "profile_templates" => 50,
        _ => 500,
    }
}

/// E-mail addresses, which SQLite compares without case (`COLLATE NOCASE`,
/// ASCII only) and the code looks up in lower case: stored in lower case on
/// the server, also where they are part of another value.
fn fold(table: &str, column: &str, v: &mut str) {
    match (table, column) {
        ("users" | "email_tokens", "email") | ("outbox", "to_addr") => v.make_ascii_lowercase(),
        // the audit log's actor `user:<address>`
        ("events", "actor") if v.starts_with("user:") => v.make_ascii_lowercase(),
        _ => {}
    }
}

/// A table's columns (without MySQL's generated ones), in order.
fn columns(c: &Connection, table: &str) -> Result<Vec<String>> {
    let sql = match c.kind() {
        Kind::Sqlite => "SELECT name FROM pragma_table_info(?1) ORDER BY cid",
        Kind::Postgres => "SELECT column_name::text FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ?1 ORDER BY ordinal_position",
        Kind::Mysql => {
            "SELECT column_name FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ?1 AND extra NOT IN ('STORED GENERATED', 'VIRTUAL GENERATED') ORDER BY ordinal_position"
        }
    };
    let mut st = c.prepare(sql)?;
    let rows = st.query_map([table], |r| r.get::<_, String>(0))?;
    Ok(rows.collect::<crate::sql::Result<Vec<_>>>()?)
}

fn count(c: &Connection, table: &str) -> Result<i64> {
    let filter = if table == "meta" { format!(" WHERE {OWN_META_SQL}") } else { String::new() };
    Ok(c.query_row(&format!("SELECT count(*) FROM {table}{filter}"), [], |r| r.get::<_, i64>(0))?)
}

/// A fresh schema: the default tenant, the schema version, nothing else.
fn check_empty(c: &Connection) -> Result<()> {
    let mut found = Vec::new();
    for (table, _) in TABLES {
        let n = match *table {
            // the seed only, as the schema made it
            "tenants" => c.query_row(
                "SELECT count(*) FROM tenants WHERE NOT (id = 1 AND slug = 'default' AND name = 'Default' AND status = 'active' AND max_profiles IS NULL AND max_downloads_per_month IS NULL
                   AND extra_imsi_prefixes IS NULL AND allow_applets = 0 AND dek_wrapped IS NULL)",
                [],
                |r| r.get::<_, i64>(0),
            )?,
            t => count(c, t)?,
        };
        if n > 0 {
            found.push(format!("{table} ({n})"));
        }
    }
    if !found.is_empty() {
        bail!("the target database is not empty ({}): copy into a new database", found.join(", "));
    }
    Ok(())
}

/// Copy every table of `from` (SQLite) into `to` (a database server with a
/// fresh schema); returns the rows copied per table.
pub fn copy_all(from: &Db, to: &Db, mut progress: impl FnMut(&str, usize)) -> Result<Vec<(String, i64)>> {
    if from.kind() != Kind::Sqlite {
        bail!("db copy copies a SQLite database (db_path); to move between database servers, use their own tools");
    }
    if to.kind() == Kind::Sqlite {
        bail!("the target must be a PostgreSQL or MySQL database (db_url)");
    }
    // the master key opens what is copied (checked again in the snapshot)
    let check_key = |c: &Connection| -> Result<()> {
        let encrypted = crate::db::get_meta(c, crate::store::META_ENCRYPTED)?.is_some() || crate::db::get_meta(c, crate::store::META_KEY_ID)?.is_some();
        if encrypted && !to.keys.encrypts() {
            bail!("the database's UPPs are encrypted: set storage.master_key_file (the same master key) for the copy");
        }
        to.keys.verify(c).context("the master key does not open the database's data keys")?;
        Ok(())
    };
    from.with(|c| check_key(c))?;
    to.with(check_empty)?;
    // SQLite's AUTOINCREMENT marks: ids given out, also of rows since deleted
    let marks = |src: &Connection| -> Result<Vec<(String, i64)>> {
        let s = src.sqlite().expect("SQLite source");
        let mut st = s.prepare("SELECT name, seq FROM sqlite_sequence")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    };
    // MySQL: the id counters first (ALTER TABLE is DDL, which would commit a
    // transaction), so that the copied rows are never there without them;
    // ids inserted above them move them on by themselves
    if to.kind() == Kind::Mysql {
        let marks = from.with(marks)?;
        to.with(|c| -> Result<()> {
            for (table, _) in TABLES.iter().filter(|(_, order)| *order == "id") {
                if let Some((_, seq)) = marks.iter().find(|(n, _)| n == table) {
                    let next = seq.checked_add(1).with_context(|| format!("{table}: no id is left after {seq}"))?;
                    c.execute_batch(&format!("ALTER TABLE {table} AUTO_INCREMENT = {next}"))?;
                }
            }
            Ok(())
        })?;
    }
    // the source: one write transaction (BEGIN IMMEDIATE), so nothing else
    // writes while it is copied; the target: one transaction, all or nothing
    let counts = from.tx(|src| -> Result<_> {
        check_key(src)?;
        to.tx(|dst| -> Result<_> {
            check_empty(dst)?;
            // (the source has its own default tenant)
            dst.execute("DELETE FROM tenants", [])?;
            let mut counts = Vec::new();
            for (table, order) in TABLES {
                let n = copy_table(src, dst, table, order, &mut progress)?;
                counts.push((table.to_string(), n));
            }
            // PostgreSQL: the sequences continue above every id given out
            // (setval is not undone by a rollback: a failed copy leaves them
            // raised on an empty database, which a new try sets again)
            if dst.kind() == Kind::Postgres {
                let marks = marks(src)?;
                for (table, _) in TABLES.iter().filter(|(_, order)| *order == "id") {
                    let max: i64 = dst.query_row(&format!("SELECT coalesce(max(id), 0) FROM {table}"), [], |r| r.get(0))?;
                    let last = max.max(marks.iter().find(|(n, _)| n == table).map(|(_, s)| *s).unwrap_or(0));
                    if last > 0 {
                        dst.query_row(&format!("SELECT setval(pg_get_serial_sequence('{table}', 'id'), ?1)"), [last], |r| r.get::<_, i64>(0))?;
                    }
                }
            }
            // the copied data keys open with the master key, before committing
            to.keys.verify(dst).context("the copied data keys do not open with this master key")?;
            Ok(counts)
        })
    })?;
    Ok(counts)
}

/// One table, page by page, in the order of `order`; checks the counts.
fn copy_table(src: &Connection, dst: &Connection, table: &str, order: &str, progress: &mut impl FnMut(&str, usize)) -> Result<i64> {
    let cols = columns(dst, table)?;
    let mut have = columns(src, table)?;
    let mut want = cols.clone();
    have.sort();
    want.sort();
    if have != want {
        bail!("table {table}: the columns differ ({} here, {} there): are both at the same schema version?", have.join(", "), want.join(", "));
    }
    let list = cols.join(", ");
    let marks: Vec<String> = (1..=cols.len()).map(|i| format!("?{i}")).collect();
    let insert = format!("INSERT INTO {table}({list}) VALUES ({})", marks.join(", "));
    let page = page(table);
    // one key column: pages by key (each a seek); several: by offset (small tables)
    let key = (!order.contains(',')).then(|| cols.iter().position(|c| c == order)).flatten();
    let mut read = 0usize;
    let mut last: Option<Value> = None;
    loop {
        let n = cols.len();
        let rows: Vec<Vec<Value>> = {
            let (select, after): (String, Vec<Value>) = match (key, &last) {
                (Some(_), Some(v)) => (format!("SELECT {list} FROM {table} WHERE {order} > ?1 ORDER BY {order} LIMIT {page}"), vec![v.clone()]),
                (Some(_), None) => (format!("SELECT {list} FROM {table} ORDER BY {order} LIMIT {page}"), vec![]),
                (None, _) => (format!("SELECT {list} FROM {table} ORDER BY {order} LIMIT {page} OFFSET {read}"), vec![]),
            };
            let mut st = src.prepare(&select)?;
            let rows = st.query_map(params_from_iter(after), |r| (0..n).map(|i| r.get::<_, Value>(i)).collect::<crate::sql::Result<Vec<Value>>>())?;
            rows.collect::<crate::sql::Result<Vec<_>>>()?
        };
        let got = rows.len();
        if let (Some(k), Some(row)) = (key, rows.last()) {
            last = Some(row[k].clone());
        }
        for mut row in rows {
            if table == "meta" && matches!(&row[0], Value::Text(k) if own_meta(k)) {
                continue;
            }
            for (v, col) in row.iter_mut().zip(&cols) {
                if let Value::Text(t) = v {
                    fold(table, col, t);
                }
            }
            dst.execute(&insert, params_from_iter(row)).with_context(|| format!("copying {table}"))?;
        }
        read += got;
        if got > 0 {
            progress(table, read);
        }
        if got < page {
            break;
        }
    }
    // the same rows on both sides
    let (a, b) = (count(src, table)?, count(dst, table)?);
    if a != b {
        bail!("table {table}: {a} rows in the source, {b} copied");
    }
    Ok(a)
}
