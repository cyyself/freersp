//! MySQL 8.0+: the synchronous `mysql` client.
//!
//! Several servers may share the database: every `Db::with` and `Db::tx`
//! holds the database-wide named lock (`GET_LOCK`) for its duration.  A
//! server that dies loses its session and with it the lock (the session's
//! `wait_timeout` is short for that).

use super::{Error, Kind, Result, ServerOptions, Value};
use mysql::consts::{CapabilityFlags, ColumnType};
use mysql::prelude::Queryable;
use std::time::Duration;

/// Seconds a server waits for the lock.
const LOCK_WAIT: i64 = 60;
/// The oldest MySQL with the collations and CHECK constraints of the schema
/// and the row alias of upserts (`INSERT ... AS excluded ON DUPLICATE KEY`).
const MIN_VERSION: (u32, u32, u32) = (8, 0, 19);

pub struct My {
    opts: mysql::Opts,
    conn: Option<mysql::Conn>,
    /// Inside a `with` or `tx` (or holding the schema lock): a lost
    /// connection fails the work (the lock went with it) instead of
    /// reconnecting.
    active: bool,
    /// The database-wide lock and the schema lock.  MySQL's named locks
    /// belong to the whole server: the names carry the database's.
    lock: String,
    schema_lock: String,
}

/// A named lock for database `db` (at most 64 characters).
fn lock_name(db: &str, what: &str) -> String {
    let name = format!("freersp.{db}.{what}");
    match name.len() <= 64 {
        true => name,
        false => format!("freersp.{}.{what}", &hex::encode(rsp_crypto::sha256(&[db.as_bytes()]))[..32]),
    }
}

/// `8.0.36`, `8.4.3-log`, `10.11.6-MariaDB`: (major, minor, patch), MariaDB.
fn parse_version(v: &str) -> (Option<(u32, u32, u32)>, bool) {
    let mariadb = v.to_ascii_lowercase().contains("mariadb");
    let mut parts = v.split(|c: char| !c.is_ascii_digit()).filter(|p| !p.is_empty()).map(|p| p.parse::<u32>().ok());
    let t = match (parts.next().flatten(), parts.next().flatten(), parts.next().flatten()) {
        (Some(a), Some(b), Some(c)) => Some((a, b, c)),
        _ => None,
    };
    (t, mariadb)
}

fn error(e: mysql::Error) -> Error {
    match e {
        // the server ended the session (idle past wait_timeout, killed, shutting
        // down): a lost connection, opened again outside a `with`/`tx`
        mysql::Error::MySqlError(e) if matches!(e.code, 4031 | 1927 | 1053 | 1152..=1161) => Error::Connection(format!("MySQL: {} ({})", e.message, e.code)),
        // (not the value of a duplicate: "Duplicate entry '<value>' for key 'orders.matching_id'")
        mysql::Error::MySqlError(e) if e.code == 1062 => {
            let key = e.message.rsplit_once(" for key ").map(|(_, k)| k.trim_matches('\'').to_string()).unwrap_or_default();
            Error::Server { backend: Kind::Mysql, unique_violation: true, message: format!("duplicate entry for key {key} (1062)") }
        }
        // (data errors quote the value refused)
        mysql::Error::MySqlError(e) if matches!(e.code, 1264 | 1265 | 1292 | 1366 | 1367 | 1406) => Error::Server { backend: Kind::Mysql, unique_violation: false, message: format!("a value was refused ({})", e.code) },
        mysql::Error::MySqlError(e) => Error::Server { backend: Kind::Mysql, unique_violation: false, message: format!("{} ({})", e.message, e.code) },
        e @ (mysql::Error::IoError(_) | mysql::Error::DriverError(_) | mysql::Error::TlsError(_) | mysql::Error::UrlError(_) | mysql::Error::CodecError(_)) => {
            Error::Connection(format!("MySQL: {e}"))
        }
        e => Error::Server { backend: Kind::Mysql, unique_violation: false, message: e.to_string() },
    }
}

fn to_mysql(v: Value) -> mysql::Value {
    match v {
        Value::Null => mysql::Value::NULL,
        Value::Integer(i) => mysql::Value::Int(i),
        Value::Real(f) => mysql::Value::Double(f),
        Value::Text(s) => mysql::Value::Bytes(s.into_bytes()),
        Value::Blob(b) => mysql::Value::Bytes(b),
    }
}

fn params(values: Vec<Value>) -> mysql::Params {
    match values.is_empty() {
        true => mysql::Params::Empty,
        false => mysql::Params::Positional(values.into_iter().map(to_mysql).collect()),
    }
}

/// A column value: binary columns are blobs, DECIMAL (a sum) a number.
fn from_mysql(v: mysql::Value, column: &mysql::Column) -> Value {
    match v {
        mysql::Value::NULL => Value::Null,
        mysql::Value::Int(i) => Value::Integer(i),
        mysql::Value::UInt(u) => i64::try_from(u).map(Value::Integer).unwrap_or_else(|_| Value::Text(u.to_string())),
        mysql::Value::Float(f) => Value::Real(f as f64),
        mysql::Value::Double(f) => Value::Real(f),
        mysql::Value::Bytes(b) => match column.column_type() {
            ColumnType::MYSQL_TYPE_NEWDECIMAL | ColumnType::MYSQL_TYPE_DECIMAL => {
                let s = String::from_utf8_lossy(&b).to_string();
                match s.parse::<i64>() {
                    Ok(i) => Value::Integer(i),
                    Err(_) => s.parse::<f64>().map(Value::Real).unwrap_or(Value::Text(s)),
                }
            }
            // (charset 63: binary)
            _ if column.character_set() == 63 => Value::Blob(b),
            _ => match String::from_utf8(b) {
                Ok(s) => Value::Text(s),
                Err(e) => Value::Blob(e.into_bytes()),
            },
        },
        other => Value::Text(other.as_sql(true)),
    }
}

impl My {
    /// Connect (now: a wrong URL or password fails at start-up).  TLS: to
    /// another host, with `db_ca_file` or `?ssl=true` (the certificate
    /// verified with the CA or the public web roots); `?ssl=false` for none.
    pub fn connect(url: &str, opts: &ServerOptions) -> Result<My> {
        // our own URL option, which the client does not know
        let (url, ssl) = strip_param(url, "ssl");
        let base = mysql::Opts::from_url(&url).map_err(|e| Error::Connection(format!("db_url: {e}")))?;
        let db = base.get_db_name().map(str::to_string).ok_or_else(|| Error::Connection("db_url: name the database (mysql://user@host/DATABASE)".into()))?;
        let socket = base.get_socket().is_some();
        let remote = !socket && !super::is_local_host(&base.get_ip_or_hostname());
        if socket && (ssl.as_deref() == Some("true") || opts.ca_file.is_some()) {
            return Err(Error::Connection("db_url: a Unix socket has no TLS: leave out ?ssl=true and db_ca_file".into()));
        }
        let tls = match ssl.as_deref() {
            Some("true") => true,
            Some("false") => false,
            Some(other) => return Err(Error::Connection(format!("db_url: ssl={other}: true or false"))),
            None => opts.ca_file.is_some() || remote,
        };
        let mut b = mysql::OptsBuilder::from_opts(base)
            // (the host in the URL: not a local socket the client would switch
            // to after asking the server for its path, which through a tunnel
            // would be another MySQL; nor without TLS)
            .prefer_socket(socket)
            // (UPDATE counts the rows it matched, as SQLite and PostgreSQL)
            .additional_capabilities(CapabilityFlags::CLIENT_FOUND_ROWS)
            .stmt_cache_size(1024)
            .tcp_connect_timeout(Some(Duration::from_secs(10)))
            .tcp_keepalive_time_ms(Some(30_000))
            .init(vec![
                "SET NAMES utf8mb4",
                // strict (a value that does not fit is an error, as in
                // PostgreSQL, not cut short); an id of 0 stays 0
                "SET SESSION sql_mode = CONCAT(@@sql_mode, ',PIPES_AS_CONCAT,NO_BACKSLASH_ESCAPES,STRICT_ALL_TABLES,NO_AUTO_VALUE_ON_ZERO')",
                "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED",
                // (whatever the server's default: each statement of a `with` commits)
                "SET SESSION autocommit = 1",
                "SET SESSION wait_timeout = 120",
            ]);
        if let Some(p) = &opts.password {
            b = b.pass(Some(p.as_str()));
        }
        b = match tls {
            true => {
                let mut s = mysql::SslOpts::default();
                if let Some(f) = &opts.ca_file {
                    s = s.with_root_cert_path(Some(f.clone()));
                }
                b.ssl_opts(Some(s))
            }
            false => b.ssl_opts(None),
        };
        let mut my = My { opts: b.into(), conn: None, active: false, lock: lock_name(&db, "lock"), schema_lock: lock_name(&db, "schema") };
        let version: Option<String> = my.run(|c| c.query_first("SELECT VERSION()"))?;
        // the locks named after the database as the server spells it (with
        // lower_case_table_names, two spellings in URLs are one database)
        if let Some(canonical) = my.run(|c| c.query_first::<Option<String>, _>("SELECT DATABASE()"))?.flatten() {
            my.lock = lock_name(&canonical, "lock");
            my.schema_lock = lock_name(&canonical, "schema");
        }
        match parse_version(version.as_deref().unwrap_or("")) {
            (_, true) => return Err(Error::Connection(format!("MySQL 8.0.19 or newer is needed, not MariaDB ({})", version.unwrap_or_default()))),
            (Some(v), false) if v >= MIN_VERSION => {}
            _ => return Err(Error::Connection(format!("MySQL 8.0.19 or newer is needed (the server is {})", version.unwrap_or_default()))),
        }
        Ok(my)
    }

    fn conn(&mut self) -> Result<&mut mysql::Conn> {
        if self.conn.is_none() {
            if self.active {
                return Err(Error::Connection("the connection to MySQL was lost".into()));
            }
            self.conn = Some(mysql::Conn::new(self.opts.clone()).map_err(error)?);
        }
        Ok(self.conn.as_mut().expect("connected"))
    }

    /// Run `f`; a broken connection is dropped (and, outside a `with`/`tx`,
    /// opened again and `f` retried once: only lock and schema statements
    /// run there).
    fn run<R>(&mut self, f: impl Fn(&mut mysql::Conn) -> mysql::Result<R>) -> Result<R> {
        let r = f(self.conn()?).map_err(error);
        match r {
            Err(Error::Connection(_)) if !self.active => {
                self.conn = None;
                f(self.conn()?).map_err(error)
            }
            Err(e @ Error::Connection(_)) => {
                self.conn = None;
                Err(e)
            }
            r => r,
        }
    }

    pub fn execute(&mut self, sql: &str, values: Vec<Value>) -> Result<usize> {
        let c = self.conn()?;
        let r = c.exec_drop(sql, params(values)).map(|_| c.affected_rows() as usize).map_err(error);
        debug_sql(sql, &r);
        self.after(r)
    }

    pub fn query(&mut self, sql: &str, values: Vec<Value>) -> Result<Vec<Vec<Value>>> {
        let c = self.conn()?;
        let r = (|| -> mysql::Result<Vec<Vec<Value>>> {
            let mut out = Vec::new();
            for row in c.exec_iter(sql, params(values))? {
                let row = row?;
                let columns = row.columns();
                let values = row.unwrap();
                out.push(values.into_iter().zip(columns.iter()).map(|(v, col)| from_mysql(v, col)).collect());
            }
            Ok(out)
        })()
        .map_err(error);
        debug_sql(sql, &r);
        self.after(r)
    }

    /// Statements separated by `;`; an error in any of them is returned (the
    /// client's `query_drop` reports only the first statement's).
    pub fn batch(&mut self, sql: &str) -> Result<()> {
        let c = self.conn()?;
        let r = (|| -> mysql::Result<()> {
            let mut result = c.query_iter(sql)?;
            while let Some(set) = result.iter() {
                for row in set {
                    row?;
                }
            }
            Ok(())
        })()
        .map_err(error);
        self.after(r)
    }

    /// A lost connection is dropped (the next work opens another).
    fn after<R>(&mut self, r: Result<R>) -> Result<R> {
        if let Err(Error::Connection(_)) = &r {
            self.conn = None;
        }
        r
    }

    pub fn last_insert_id(&mut self) -> i64 {
        self.conn.as_ref().map(|c| c.last_insert_id() as i64).unwrap_or(0)
    }

    /// Take the named lock; from then on this connection is kept (see `active`).
    fn get_lock(&mut self, name: String, wait: i64) -> Result<()> {
        self.active = false;
        let got: Option<Option<i64>> = {
            let n = name.clone();
            self.run(move |c| c.exec_first("SELECT GET_LOCK(?, ?)", (n.as_str(), wait)))?
        };
        match got.flatten() {
            Some(1) => {
                self.active = true;
                Ok(())
            }
            _ => Err(Error::Server { backend: Kind::Mysql, unique_violation: false, message: format!("the database lock {name} was not obtained within {wait} s") }),
        }
    }

    /// Release the named lock; if that fails, or it was not held, the
    /// connection is dropped, which releases it as well (MySQL's named locks
    /// count: one left on a live session would block the other servers).
    fn release_lock(&mut self, name: String) -> Result<()> {
        self.active = false;
        let r = match &mut self.conn {
            Some(c) => match c.exec_first::<Option<i64>, _, _>("SELECT RELEASE_LOCK(?)", (name.as_str(),)) {
                Ok(Some(Some(1))) => Ok(()),
                Ok(_) => Err(Error::Connection(format!("the database lock {name} was not held"))),
                Err(e) => Err(error(e)),
            },
            None => Ok(()),
        };
        if r.is_err() {
            self.conn = None;
        }
        r
    }

    pub fn begin_write(&mut self) -> Result<()> {
        self.get_lock(self.lock.clone(), LOCK_WAIT)?;
        let r = self.batch("START TRANSACTION");
        if r.is_err() {
            let _ = self.release_lock(self.lock.clone());
        }
        r
    }

    pub fn commit(&mut self) -> Result<()> {
        let r = self.batch("COMMIT");
        if r.is_err() {
            // (the server rolls back what the dropped session had not committed)
            self.conn = None;
        }
        // committed, whatever the release does (a failed one drops the
        // connection, which releases the lock)
        if let (Ok(()), Err(e)) = (&r, self.release_lock(self.lock.clone())) {
            tracing::warn!("after COMMIT: {e}");
        }
        r
    }

    pub fn rollback(&mut self) -> Result<()> {
        let r = match &mut self.conn {
            Some(c) => c.query_drop("ROLLBACK").map_err(error),
            None => Ok(()),
        };
        if r.is_err() {
            self.conn = None;
        }
        let released = self.release_lock(self.lock.clone());
        r.and(released)
    }

    pub fn begin_shared(&mut self) -> Result<()> {
        self.get_lock(self.lock.clone(), LOCK_WAIT)
    }

    pub fn end_shared(&mut self) -> Result<()> {
        self.release_lock(self.lock.clone())
    }

    pub fn lock_schema(&mut self, on: bool) -> Result<()> {
        match on {
            true => self.get_lock(self.schema_lock.clone(), 120),
            false => self.release_lock(self.schema_lock.clone()),
        }
    }
}

/// `RSP_SQL_DEBUG=1`: a statement the server refused, on standard error.
fn debug_sql<R>(sql: &str, r: &Result<R>) {
    if let (Err(e), Some(_)) = (r, std::env::var_os("RSP_SQL_DEBUG")) {
        eprintln!("SQL refused: {e}\n  {sql}");
    }
}

/// `url` without the query parameter `name`, and its value.
fn strip_param(url: &str, name: &str) -> (String, Option<String>) {
    let Some((base, query)) = url.split_once('?') else { return (url.to_string(), None) };
    let mut value = None;
    let kept: Vec<&str> = query
        .split('&')
        .filter(|kv| match kv.split_once('=') {
            Some((k, v)) if k == name => {
                value = Some(v.to_ascii_lowercase());
                false
            }
            _ => !kv.is_empty(),
        })
        .collect();
    match kept.is_empty() {
        true => (base.to_string(), value),
        false => (format!("{base}?{}", kept.join("&")), value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_and_lock_names() {
        assert_eq!(parse_version("8.0.36"), (Some((8, 0, 36)), false));
        assert_eq!(parse_version("8.4.3-log"), (Some((8, 4, 3)), false));
        assert_eq!(parse_version("10.11.6-MariaDB-0ubuntu0.24.04.1"), (Some((10, 11, 6)), true));
        assert!(parse_version("8.0.18").0.unwrap() < MIN_VERSION);
        assert!(parse_version("8.0.19").0.unwrap() >= MIN_VERSION);
        assert_eq!(lock_name("rsp", "lock"), "freersp.rsp.lock");
        let long = lock_name(&"x".repeat(64), "schema");
        assert!(long.len() <= 64 && long.ends_with(".schema"), "{long}");
        assert_ne!(lock_name(&"x".repeat(64), "lock"), lock_name(&"y".repeat(64), "lock"));
    }

    #[test]
    fn url_options() {
        assert_eq!(strip_param("mysql://u@h/db?ssl=true", "ssl"), ("mysql://u@h/db".into(), Some("true".into())));
        assert_eq!(strip_param("mysql://u@h/db?stmt_cache_size=5&ssl=TRUE", "ssl"), ("mysql://u@h/db?stmt_cache_size=5".into(), Some("true".into())));
        assert_eq!(strip_param("mysql://u@h/db", "ssl"), ("mysql://u@h/db".into(), None));
    }
}
