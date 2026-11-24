//! PostgreSQL: the synchronous `postgres` client on a thread of its own (it
//! drives its own runtime, which must not run inside the server's), so the
//! connection works from async handlers and blocking tasks alike.
//!
//! Several servers may share the database: every `Db::with` takes the
//! database-wide advisory lock for its duration, every `Db::tx` takes it
//! with the transaction.  A server that dies loses its connection and with
//! it the lock (server-side TCP keepalives are set short for that).

use super::{Error, Kind, Result, ServerOptions, Value};
use bytes::BytesMut;
use postgres::types::{FromSql, IsNull, ToSql, Type};
use std::collections::HashMap;
use std::sync::mpsc;
use std::time::Duration;

/// The database-wide lock's key.
const LOCK_KEY: i64 = 0x5253_5052_5350_0001;
/// The schema creation lock's key.
pub const MIGRATE_KEY: i64 = 0x5253_5052_5350_0002;

type Job = Box<dyn FnOnce(&mut State) + Send>;

pub struct Pg {
    jobs: mpsc::Sender<Job>,
}

struct State {
    config: postgres::Config,
    tls: tokio_postgres_rustls::MakeRustlsConnect,
    client: Option<postgres::Client>,
    statements: HashMap<String, postgres::Statement>,
    /// Inside a `with` or `tx`: a lost connection fails the work (the lock
    /// went with it) instead of reconnecting.
    active: bool,
    /// Inside a transaction.
    in_tx: bool,
    /// A statement of the transaction failed: PostgreSQL then aborts it, and
    /// its COMMIT rolls back (reported as an error, not as committed).
    tx_failed: bool,
}

fn connection_error(e: postgres::Error) -> Error {
    // (with the cause: "error performing TLS handshake" alone does not say why)
    let mut m = format!("PostgreSQL: {e}");
    let mut cause = std::error::Error::source(&e);
    while let Some(c) = cause {
        let c_text = c.to_string();
        if !m.contains(&c_text) {
            m = format!("{m}: {c_text}");
        }
        cause = c.source();
    }
    Error::Connection(m)
}

fn server_error(e: postgres::Error) -> Error {
    // (closed, or broken under it: a lost connection)
    if e.is_closed() || std::error::Error::source(&e).is_some_and(|s| s.is::<std::io::Error>()) {
        return connection_error(e);
    }
    let unique_violation = e.code() == Some(&postgres::error::SqlState::UNIQUE_VIOLATION);
    // (not DETAIL: it shows the values, e.g. the matching ID that is a duplicate)
    let message = match e.as_db_error() {
        // (data exceptions quote the value refused)
        Some(db) if db.code().code().starts_with("22") => format!("a value was refused (SQLSTATE {})", db.code().code()),
        Some(db) => match db.constraint() {
            Some(c) => format!("{} (constraint {c})", db.message()),
            None => db.message().to_string(),
        },
        None => e.to_string(),
    };
    Error::Server { backend: Kind::Postgres, message, unique_violation }
}

impl State {
    /// Drop the connection whose state is unknown (a failed unlock or
    /// rollback): ending the session releases its locks.
    fn discard(&mut self) {
        self.client = None;
        self.statements.clear();
        self.in_tx = false;
    }

    /// Connect if needed, then keep this connection until `release`: work
    /// that holds a lock fails on a lost connection instead of reconnecting.
    fn pin(&mut self) -> Result<()> {
        self.active = false;
        self.client()?;
        self.active = true;
        Ok(())
    }

    fn client(&mut self) -> Result<&mut postgres::Client> {
        let broken = self.client.as_ref().map(|c| c.is_closed()).unwrap_or(true);
        if broken {
            if self.active {
                return Err(Error::Connection("the connection to PostgreSQL was lost".into()));
            }
            self.statements.clear();
            self.client = None;
            let mut c = self.config.connect(self.tls.clone()).map_err(connection_error)?;
            // a stuck holder of the lock is given up on after a minute; a dead
            // server's session (and lock) is noticed within about a minute
            c.batch_execute(
                "SET lock_timeout = '60s'; SET idle_in_transaction_session_timeout = '300s';
                 SET tcp_keepalives_idle = 30; SET tcp_keepalives_interval = 10; SET tcp_keepalives_count = 3",
            )
            .map_err(server_error)?;
            self.client = Some(c);
        }
        Ok(self.client.as_mut().expect("connected"))
    }

    fn statement(&mut self, sql: &str) -> Result<postgres::Statement> {
        if let Some(s) = self.statements.get(sql) {
            return Ok(s.clone());
        }
        let s = self.client()?.prepare(sql).map_err(server_error)?;
        if self.statements.len() > 2048 {
            self.statements.clear();
        }
        self.statements.insert(sql.to_string(), s.clone());
        Ok(s)
    }

    fn batch(&mut self, sql: &str) -> Result<()> {
        self.client()?.batch_execute(sql).map_err(server_error)
    }
}

/// The trust anchors for TLS to the database: `db_ca_file` (PEM), else the
/// public web roots.
pub fn tls_config(ca_file: Option<&std::path::Path>) -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    match ca_file {
        Some(f) => {
            let pem = std::fs::read(f).map_err(|e| Error::Connection(format!("db_ca_file {}: {e}", f.display())))?;
            for c in rustls_pemfile::certs(&mut pem.as_slice()) {
                let c = c.map_err(|e| Error::Connection(format!("db_ca_file {}: {e}", f.display())))?;
                roots.add(c).map_err(|e| Error::Connection(format!("db_ca_file {}: {e}", f.display())))?;
            }
            if roots.is_empty() {
                return Err(Error::Connection(format!("db_ca_file {}: no certificate", f.display())));
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Connection(format!("TLS: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

impl Pg {
    /// Connect (now: a wrong URL or password fails at start-up).
    pub fn connect(url: &str, opts: &ServerOptions) -> Result<Pg> {
        let url = normalize_url(url);
        let mut config: postgres::Config = url.parse().map_err(|e| Error::Connection(format!("db_url: {e}")))?;
        // (as the client will use it: the last of several sslmode options)
        let mode = config.get_ssl_mode();
        if let Some(p) = &opts.password {
            config.password(p.as_str());
        }
        // TLS, its certificate always verified (db_ca_file or the public web
        // roots), to another host or with db_ca_file: only sslmode=disable
        // turns it off (`prefer`, the client's default, would fall back to
        // the clear).  The client connects to `hostaddr` rather than the
        // host's name.
        let remote = config.get_hosts().iter().any(|h| matches!(h, postgres::config::Host::Tcp(h) if !super::is_local_host(h)))
            || config.get_hostaddrs().iter().any(|a| !a.is_loopback());
        // (a Unix socket takes no TLS: the client would connect in the clear)
        let unix = config.get_hosts().iter().any(|h| matches!(h, postgres::config::Host::Unix(_)));
        if unix && (opts.ca_file.is_some() || mode == postgres::config::SslMode::Require) {
            return Err(Error::Connection("db_url: a Unix socket has no TLS: leave out sslmode=require/verify-full and db_ca_file".into()));
        }
        if mode != postgres::config::SslMode::Disable && (remote || opts.ca_file.is_some()) {
            config.ssl_mode(postgres::config::SslMode::Require);
        }
        config.application_name("freersp");
        config.connect_timeout(Duration::from_secs(10));
        config.keepalives_idle(Duration::from_secs(30));
        let tls = tokio_postgres_rustls::MakeRustlsConnect::new(tls_config(opts.ca_file.as_deref())?);
        let mut state = State { config, tls, client: None, statements: HashMap::new(), active: false, in_tx: false, tx_failed: false };
        let (tx, rx) = mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("postgres".into())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    job(&mut state);
                }
            })
            .map_err(|e| Error::Connection(format!("starting the PostgreSQL worker: {e}")))?;
        let pg = Pg { jobs: tx };
        // (on the worker: its runtime must not start inside the caller's)
        pg.call(|st| st.client().map(|_| ()))?;
        Ok(pg)
    }

    fn call<R: Send + 'static>(&self, f: impl FnOnce(&mut State) -> Result<R> + Send + 'static) -> Result<R> {
        let gone = || Error::Connection("the PostgreSQL worker stopped".into());
        let (tx, rx) = mpsc::sync_channel(1);
        self.jobs
            .send(Box::new(move |st| {
                let _ = tx.send(f(st));
            }))
            .map_err(|_| gone())?;
        rx.recv().map_err(|_| gone())?
    }

    pub fn execute(&self, sql: String, params: Vec<Value>) -> Result<usize> {
        self.call(move |st| {
            let r = (|| -> Result<usize> {
                let s = st.statement(&sql).inspect_err(|e| debug_sql(&sql, e))?;
                let refs: Vec<&(dyn ToSql + Sync)> = params.iter().map(|v| v as &(dyn ToSql + Sync)).collect();
                Ok(st.client()?.execute(&s, &refs).map_err(server_error).inspect_err(|e| debug_sql(&sql, e))? as usize)
            })();
            st.tx_failed |= st.in_tx && r.is_err();
            r
        })
    }

    pub fn query(&self, sql: String, params: Vec<Value>) -> Result<Vec<Vec<Value>>> {
        self.call(move |st| {
            let rows = (|| -> Result<Vec<postgres::Row>> {
                let s = st.statement(&sql).inspect_err(|e| debug_sql(&sql, e))?;
                let refs: Vec<&(dyn ToSql + Sync)> = params.iter().map(|v| v as &(dyn ToSql + Sync)).collect();
                st.client()?.query(&s, &refs).map_err(server_error).inspect_err(|e| debug_sql(&sql, e))
            })();
            st.tx_failed |= st.in_tx && rows.is_err();
            let rows = rows?;
            let mut out = Vec::with_capacity(rows.len());
            for r in rows {
                let mut row = Vec::with_capacity(r.len());
                for i in 0..r.len() {
                    row.push(r.try_get::<_, Value>(i).map_err(|e| Error::InvalidColumnType(i, e.to_string()))?);
                }
                out.push(row);
            }
            Ok(out)
        })
    }

    pub fn batch(&self, sql: String) -> Result<()> {
        self.call(move |st| {
            let r = st.batch(&sql);
            st.tx_failed |= st.in_tx && r.is_err();
            r
        })
    }

    /// The id the session's last INSERT took from a sequence (0: none yet).
    pub fn last_insert_id(&self) -> i64 {
        self.call(|st| {
            let in_tx = st.in_tx;
            let c = st.client()?;
            if !in_tx {
                return Ok(c.query_one("SELECT lastval()", &[]).map(|r| r.get::<_, i64>(0)).unwrap_or(0));
            }
            // (an error, "not yet defined", would abort the open transaction)
            c.batch_execute("SAVEPOINT rsp_lastval").map_err(server_error)?;
            match c.query_one("SELECT lastval()", &[]) {
                Ok(r) => {
                    c.batch_execute("RELEASE SAVEPOINT rsp_lastval").map_err(server_error)?;
                    Ok(r.get::<_, i64>(0))
                }
                Err(_) => {
                    c.batch_execute("ROLLBACK TO SAVEPOINT rsp_lastval; RELEASE SAVEPOINT rsp_lastval").map_err(server_error)?;
                    Ok(0)
                }
            }
        })
        .unwrap_or(0)
    }

    /// BEGIN and the database-wide lock, on one connection.  READ COMMITTED
    /// whatever the database's default: each statement sees what the
    /// previous holder of the lock committed.
    pub fn begin_write(&self) -> Result<()> {
        self.call(|st| {
            retry_once(st, |st| {
                st.pin()?;
                let r = st.batch("BEGIN ISOLATION LEVEL READ COMMITTED").and_then(|_| {
                    st.in_tx = true;
                    st.tx_failed = false;
                    st.client()?.execute("SELECT pg_advisory_xact_lock($1)", &[&LOCK_KEY]).map(|_| ()).map_err(server_error)
                });
                if r.is_err() {
                    if st.in_tx && st.batch("ROLLBACK").is_err() {
                        st.discard();
                    }
                    st.in_tx = false;
                    st.active = false;
                }
                r
            })
        })
    }

    /// COMMIT (which also releases the lock); on an error the connection is
    /// dropped (the transaction is then rolled back by the server).
    pub fn commit(&self) -> Result<()> {
        self.call(|st| {
            if st.tx_failed {
                // (its COMMIT would only roll it back)
                let r = st.batch("ROLLBACK");
                if r.is_err() {
                    st.discard();
                }
                st.active = false;
                st.in_tx = false;
                st.tx_failed = false;
                return Err(Error::Server { backend: Kind::Postgres, unique_violation: false, message: "a statement of the transaction failed: it was rolled back".into() });
            }
            let r = st.batch("COMMIT");
            if r.is_err() {
                st.discard();
            }
            st.active = false;
            st.in_tx = false;
            r
        })
    }

    pub fn rollback(&self) -> Result<()> {
        self.call(|st| {
            st.active = false;
            st.in_tx = false;
            let r = match &mut st.client {
                Some(c) if !c.is_closed() => c.batch_execute("ROLLBACK").map_err(server_error),
                _ => Ok(()),
            };
            if r.is_err() {
                st.discard();
            }
            r
        })
    }

    pub fn begin_shared(&self) -> Result<()> {
        self.call(|st| {
            retry_once(st, |st| {
                st.pin()?;
                let r = st.client()?.execute("SELECT pg_advisory_lock($1)", &[&LOCK_KEY]).map(|_| ()).map_err(server_error);
                if r.is_err() {
                    st.active = false;
                }
                r
            })
        })
    }

    /// Release the lock; if that fails the connection is dropped, which
    /// releases it as well (a lock left on a live session would block the
    /// other servers).
    pub fn end_shared(&self) -> Result<()> {
        self.call(|st| unlock(st, LOCK_KEY))
    }

    /// Hold the schema lock (start-up of several servers at once), on one
    /// connection until it is released.
    pub fn lock_schema(&self, on: bool) -> Result<()> {
        self.call(move |st| match on {
            true => retry_once(st, |st| {
                st.pin()?;
                let r = st.client()?.execute("SELECT pg_advisory_lock($1)", &[&MIGRATE_KEY]).map(|_| ()).map_err(server_error);
                if r.is_err() {
                    st.active = false;
                }
                r
            }),
            false => unlock(st, MIGRATE_KEY),
        })
    }
}

/// Take a lock (the first statement of a `with`, `tx` or the migration):
/// a connection found dead then, which the client cannot tell while idle,
/// is opened again once (nothing of the work has run yet).
fn retry_once(st: &mut State, take: impl Fn(&mut State) -> Result<()>) -> Result<()> {
    match take(st) {
        Err(Error::Connection(_)) => {
            st.discard();
            st.active = false;
            take(st)
        }
        r => r,
    }
}

fn unlock(st: &mut State, key: i64) -> Result<()> {
    st.active = false;
    let r = match &mut st.client {
        Some(c) if !c.is_closed() => match c.query_one("SELECT pg_advisory_unlock($1)", &[&key]) {
            Ok(row) if row.get::<_, bool>(0) => Ok(()),
            Ok(_) => Err(Error::Connection("the database lock was not held".into())),
            Err(e) => Err(server_error(e)),
        },
        _ => Ok(()),
    };
    if r.is_err() {
        st.discard();
    }
    r
}

/// The URL as the client parses it: the scheme in lower case, and libpq's
/// `sslmode=verify-ca` / `verify-full` as `require` (the certificate and the
/// host name are always verified here).
fn normalize_url(url: &str) -> String {
    let url = match url.split_once("://") {
        Some((scheme, rest)) => format!("{}://{rest}", scheme.to_ascii_lowercase()),
        None => url.to_string(),
    };
    let Some((base, query)) = url.split_once('?') else { return url };
    // sslmode in lower case; libpq's values the client does not know as the
    // nearest it does (TLS is decided in `connect` anyway)
    let query: Vec<String> = query
        .split('&')
        .map(|kv| match kv.split_once('=') {
            Some((k, v)) if k.eq_ignore_ascii_case("sslmode") => match v.to_ascii_lowercase().as_str() {
                "verify-ca" | "verify-full" => "sslmode=require".to_string(),
                "allow" => "sslmode=prefer".to_string(),
                v => format!("sslmode={v}"),
            },
            _ => kv.to_string(),
        })
        .collect();
    format!("{base}?{}", query.join("&"))
}

/// `RSP_SQL_DEBUG=1`: a statement the server refused, on standard error.
fn debug_sql(sql: &str, e: &Error) {
    if std::env::var_os("RSP_SQL_DEBUG").is_some() {
        eprintln!("SQL refused: {e}\n  {sql}");
    }
}

type BoxError = Box<dyn std::error::Error + Sync + Send>;

impl ToSql for Value {
    fn to_sql(&self, ty: &Type, out: &mut BytesMut) -> std::result::Result<IsNull, BoxError> {
        let text = |s: &str, out: &mut BytesMut| s.to_sql(&Type::TEXT, out);
        match self {
            Value::Null => Ok(IsNull::Yes),
            Value::Integer(i) => match *ty {
                Type::INT8 => i.to_sql(ty, out),
                Type::INT4 => i32::try_from(*i)?.to_sql(ty, out),
                Type::INT2 => i16::try_from(*i)?.to_sql(ty, out),
                Type::BOOL => (*i != 0).to_sql(ty, out),
                Type::FLOAT8 => (*i as f64).to_sql(ty, out),
                Type::FLOAT4 => (*i as f32).to_sql(ty, out),
                Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME | Type::UNKNOWN => text(&i.to_string(), out),
                _ => Err(format!("an integer for a {ty} parameter").into()),
            },
            Value::Real(f) => match *ty {
                Type::FLOAT8 => f.to_sql(ty, out),
                Type::FLOAT4 => (*f as f32).to_sql(ty, out),
                Type::TEXT | Type::VARCHAR | Type::UNKNOWN => text(&f.to_string(), out),
                _ => Err(format!("a real for a {ty} parameter").into()),
            },
            Value::Text(s) => match *ty {
                Type::BYTEA => s.as_bytes().to_sql(ty, out),
                Type::INT8 => s.trim().parse::<i64>()?.to_sql(ty, out),
                Type::INT4 => s.trim().parse::<i32>()?.to_sql(ty, out),
                Type::INT2 => s.trim().parse::<i16>()?.to_sql(ty, out),
                Type::FLOAT8 => s.trim().parse::<f64>()?.to_sql(ty, out),
                Type::FLOAT4 => s.trim().parse::<f32>()?.to_sql(ty, out),
                Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME | Type::UNKNOWN => text(s, out),
                _ => Err(format!("a text for a {ty} parameter").into()),
            },
            Value::Blob(b) => match *ty {
                Type::BYTEA => b.as_slice().to_sql(ty, out),
                Type::TEXT | Type::VARCHAR | Type::UNKNOWN => text(std::str::from_utf8(b)?, out),
                _ => Err(format!("a blob for a {ty} parameter").into()),
            },
        }
    }

    fn accepts(_: &Type) -> bool {
        true
    }

    postgres::types::to_sql_checked!();
}

impl<'a> FromSql<'a> for Value {
    fn from_sql(ty: &Type, raw: &'a [u8]) -> std::result::Result<Self, BoxError> {
        Ok(match *ty {
            Type::INT8 => Value::Integer(i64::from_sql(ty, raw)?),
            Type::INT4 => Value::Integer(i32::from_sql(ty, raw)? as i64),
            Type::INT2 => Value::Integer(i16::from_sql(ty, raw)? as i64),
            Type::OID => Value::Integer(u32::from_sql(ty, raw)? as i64),
            // (comparisons in a select list: SQLite answers 0 or 1)
            Type::BOOL => Value::Integer(bool::from_sql(ty, raw)? as i64),
            Type::FLOAT8 => Value::Real(f64::from_sql(ty, raw)?),
            Type::FLOAT4 => Value::Real(f32::from_sql(ty, raw)? as f64),
            Type::BYTEA => Value::Blob(raw.to_vec()),
            // (sum() of BIGINT)
            Type::NUMERIC => numeric(raw)?,
            _ => Value::Text(std::str::from_utf8(raw)?.to_string()),
        })
    }

    fn from_sql_null(_: &Type) -> std::result::Result<Self, BoxError> {
        Ok(Value::Null)
    }

    fn accepts(_: &Type) -> bool {
        true
    }
}

/// A NUMERIC in PostgreSQL's binary form: an integer when it has no
/// fraction (and fits), else a real.
fn numeric(raw: &[u8]) -> std::result::Result<Value, BoxError> {
    let word = |i: usize| -> std::result::Result<u16, BoxError> {
        raw.get(i..i + 2).map(|b| u16::from_be_bytes([b[0], b[1]])).ok_or_else(|| "short NUMERIC".into())
    };
    let (ndigits, weight, sign, dscale) = (word(0)? as usize, word(2)? as i16, word(4)?, word(6)?);
    // NaN, +/- infinity
    if !matches!(sign, 0x0000 | 0x4000) {
        return Err(format!("NUMERIC special value {sign:#06x}").into());
    }
    let mut int: i128 = 0;
    let mut real = 0f64;
    let mut exact = dscale == 0;
    for i in 0..ndigits {
        let d = word(8 + 2 * i)? as i128;
        let power = weight as i32 - i as i32;
        real += d as f64 * 10000f64.powi(power);
        if power >= 0 {
            let scale = 10000i128.checked_pow(power as u32).ok_or("NUMERIC too large")?;
            int = d.checked_mul(scale).and_then(|v| int.checked_add(v)).ok_or("NUMERIC too large")?;
        } else if d != 0 {
            exact = false;
        }
    }
    let negative = sign == 0x4000;
    if exact {
        // (the sign first: i64::MIN fits, its magnitude alone does not)
        if let Ok(v) = i64::try_from(if negative { -int } else { int }) {
            return Ok(Value::Integer(v));
        }
    }
    Ok(Value::Real(if negative { -real } else { real }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(ndigits: u16, weight: i16, sign: u16, dscale: u16, digits: &[u16]) -> Vec<u8> {
        let mut v = Vec::new();
        for w in [ndigits, weight as u16, sign, dscale] {
            v.extend_from_slice(&w.to_be_bytes());
        }
        for d in digits {
            v.extend_from_slice(&d.to_be_bytes());
        }
        v
    }

    #[test]
    fn urls() {
        assert_eq!(normalize_url("POSTGRES://u@h/db?sslmode=verify-full&x=1"), "postgres://u@h/db?sslmode=require&x=1");
        assert_eq!(normalize_url("postgres://u@h/db?sslmode=verify-ca"), "postgres://u@h/db?sslmode=require");
        assert_eq!(normalize_url("postgres://u@h/db"), "postgres://u@h/db");
        assert_eq!(normalize_url("postgres://u@h/db?SSLMODE=DISABLE"), "postgres://u@h/db?sslmode=disable");
        assert_eq!(normalize_url("postgres://u@h/db?sslmode=allow"), "postgres://u@h/db?sslmode=prefer");
    }

    #[test]
    fn numerics() {
        assert_eq!(numeric(&enc(0, 0, 0, 0, &[])).unwrap(), Value::Integer(0));
        assert_eq!(numeric(&enc(1, 0, 0, 0, &[42])).unwrap(), Value::Integer(42));
        // 1234 5678 = 12345678
        assert_eq!(numeric(&enc(2, 1, 0, 0, &[1234, 5678])).unwrap(), Value::Integer(12345678));
        // 3 0000 0000 (trailing zero groups are left out)
        assert_eq!(numeric(&enc(1, 2, 0, 0, &[3])).unwrap(), Value::Integer(300000000));
        assert_eq!(numeric(&enc(1, 0, 0x4000, 0, &[7])).unwrap(), Value::Integer(-7));
        assert_eq!(numeric(&enc(2, 0, 0, 1, &[1, 5000])).unwrap(), Value::Real(1.5));
    }
}
