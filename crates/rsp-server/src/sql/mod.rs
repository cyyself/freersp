//! The database connection behind one API, shaped like rusqlite's (which
//! the code was written against): SQLite (a file), PostgreSQL or MySQL.
//!
//! SQL is written once, in the SQLite dialect the schema started with, and
//! translated per backend (see [`translate`]): placeholders (`?N`, `?`),
//! `INSERT OR IGNORE`, upserts, two-argument `max`, case-insensitive `LIKE`,
//! MySQL's reserved words.  Values are SQLite's five types ([`Value`]);
//! other backends' types are mapped to them.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;

mod my;
mod pg;

/// A database host on this machine (where the connection may be in the clear).
pub(crate) fn is_local_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}


/// A database URL without secrets (for messages and logs): the user but
/// not the password, the host, port and database, and the values of the
/// options known to hold none (`sslmode`, `ssl`, `host`, `hostaddr`, `port`,
/// `dbname`, `user`, `application_name`, `connect_timeout`); other options
/// show their name only.  When the password may hold `?`, `#` or `@` (an
/// `@` after the first `?` or `#`), nothing of what follows `://` is shown.
pub fn redact_url(url: &str) -> String {
    const SAFE: &[&str] = &["sslmode", "ssl", "host", "hostaddr", "port", "dbname", "user", "application_name", "connect_timeout"];
    let Some((scheme, rest)) = url.split_once("://") else { return "<database>".into() };
    let cut = rest.find(['?', '#']).unwrap_or(rest.len());
    let (head, tail) = rest.split_at(cut);
    if tail.contains('@') {
        return format!("{scheme}://<redacted>");
    }
    let head = match head.rsplit_once('@') {
        Some((userinfo, host)) => format!("{}@{host}", userinfo.split(':').next().unwrap_or("")),
        None => head.to_string(),
    };
    let query = tail.strip_prefix('?').map(|q| q.split('#').next().unwrap_or(""));
    let query: Vec<String> = query
        .into_iter()
        .flat_map(|q| q.split('&'))
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let name = kv.split('=').next().unwrap_or("");
            match SAFE.contains(&percent_decoded(name).to_ascii_lowercase().as_str()) {
                true => kv.to_string(),
                false => format!("{name}=<hidden>"),
            }
        })
        .collect();
    match query.is_empty() {
        true => format!("{scheme}://{head}"),
        false => format!("{scheme}://{head}?{}", query.join("&")),
    }
}

/// `%xx` decoded (what is not valid stays as it is).
fn percent_decoded(s: &str) -> String {
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if let (b'%', Some(Some(h)), Some(Some(l))) = (b[i], b.get(i + 1).map(|c| hex(*c)), b.get(i + 2).map(|c| hex(*c))) {
            out.push(h * 16 + l);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// How to reach a database server besides its URL.
#[derive(Clone, Default)]
pub struct ServerOptions {
    /// The password (`db_password_file`), if not in the URL.
    pub password: Option<zeroize::Zeroizing<String>>,
    /// The CA of the server's TLS certificate (PEM), else the public web roots.
    pub ca_file: Option<std::path::PathBuf>,
}

impl std::fmt::Debug for ServerOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerOptions").field("password", &self.password.as_ref().map(|_| "<hidden>")).field("ca_file", &self.ca_file).finish()
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Which database a connection talks to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Sqlite,
    Postgres,
    Mysql,
}

impl Kind {
    pub fn name(&self) -> &'static str {
        match self {
            Kind::Sqlite => "SQLite",
            Kind::Postgres => "PostgreSQL",
            Kind::Mysql => "MySQL",
        }
    }
}

#[derive(Debug)]
pub enum Error {
    /// `query_row` found no row.
    QueryReturnedNoRows,
    /// A column value of another type than asked for.
    InvalidColumnType(usize, String),
    /// A row has no such column.
    InvalidColumnIndex(usize),
    Sqlite(rusqlite::Error),
    /// A database server's error: its message, and whether it is a unique
    /// constraint violation.
    Server { backend: Kind, message: String, unique_violation: bool },
    /// The connection to the database server failed or was lost.
    Connection(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::QueryReturnedNoRows => f.write_str("query returned no rows"),
            Error::InvalidColumnType(i, t) => write!(f, "column {i}: cannot read a {t} value as asked"),
            Error::InvalidColumnIndex(i) => write!(f, "no column {i}"),
            Error::Sqlite(e) => e.fmt(f),
            Error::Server { backend, message, .. } => write!(f, "{}: {message}", backend.name()),
            Error::Connection(m) => write!(f, "database connection: {m}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Sqlite(e) => Some(e),
            _ => None,
        }
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        match e {
            rusqlite::Error::QueryReturnedNoRows => Error::QueryReturnedNoRows,
            e => Error::Sqlite(e),
        }
    }
}

impl Error {
    /// A UNIQUE (or primary key) constraint refused the change.
    pub fn is_unique_violation(&self) -> bool {
        match self {
            Error::Sqlite(rusqlite::Error::SqliteFailure(e, _)) => {
                e.code == rusqlite::ErrorCode::ConstraintViolation && matches!(e.extended_code, 2067 | 1555)
            }
            Error::Server { unique_violation, .. } => *unique_violation,
            _ => false,
        }
    }
}

// ------------------------------------------------------------------ values

/// A value, in SQLite's types (what the schema uses).  Its `Debug` shows
/// the type and size of text and blobs, not their content (the database
/// clients log parameters at debug level: UPPs, keys, matching IDs).
#[derive(Clone, PartialEq)]
pub enum Value {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl std::fmt::Debug for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Value::Null => f.write_str("Null"),
            Value::Integer(i) => write!(f, "Integer({i})"),
            Value::Real(r) => write!(f, "Real({r})"),
            Value::Text(t) => write!(f, "Text(<{} bytes>)", t.len()),
            Value::Blob(b) => write!(f, "Blob(<{} bytes>)", b.len()),
        }
    }
}

impl Value {
    fn type_name(&self) -> &'static str {
        match self {
            Value::Null => "NULL",
            Value::Integer(_) => "INTEGER",
            Value::Real(_) => "REAL",
            Value::Text(_) => "TEXT",
            Value::Blob(_) => "BLOB",
        }
    }
}

impl From<String> for Value {
    fn from(v: String) -> Self {
        Value::Text(v)
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Value::Text(v.to_string())
    }
}

impl From<i64> for Value {
    fn from(v: i64) -> Self {
        Value::Integer(v)
    }
}

impl From<Vec<u8>> for Value {
    fn from(v: Vec<u8>) -> Self {
        Value::Blob(v)
    }
}

impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(v: Option<T>) -> Self {
        v.map(Into::into).unwrap_or(Value::Null)
    }
}

/// A parameter value.
pub trait ToSql {
    fn to_value(&self) -> Value;
}

impl<T: ToSql + ?Sized> ToSql for &T {
    fn to_value(&self) -> Value {
        (**self).to_value()
    }
}

impl<T: ToSql> ToSql for Option<T> {
    fn to_value(&self) -> Value {
        match self {
            Some(v) => v.to_value(),
            None => Value::Null,
        }
    }
}

impl ToSql for Value {
    fn to_value(&self) -> Value {
        self.clone()
    }
}

macro_rules! int_to_sql {
    ($($t:ty),*) => {$(
        impl ToSql for $t {
            fn to_value(&self) -> Value {
                Value::Integer(*self as i64)
            }
        }
    )*};
}
int_to_sql!(i64, i32, i16, i8, u32, u16, u8, usize, u64);

impl ToSql for bool {
    fn to_value(&self) -> Value {
        Value::Integer(*self as i64)
    }
}

impl ToSql for f64 {
    fn to_value(&self) -> Value {
        Value::Real(*self)
    }
}

impl ToSql for str {
    fn to_value(&self) -> Value {
        Value::Text(self.to_string())
    }
}

impl ToSql for String {
    fn to_value(&self) -> Value {
        Value::Text(self.clone())
    }
}

impl ToSql for [u8] {
    fn to_value(&self) -> Value {
        Value::Blob(self.to_vec())
    }
}

impl ToSql for Vec<u8> {
    fn to_value(&self) -> Value {
        Value::Blob(self.clone())
    }
}

impl<const N: usize> ToSql for [u8; N] {
    fn to_value(&self) -> Value {
        Value::Blob(self.to_vec())
    }
}

impl<T: ToSql + zeroize::Zeroize> ToSql for zeroize::Zeroizing<T> {
    fn to_value(&self) -> Value {
        (**self).to_value()
    }
}

/// A column value read into a Rust type.
pub trait FromSql: Sized {
    fn from_value(v: &Value) -> std::result::Result<Self, &'static str>;
}

impl FromSql for Value {
    fn from_value(v: &Value) -> std::result::Result<Self, &'static str> {
        Ok(v.clone())
    }
}

impl<T: FromSql> FromSql for Option<T> {
    fn from_value(v: &Value) -> std::result::Result<Self, &'static str> {
        match v {
            Value::Null => Ok(None),
            v => T::from_value(v).map(Some),
        }
    }
}

macro_rules! int_from_sql {
    ($($t:ty),*) => {$(
        impl FromSql for $t {
            fn from_value(v: &Value) -> std::result::Result<Self, &'static str> {
                match v {
                    Value::Integer(i) => <$t>::try_from(*i).map_err(|_| "INTEGER out of range"),
                    // (MySQL's text protocol, PostgreSQL's NUMERIC sums)
                    Value::Text(s) => s.trim().parse::<$t>().map_err(|_| "TEXT"),
                    v => Err(v.type_name()),
                }
            }
        }
    )*};
}
int_from_sql!(i64, i32, u32, u16, u8, usize, u64);

impl FromSql for bool {
    fn from_value(v: &Value) -> std::result::Result<Self, &'static str> {
        i64::from_value(v).map(|i| i != 0)
    }
}

impl FromSql for f64 {
    fn from_value(v: &Value) -> std::result::Result<Self, &'static str> {
        match v {
            Value::Real(f) => Ok(*f),
            Value::Integer(i) => Ok(*i as f64),
            v => Err(v.type_name()),
        }
    }
}

impl FromSql for String {
    fn from_value(v: &Value) -> std::result::Result<Self, &'static str> {
        match v {
            Value::Text(s) => Ok(s.clone()),
            // (MySQL returns TEXT as bytes)
            Value::Blob(b) => String::from_utf8(b.clone()).map_err(|_| "BLOB"),
            v => Err(v.type_name()),
        }
    }
}

impl FromSql for Vec<u8> {
    fn from_value(v: &Value) -> std::result::Result<Self, &'static str> {
        match v {
            Value::Blob(b) => Ok(b.clone()),
            Value::Text(s) => Ok(s.clone().into_bytes()),
            v => Err(v.type_name()),
        }
    }
}

// ------------------------------------------------------------------ params

/// The parameters of a statement.
pub trait Params {
    fn into_values(self) -> Vec<Value>;
}

/// `params![a, b, ...]`.
pub struct ParamList(pub Vec<Value>);

impl Params for ParamList {
    fn into_values(self) -> Vec<Value> {
        self.0
    }
}

/// `[]`: no parameters.
impl Params for [&dyn ToSql; 0] {
    fn into_values(self) -> Vec<Value> {
        Vec::new()
    }
}

impl Params for &[&dyn ToSql] {
    fn into_values(self) -> Vec<Value> {
        self.iter().map(|p| p.to_value()).collect()
    }
}

macro_rules! array_params {
    ($($n:literal),*) => {$(
        impl<T: ToSql> Params for [T; $n] {
            fn into_values(self) -> Vec<Value> {
                self.iter().map(|p| p.to_value()).collect()
            }
        }
    )*};
}
array_params!(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16);

/// Parameters from an iterator (dynamic queries).
pub struct ParamsFromIter(Vec<Value>);

pub fn params_from_iter<I>(iter: I) -> ParamsFromIter
where
    I: IntoIterator,
    I::Item: ToSql,
{
    ParamsFromIter(iter.into_iter().map(|p| p.to_value()).collect())
}

impl Params for ParamsFromIter {
    fn into_values(self) -> Vec<Value> {
        self.0
    }
}

/// `params![a, b]`: statement parameters of any [`ToSql`] types.
#[macro_export]
macro_rules! params {
    () => {
        $crate::sql::ParamList(Vec::new())
    };
    ($($p:expr),+ $(,)?) => {
        $crate::sql::ParamList(vec![$($crate::sql::ToSql::to_value(&$p)),+])
    };
}
pub use crate::params;

// ------------------------------------------------------------------ rows

/// A result row.
pub struct Row<'a> {
    values: &'a [Value],
}

/// A column index (rusqlite's `get::<_, T>(i)` form).
pub trait RowIndex {
    fn index(&self) -> usize;
}

impl RowIndex for usize {
    fn index(&self) -> usize {
        *self
    }
}

impl Row<'_> {
    pub fn get<I: RowIndex, T: FromSql>(&self, idx: I) -> Result<T> {
        let idx = idx.index();
        let v = self.values.get(idx).ok_or(Error::InvalidColumnIndex(idx))?;
        T::from_value(v).map_err(|t| Error::InvalidColumnType(idx, t.to_string()))
    }
}

/// `Result<T>` → `Result<Option<T>>` (no row: `None`).
pub trait OptionalExtension<T> {
    fn optional(self) -> Result<Option<T>>;
}

impl<T> OptionalExtension<T> for Result<T> {
    fn optional(self) -> Result<Option<T>> {
        match self {
            Ok(v) => Ok(Some(v)),
            Err(Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// A statement (prepared per call, as rusqlite's `prepare`).
pub struct Statement<'c> {
    conn: &'c Connection,
    sql: String,
}

impl Statement<'_> {
    /// Every row, mapped (read in full first).
    pub fn query_map<T, P: Params, F: FnMut(&Row<'_>) -> Result<T>>(&mut self, params: P, mut f: F) -> Result<std::vec::IntoIter<Result<T>>> {
        let rows = self.conn.query_values(&self.sql, params.into_values())?;
        let mapped: Vec<Result<T>> = rows.iter().map(|r| f(&Row { values: r })).collect();
        Ok(mapped.into_iter())
    }
}

// ------------------------------------------------------------------ connection

enum Inner {
    Sqlite(rusqlite::Connection),
    Postgres(pg::Pg),
    Mysql(RefCell<my::My>),
}

/// A database connection (one per process and database, behind the
/// `Db`'s mutex).
pub struct Connection {
    inner: Inner,
    /// translated statements, by their SQLite text
    cache: RefCell<HashMap<String, Arc<Translated>>>,
}

/// A statement in a backend's dialect, and where each of its placeholders
/// takes its value from (MySQL's `?` are positional: `?1` twice is two of them).
#[derive(Debug, Clone, PartialEq)]
pub struct Translated {
    pub sql: String,
    /// for each placeholder in order, the index of the parameter (None: as given)
    pub order: Option<Vec<usize>>,
}

impl Connection {
    /// A SQLite database file.
    pub fn open_sqlite(path: &std::path::Path) -> Result<Connection> {
        Ok(Connection::from_sqlite(rusqlite::Connection::open(path)?))
    }

    pub fn open_sqlite_memory() -> Result<Connection> {
        Ok(Connection::from_sqlite(rusqlite::Connection::open_in_memory()?))
    }

    pub fn from_sqlite(c: rusqlite::Connection) -> Connection {
        Connection { inner: Inner::Sqlite(c), cache: RefCell::new(HashMap::new()) }
    }

    /// A database server: `postgres://` (or `postgresql://`) or `mysql://`.
    pub fn connect(url: &str, opts: &ServerOptions) -> Result<Connection> {
        let inner = match url.split_once("://").map(|(s, _)| s.to_ascii_lowercase()).as_deref() {
            Some("postgres" | "postgresql") => Inner::Postgres(pg::Pg::connect(url, opts)?),
            Some("mysql") => Inner::Mysql(RefCell::new(my::My::connect(url, opts)?)),
            _ => return Err(Error::Connection("db_url must start with postgres:// or mysql://".into())),
        };
        Ok(Connection { inner, cache: RefCell::new(HashMap::new()) })
    }

    pub fn kind(&self) -> Kind {
        match &self.inner {
            Inner::Sqlite(_) => Kind::Sqlite,
            Inner::Postgres(_) => Kind::Postgres,
            Inner::Mysql(_) => Kind::Mysql,
        }
    }

    /// The SQLite connection (PRAGMAs, the SQLite migrations).
    pub fn sqlite(&self) -> Option<&rusqlite::Connection> {
        match &self.inner {
            Inner::Sqlite(c) => Some(c),
            _ => None,
        }
    }

    pub fn sqlite_mut(&mut self) -> Option<&mut rusqlite::Connection> {
        match &mut self.inner {
            Inner::Sqlite(c) => Some(c),
            _ => None,
        }
    }

    /// The statement and its parameters for this backend.
    fn for_backend(&self, sql: &str, values: Vec<Value>) -> Result<(String, Vec<Value>)> {
        let t = self.translated(sql);
        let values = match &t.order {
            // (MySQL would take a missing one as NULL and ignore extra ones)
            Some(order) => {
                let wanted = order.iter().max().map_or(0, |m| m + 1);
                if values.len() != wanted {
                    return Err(Error::Server { backend: self.kind(), unique_violation: false, message: format!("{} parameters given, the statement takes {wanted}", values.len()) });
                }
                order.iter().map(|&i| values[i].clone()).collect()
            }
            None => values,
        };
        Ok((t.sql.clone(), values))
    }

    /// Hold (or release) the schema lock: start-up of several servers at once.
    pub fn lock_schema(&self, on: bool) -> Result<()> {
        match &self.inner {
            Inner::Sqlite(_) => Ok(()),
            Inner::Postgres(p) => p.lock_schema(on),
            Inner::Mysql(m) => m.borrow_mut().lock_schema(on),
        }
    }

    fn translated(&self, sql: &str) -> Arc<Translated> {
        if let Some(t) = self.cache.borrow().get(sql) {
            return t.clone();
        }
        let t = Arc::new(translate(sql, self.kind()));
        let mut cache = self.cache.borrow_mut();
        if cache.len() > 4096 {
            cache.clear();
        }
        cache.insert(sql.to_string(), t.clone());
        t
    }

    /// Run a statement; the number of rows changed.
    pub fn execute<P: Params>(&self, sql: &str, params: P) -> Result<usize> {
        let values = params.into_values();
        match &self.inner {
            Inner::Sqlite(c) => Ok(c.execute(sql, rusqlite::params_from_iter(values.iter()))?),
            Inner::Postgres(p) => {
                let (sql, values) = self.for_backend(sql, values)?;
                p.execute(sql, values)
            }
            Inner::Mysql(m) => {
                let (sql, values) = self.for_backend(sql, values)?;
                m.borrow_mut().execute(&sql, values)
            }
        }
    }

    /// The rows of a query, as values.
    fn query_values(&self, sql: &str, values: Vec<Value>) -> Result<Vec<Vec<Value>>> {
        match &self.inner {
            Inner::Sqlite(c) => {
                let mut st = c.prepare(sql)?;
                let n = st.column_count();
                let mut rows = st.query(rusqlite::params_from_iter(values.iter()))?;
                let mut out = Vec::new();
                while let Some(r) = rows.next()? {
                    let mut row = Vec::with_capacity(n);
                    for i in 0..n {
                        row.push(match r.get_ref(i)? {
                            rusqlite::types::ValueRef::Null => Value::Null,
                            rusqlite::types::ValueRef::Integer(v) => Value::Integer(v),
                            rusqlite::types::ValueRef::Real(v) => Value::Real(v),
                            // (TEXT that is not UTF-8 stays as its bytes, not repaired)
                            rusqlite::types::ValueRef::Text(t) => match std::str::from_utf8(t) {
                                Ok(t) => Value::Text(t.to_string()),
                                Err(_) => Value::Blob(t.to_vec()),
                            },
                            rusqlite::types::ValueRef::Blob(b) => Value::Blob(b.to_vec()),
                        });
                    }
                    out.push(row);
                }
                Ok(out)
            }
            Inner::Postgres(p) => {
                let (sql, values) = self.for_backend(sql, values)?;
                p.query(sql, values)
            }
            Inner::Mysql(m) => {
                let (sql, values) = self.for_backend(sql, values)?;
                m.borrow_mut().query(&sql, values)
            }
        }
    }

    /// The first row of a query, mapped (no row: [`Error::QueryReturnedNoRows`]).
    pub fn query_row<T, P: Params, F: FnOnce(&Row<'_>) -> Result<T>>(&self, sql: &str, params: P, f: F) -> Result<T> {
        let rows = self.query_values(sql, params.into_values())?;
        match rows.first() {
            Some(r) => f(&Row { values: r }),
            None => Err(Error::QueryReturnedNoRows),
        }
    }

    pub fn prepare(&self, sql: &str) -> Result<Statement<'_>> {
        Ok(Statement { conn: self, sql: sql.to_string() })
    }

    /// Several statements (schema scripts), without parameters.
    pub fn execute_batch(&self, sql: &str) -> Result<()> {
        match &self.inner {
            Inner::Sqlite(c) => Ok(c.execute_batch(sql)?),
            Inner::Postgres(p) => p.batch(sql.to_string()),
            Inner::Mysql(m) => m.borrow_mut().batch(sql),
        }
    }

    /// Start a write transaction.
    pub fn begin_write(&self) -> Result<()> {
        match &self.inner {
            Inner::Sqlite(c) => Ok(c.execute_batch("BEGIN IMMEDIATE")?),
            Inner::Postgres(p) => p.begin_write(),
            Inner::Mysql(m) => m.borrow_mut().begin_write(),
        }
    }

    pub fn commit(&self) -> Result<()> {
        match &self.inner {
            Inner::Sqlite(c) => Ok(c.execute_batch("COMMIT")?),
            Inner::Postgres(p) => p.commit(),
            Inner::Mysql(m) => m.borrow_mut().commit(),
        }
    }

    pub fn rollback(&self) -> Result<()> {
        match &self.inner {
            Inner::Sqlite(c) => {
                if !c.is_autocommit() {
                    c.execute_batch("ROLLBACK")?;
                }
                Ok(())
            }
            Inner::Postgres(p) => p.rollback(),
            Inner::Mysql(m) => m.borrow_mut().rollback(),
        }
    }

    /// Start work outside a transaction (a database server: take the
    /// database-wide lock; SQLite: nothing).
    pub fn begin_shared(&self) -> Result<()> {
        match &self.inner {
            Inner::Sqlite(_) => Ok(()),
            Inner::Postgres(p) => p.begin_shared(),
            Inner::Mysql(m) => m.borrow_mut().begin_shared(),
        }
    }

    pub fn end_shared(&self) -> Result<()> {
        match &self.inner {
            Inner::Sqlite(_) => Ok(()),
            Inner::Postgres(p) => p.end_shared(),
            Inner::Mysql(m) => m.borrow_mut().end_shared(),
        }
    }

    /// The id the last INSERT gave its row.
    pub fn last_insert_rowid(&self) -> i64 {
        match &self.inner {
            Inner::Sqlite(c) => c.last_insert_rowid(),
            Inner::Postgres(p) => p.last_insert_id(),
            Inner::Mysql(m) => m.borrow_mut().last_insert_id(),
        }
    }
}

impl rusqlite::ToSql for Value {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        use rusqlite::types::{ToSqlOutput, ValueRef};
        Ok(match self {
            Value::Null => ToSqlOutput::Borrowed(ValueRef::Null),
            Value::Integer(i) => ToSqlOutput::Borrowed(ValueRef::Integer(*i)),
            Value::Real(f) => ToSqlOutput::Borrowed(ValueRef::Real(*f)),
            Value::Text(s) => ToSqlOutput::Borrowed(ValueRef::Text(s.as_bytes())),
            Value::Blob(b) => ToSqlOutput::Borrowed(ValueRef::Blob(b)),
        })
    }
}

// ------------------------------------------------------------------ dialects

/// The statement in `kind`'s dialect (SQLite: as written).  String literals
/// are left alone; outside them:
///
/// * placeholders: `?N` and `?` become `$N` (PostgreSQL), or `?` with the
///   parameters reordered (MySQL: positional, `?1` twice is two of them);
/// * `INSERT OR IGNORE INTO` becomes `... ON CONFLICT DO NOTHING`
///   (PostgreSQL) or `INSERT IGNORE INTO` (MySQL);
/// * `ON CONFLICT(..) DO UPDATE SET` with `excluded.x` becomes MySQL's
///   `AS excluded ON DUPLICATE KEY UPDATE` (the row alias keeps `excluded.x`);
/// * `max(a, b)` (two arguments) becomes `GREATEST(a, b)`;
/// * `LIKE` ignores case, as SQLite's: `ILIKE` (PostgreSQL), a
///   case-insensitive collation (MySQL);
/// * MySQL: `a / b` becomes `a DIV b` (integers divide as integers, as in
///   SQLite and PostgreSQL: every division in the code is of integers), and
///   the reserved words used as column names (`key`, `function`) are quoted.
///
/// Two-argument `max` becomes `GREATEST`, which (unlike SQLite's `max`) skips
/// a NULL on PostgreSQL: its operands in the code are never NULL.
/// `INSERT OR IGNORE` is only used for duplicates (PostgreSQL's ON CONFLICT
/// ignores those, not other refused rows).
pub fn translate(sql: &str, kind: Kind) -> Translated {
    // (the masks below use these characters: SQL that holds them is left as
    // it is, for the server to refuse)
    if kind == Kind::Sqlite || sql.contains(['\u{1}', '\u{2}', '\u{3}', '\u{4}']) {
        return Translated { sql: sql.to_string(), order: None };
    }
    // the code with what translation leaves alone (string literals, quoted
    // identifiers, comments) masked as \u{1}N\u{2}, put back at the end;
    // whitespace in the code is one space (insignificant there)
    let mut opaque: Vec<String> = Vec::new();
    let mut code = String::with_capacity(sql.len() + 32);
    for (is_opaque, seg) in segments(sql) {
        if is_opaque {
            code.push_str(&format!("\u{1}{}\u{2}", opaque.len()));
            opaque.push(seg);
        } else {
            let mut space = false;
            for ch in seg.chars() {
                if ch.is_whitespace() {
                    space = true;
                } else {
                    if space && !code.is_empty() {
                        code.push(' ');
                    }
                    space = false;
                    code.push(ch);
                }
            }
            if space {
                code.push(' ');
            }
        }
    }
    let ignore = code.contains("INSERT OR IGNORE INTO");
    if ignore {
        code = code.replace("INSERT OR IGNORE INTO", if kind == Kind::Mysql { "INSERT IGNORE INTO" } else { "INSERT INTO" });
    }
    code = two_arg_max(&code);
    match kind {
        Kind::Postgres => code = code.replace(" LIKE ", " ILIKE "),
        Kind::Mysql => {
            const CI: &str = "COLLATE utf8mb4_0900_as_ci";
            code = code.replace(" NOT LIKE ", "\u{3}").replace(" LIKE ", &format!(" {CI} LIKE ")).replace('\u{3}', &format!(" {CI} NOT LIKE "));
            // (SQLite and PostgreSQL divide integers as integers)
            code = code.replace(" / ", " DIV ");
            code = mysql_upsert(&code);
            code = quote_words(&code, &["key", "function"]);
        }
        Kind::Sqlite => {}
    }
    if ignore && kind == Kind::Postgres {
        // before a RETURNING clause, and before trailing comments
        let mut body = code.trim_end().trim_end_matches(';').trim_end().to_string();
        let mut tail = String::new();
        while body.ends_with('\u{2}') {
            let start = body.rfind('\u{1}').expect("masked");
            let n: usize = body[start + 1..body.len() - 1].parse().expect("masked");
            if !(opaque[n].starts_with("--") || opaque[n].starts_with("/*")) {
                break;
            }
            tail = format!("{}{tail}", &body[start..]);
            body = body[..start].trim_end().to_string();
        }
        code = match find_word(&body, "RETURNING") {
            Some(r) => format!("{}ON CONFLICT DO NOTHING {}", &body[..r], &body[r..]),
            None => format!("{body} ON CONFLICT DO NOTHING"),
        };
        if !tail.is_empty() {
            code = format!("{code} {tail}");
        }
    }
    // placeholders, with SQLite's slots: `?N` is slot N, a bare `?` the one
    // after the highest so far
    let mut slots: Vec<usize> = Vec::new();
    let mut highest = 0usize;
    let mut marked = String::with_capacity(code.len() + 16);
    let mut it = code.chars().peekable();
    while let Some(ch) = it.next() {
        if ch != '?' {
            marked.push(ch);
            continue;
        }
        let mut digits = String::new();
        while let Some(d) = it.peek().filter(|d| d.is_ascii_digit()) {
            digits.push(*d);
            it.next();
        }
        let n = match (digits.is_empty(), digits.parse::<usize>()) {
            (true, _) => match highest.checked_add(1) {
                Some(n) => n,
                None => {
                    marked.push('?');
                    continue;
                }
            },
            // (`?0`, or a number too large: not a slot, left for the server to refuse)
            (false, Ok(0)) | (false, Err(_)) => {
                marked.push('?');
                marked.push_str(&digits);
                continue;
            }
            (false, Ok(n)) => n,
        };
        highest = highest.max(n);
        slots.push(n);
        marked.push('\u{4}');
    }
    let mut sql_out = String::with_capacity(marked.len() + 16);
    let order = match kind {
        // positional: one parameter per placeholder
        Kind::Mysql => {
            for ch in marked.chars() {
                sql_out.push(if ch == '\u{4}' { '?' } else { ch });
            }
            Some(slots.iter().map(|n| n - 1).collect())
        }
        // numbered: as written, or renumbered $1.. when slots are skipped
        // (PostgreSQL cannot type a parameter no statement uses)
        _ => {
            let mut used: Vec<usize> = slots.clone();
            used.sort_unstable();
            used.dedup();
            let gaps = used.len() != highest;
            let mut next = slots.iter();
            for ch in marked.chars() {
                match ch {
                    '\u{4}' => {
                        let n = *next.next().expect("one slot per placeholder");
                        let k = if gaps { used.binary_search(&n).expect("used") + 1 } else { n };
                        sql_out.push_str(&format!("${k}"));
                    }
                    c => sql_out.push(c),
                }
            }
            gaps.then(|| used.iter().map(|n| n - 1).collect())
        }
    };
    // the opaque parts back
    let mut out = String::with_capacity(sql_out.len() + sql.len());
    let mut rest = sql_out.as_str();
    while let Some(i) = rest.find('\u{1}') {
        out.push_str(&rest[..i]);
        let j = rest[i..].find('\u{2}').map(|j| i + j).expect("masked");
        let n: usize = rest[i + 1..j].parse().expect("masked");
        out.push_str(&opaque[n]);
        rest = &rest[j + 1..];
    }
    out.push_str(rest);
    Translated { sql: out.trim_end().to_string(), order }
}

/// The statement cut into code (`false`) and what translation leaves alone
/// (`true`): string literals, quoted identifiers and comments.
fn segments(sql: &str) -> Vec<(bool, String)> {
    let mut out: Vec<(bool, String)> = Vec::new();
    let mut code = String::new();
    let mut chars = sql.chars().peekable();
    while let Some(ch) = chars.next() {
        let opaque = match ch {
            // a quoted string or identifier; a doubled quote is part of it
            '\'' | '"' | '`' => {
                let mut t = String::from(ch);
                while let Some(c) = chars.next() {
                    t.push(c);
                    if c == ch {
                        if chars.peek() == Some(&ch) {
                            t.push(chars.next().expect("peeked"));
                        } else {
                            break;
                        }
                    }
                }
                t
            }
            '-' if chars.peek() == Some(&'-') => {
                let mut t = String::from(ch);
                for c in chars.by_ref() {
                    t.push(c);
                    if c == '\n' {
                        break;
                    }
                }
                t
            }
            '/' if chars.peek() == Some(&'*') => {
                let mut t = String::from("/*");
                chars.next();
                while let Some(c) = chars.next() {
                    t.push(c);
                    if c == '*' && chars.peek() == Some(&'/') {
                        t.push(chars.next().expect("peeked"));
                        break;
                    }
                }
                t
            }
            _ => {
                code.push(ch);
                continue;
            }
        };
        out.push((false, std::mem::take(&mut code)));
        out.push((true, opaque));
    }
    out.push((false, code));
    out
}

/// `max(a, b)` (two arguments at the top level) → `GREATEST(a, b)`; the
/// aggregate `max(x)` stays.
fn two_arg_max(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    let mut rest = code;
    while let Some(i) = find_word(rest, "max(") {
        out.push_str(&rest[..i]);
        let args = &rest[i + 4..];
        let (mut depth, mut comma, mut end) = (0i32, false, None);
        for (j, ch) in args.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' if depth == 0 => {
                    end = Some(j);
                    break;
                }
                ')' => depth -= 1,
                ',' if depth == 0 => comma = true,
                _ => {}
            }
        }
        out.push_str(if comma && end.is_some() { "GREATEST(" } else { "max(" });
        rest = args;
    }
    out.push_str(rest);
    out
}

/// The byte offset of `word` in `s` where it does not continue an identifier.
fn find_word(s: &str, word: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(i) = s[from..].find(word) {
        let at = from + i;
        let before = s[..at].chars().last();
        if !before.map(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.').unwrap_or(false) {
            return Some(at);
        }
        from = at + word.len();
    }
    None
}

/// MySQL's upsert: `INSERT ... VALUES (...) ON CONFLICT(..) DO UPDATE SET x = excluded.x`
/// → `INSERT ... VALUES (...) AS excluded ON DUPLICATE KEY UPDATE x =
/// excluded.x` (MySQL 8.0.19's row alias; `VALUES(x)` is deprecated).
fn mysql_upsert(code: &str) -> String {
    let Some(i) = code.find("ON CONFLICT(") else { return code.to_string() };
    let Some(j) = code[i..].find("DO UPDATE SET") else { return code.to_string() };
    format!("{}AS excluded ON DUPLICATE KEY UPDATE{}", &code[..i], &code[i + j + "DO UPDATE SET".len()..])
}

/// Quote whole words (MySQL's reserved words used as column names).
fn quote_words(code: &str, words: &[&str]) -> String {
    let mut out = String::with_capacity(code.len() + 8);
    let mut word = String::new();
    let flush = |word: &mut String, out: &mut String| {
        if words.contains(&word.as_str()) {
            out.push('`');
            out.push_str(word);
            out.push('`');
        } else {
            out.push_str(word);
        }
        word.clear();
    };
    for ch in code.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            word.push(ch);
        } else {
            flush(&mut word, &mut out);
            out.push(ch);
        }
    }
    flush(&mut word, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postgres_dialect() {
        let t = |s: &str| translate(s, Kind::Postgres).sql;
        assert_eq!(t("SELECT a FROM t WHERE b=?1 AND c=?2 OR d=?1"), "SELECT a FROM t WHERE b=$1 AND c=$2 OR d=$1");
        assert_eq!(t("SELECT a FROM t WHERE b=? AND c=?"), "SELECT a FROM t WHERE b=$1 AND c=$2");
        // literals stay as they are
        assert_eq!(t("SELECT '?1' || x FROM t WHERE y LIKE '% LIKE %' AND z LIKE ?1"), "SELECT '?1' || x FROM t WHERE y ILIKE '% LIKE %' AND z ILIKE $1");
        assert_eq!(t("SELECT 'it''s ?' FROM t WHERE a=?1"), "SELECT 'it''s ?' FROM t WHERE a=$1");
        assert_eq!(t("INSERT OR IGNORE INTO s(a, b) VALUES (?1, ?2)"), "INSERT INTO s(a, b) VALUES ($1, $2) ON CONFLICT DO NOTHING");
        assert_eq!(
            t("INSERT INTO n(e, i, l) VALUES (?1, ?2, ?3) ON CONFLICT(e, i) DO UPDATE SET l = max(l, excluded.l)"),
            "INSERT INTO n(e, i, l) VALUES ($1, $2, $3) ON CONFLICT(e, i) DO UPDATE SET l = GREATEST(l, excluded.l)"
        );
        assert_eq!(t("SELECT max(id), max(coalesce(a, b)) FROM t"), "SELECT max(id), max(coalesce(a, b)) FROM t");
        assert_eq!(t("SELECT smax(a, b), x.max(a, b) FROM t"), "SELECT smax(a, b), x.max(a, b) FROM t");
    }

    #[test]
    fn translation_leaves_literals_identifiers_and_comments() {
        let t = |sql: &str| translate(sql, Kind::Mysql);
        // SQLite's slots: a bare ? follows the highest so far
        assert_eq!(t("SELECT ?2, ?").order, Some(vec![1, 2]));
        assert_eq!(t("SELECT ?, ?1, ?").order, Some(vec![0, 0, 1]));
        // no placeholders, words or LIKE in literals, quoted identifiers or comments
        let r = t("SELECT 'a ? key', \"x?\", `y?` -- why? key\nFROM meta /* ? LIKE */ WHERE key = ? AND v LIKE 'it''s ?'");
        assert_eq!(r.sql, "SELECT 'a ? key', \"x?\", `y?` -- why? key\nFROM meta /* ? LIKE */ WHERE `key` = ? AND v COLLATE utf8mb4_0900_as_ci LIKE 'it''s ?'");
        assert_eq!(r.order, Some(vec![0]));
        assert_eq!(translate("SELECT 1 /*/ ? */ + ?1", Kind::Postgres).sql, "SELECT 1 /*/ ? */ + $1");
        // unterminated: the rest is left alone
        assert_eq!(translate("SELECT 'x ?", Kind::Postgres).sql, "SELECT 'x ?");
    }

    #[test]
    fn opaque_parts_and_slots() {
        // no rewriting inside literals, also of RETURNING; constructs that
        // contain a literal or quoted identifier are still rewritten
        assert_eq!(translate("INSERT OR IGNORE INTO t(x) VALUES ('RETURNING home')", Kind::Postgres).sql, "INSERT INTO t(x) VALUES ('RETURNING home') ON CONFLICT DO NOTHING");
        assert_eq!(translate("SELECT max(coalesce(a, ''), b) FROM t", Kind::Postgres).sql, "SELECT GREATEST(coalesce(a, ''), b) FROM t");
        assert_eq!(translate("SELECT max(\"n\" - 1, 0) FROM t", Kind::Mysql).sql, "SELECT GREATEST(\"n\" - 1, 0) FROM t");
        // whitespace around keywords
        assert_eq!(translate("SELECT a FROM t WHERE x NOT\n   LIKE ?1", Kind::Mysql).sql, "SELECT a FROM t WHERE x COLLATE utf8mb4_0900_as_ci NOT LIKE ?");
        assert_eq!(translate("SELECT a\n  FROM t\n WHERE x\tLIKE ?1", Kind::Postgres).sql, "SELECT a FROM t WHERE x ILIKE $1");
        // PostgreSQL: skipped slots are renumbered (and the values picked)
        let r = translate("SELECT ?2, ?", Kind::Postgres);
        assert_eq!((r.sql.as_str(), r.order), ("SELECT $1, $2", Some(vec![1, 2])));
        let r = translate("SELECT ?1, ?2, ?1", Kind::Postgres);
        assert_eq!((r.sql.as_str(), r.order), ("SELECT $1, $2, $1", None));
        assert_eq!(translate("SELECT ?0", Kind::Postgres).sql, "SELECT ?0");
        assert_eq!(translate("SELECT ?99999999999999999999999", Kind::Mysql).sql, "SELECT ?99999999999999999999999");
        assert_eq!(translate("SELECT '\u{1}0\u{2}' , ?1", Kind::Postgres).sql, "SELECT '\u{1}0\u{2}' , ?1");
        assert_eq!(translate("INSERT OR IGNORE INTO t(a) VALUES (?1) -- why\n", Kind::Postgres).sql, "INSERT INTO t(a) VALUES ($1) ON CONFLICT DO NOTHING -- why");
    }

    #[test]
    fn insert_or_ignore_with_returning() {
        assert_eq!(translate("INSERT OR IGNORE INTO t(a) VALUES (?1) RETURNING id", Kind::Postgres).sql, "INSERT INTO t(a) VALUES ($1) ON CONFLICT DO NOTHING RETURNING id");
    }

    #[test]
    fn redaction() {
        assert_eq!(redact_url("postgres://rsp:secret@db.example.net:5432/rsp?sslmode=require"), "postgres://rsp@db.example.net:5432/rsp?sslmode=require");
        assert_eq!(redact_url("postgres://db.example.net/rsp?user=rsp&password=secret&sslmode=require"), "postgres://db.example.net/rsp?user=rsp&password=<hidden>&sslmode=require");
        assert_eq!(redact_url("mysql://root:p%40ss@h/db"), "mysql://root@h/db");
        assert_eq!(redact_url("host=db user=rsp password=secret"), "<database>");
        assert_eq!(redact_url("postgres://rsp:a/b@db/rsp?sslmode=require"), "postgres://rsp@db/rsp?sslmode=require");
        assert_eq!(redact_url("postgres://db/rsp?pass%77ord=x&weird=y#frag"), "postgres://db/rsp?pass%77ord=<hidden>&weird=<hidden>");
        // a password holding ?, # or @, or an @ in an option: nothing shown
        for u in ["postgres://rsp:s3cr?et@db.example.net/rsp", "mysql://rsp:s3cr#et@db.example.net/rsp", "postgres://db:5432/rsp?password=one@two", "postgres://rsp:SECRET@db/rsp?application_name=ops@acme"] {
            let r = redact_url(u);
            assert!(!r.contains("et@") && !r.contains("two") && !r.contains("SECRET") && !r.contains("s3cr"), "{u} -> {r}");
        }
        assert_eq!(redact_url("postgres://db/rsp?é%=1&%7=2"), "postgres://db/rsp?é%=<hidden>&%7=<hidden>");
        assert!(!format!("{:?}", Value::Text("8999 secret".into())).contains("secret"));
        assert!(!format!("{:?}", Value::Blob(b"secret".to_vec())).contains("secret"));
        let o = ServerOptions { password: Some(zeroize::Zeroizing::new("secret".into())), ca_file: None };
        assert!(!format!("{o:?}").contains("secret"));
    }

    #[test]
    fn local_hosts() {
        for h in ["localhost", "LOCALHOST", "127.0.0.1", "127.1.2.3", "::1", "[::1]"] {
            assert!(is_local_host(h), "{h}");
        }
        for h in ["db.example.net", "10.0.0.5", "::ffff:10.0.0.5", "localhost.example.net", ""] {
            assert!(!is_local_host(h), "{h}");
        }
    }

    #[test]
    fn mysql_dialect() {
        let t = |s: &str| translate(s, Kind::Mysql);
        let r = t("SELECT a FROM t WHERE b=?2 AND c=?1 OR d=?2");
        assert_eq!((r.sql.as_str(), r.order), ("SELECT a FROM t WHERE b=? AND c=? OR d=?", Some(vec![1, 0, 1])));
        let r = t("SELECT a FROM t WHERE b=? AND c=?");
        assert_eq!((r.sql.as_str(), r.order), ("SELECT a FROM t WHERE b=? AND c=?", Some(vec![0, 1])));
        assert_eq!(t("INSERT OR IGNORE INTO s(a) VALUES (?1)").sql, "INSERT IGNORE INTO s(a) VALUES (?)");
        assert_eq!(
            t("INSERT INTO meta(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value").sql,
            "INSERT INTO meta(`key`, value) VALUES (?, ?) AS excluded ON DUPLICATE KEY UPDATE value=excluded.value"
        );
        assert_eq!(
            t("INSERT INTO n(e, i, l) VALUES (?1, ?2, ?3) ON CONFLICT(e, i) DO UPDATE SET l = max(l, excluded.l)").sql,
            "INSERT INTO n(e, i, l) VALUES (?, ?, ?) AS excluded ON DUPLICATE KEY UPDATE l = GREATEST(l, excluded.l)"
        );
        assert_eq!(t("SELECT at, function FROM r WHERE x LIKE 'function'").sql, "SELECT at, `function` FROM r WHERE x COLLATE utf8mb4_0900_as_ci LIKE 'function'");
        assert_eq!(t("SELECT a FROM r WHERE coalesce(f, '') NOT LIKE '%s%' AND n LIKE ?1").sql, "SELECT a FROM r WHERE coalesce(f, '') COLLATE utf8mb4_0900_as_ci NOT LIKE '%s%' AND n COLLATE utf8mb4_0900_as_ci LIKE ?");
        assert_eq!(t("DELETE FROM meta WHERE key=?1").sql, "DELETE FROM meta WHERE `key`=?");
        assert_eq!(t("SELECT (at - ?1) / 86400 FROM events").sql, "SELECT (at - ?) DIV 86400 FROM events");
    }
}
