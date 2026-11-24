//! Database servers (PostgreSQL, MySQL: `RSP_TEST_DB_URL`): several
//! servers on one database, and `db copy` from SQLite.  Without
//! `RSP_TEST_DB_URL` these tests have nothing to do (the rest of the suite
//! runs on the database it names, or on SQLite).

mod common;

use common::*;
use rsp_server::config::Registration;
use rsp_server::db::Db;
use rsp_server::inventory::OrderKind;
use rsp_server::store::Keyring;
use rsp_server::tenancy::{self, Scope};
use std::collections::HashSet;
use std::sync::Arc;
use veuicc::lpa::{DownloadOutcome, Lpa};

/// Read, then write: without the database-wide lock, two servers lose updates.
#[test]
fn the_database_lock_holds_across_servers() {
    let Some(_) = test_db_url() else { return };
    let h = Harness::new("db-lock");
    let url = h.cfg.db_url.clone().unwrap();
    let servers: Vec<Arc<Db>> = (0..2).map(|_| Arc::new(Db::connect(&url, &Default::default(), Keyring::plain()).unwrap())).collect();
    let mut threads = Vec::new();
    for (i, db) in servers.iter().cycle().take(8).enumerate() {
        let db = db.clone();
        threads.push(std::thread::spawn(move || {
            for n in 0..25 {
                let bump = |c: &rsp_server::sql::Connection| -> anyhow::Result<()> {
                    let v: i64 = rsp_server::db::get_meta(c, "counter")?.and_then(|v| v.parse().ok()).unwrap_or(0);
                    rsp_server::db::set_meta(c, "counter", &(v + 1).to_string())?;
                    Ok(())
                };
                // in transactions and outside them alike
                match (i + n) % 2 {
                    0 => db.tx(bump).unwrap(),
                    _ => db.with(bump).unwrap(),
                }
            }
        }));
    }
    for t in threads {
        t.join().unwrap();
    }
    let v = h.db.with(|c| rsp_server::db::get_meta(c, "counter")).unwrap();
    assert_eq!(v.as_deref(), Some("200"));
}

/// Behind a load balancer: each request to the next server.
struct Balanced {
    servers: Vec<RouterTransport>,
    next: usize,
}

impl veuicc::lpa::Es9Transport for Balanced {
    async fn call(&mut self, address: &str, function: &str, body: serde_json::Value) -> anyhow::Result<veuicc::lpa::EsResponse> {
        self.next += 1;
        let n = self.servers.len();
        self.servers[self.next % n].call(address, function, body).await
    }
}

async fn download(servers: [axum::Router; 2], start: usize, mut card: veuicc::Card, ac: String) -> (Result<DownloadOutcome, String>, veuicc::Card) {
    let t = Balanced { servers: servers.into_iter().map(|router| RouterTransport { router, peer: "192.0.2.10:40000".parse().unwrap() }).collect(), next: start };
    let r = Lpa::new(&mut card, t).download(&ac, None, None).await.map_err(|e| format!("{e:#}"));
    (r, card)
}

/// Two servers serve one pool order to eight cards at once, each request of
/// a download to the other server: each of the six profiles goes to exactly
/// one card.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_servers_serve_one_pool() {
    let Some(_) = test_db_url() else { return };
    let h = Harness::new("db-pool");
    let iccids = h.import(6, 1);
    let o = h.order(OrderKind::Pool, &iccids);
    let other = h.second_server();
    let ac = h.ac(&o);
    let r = || [h.router.clone(), other.clone()];
    let (a, b, c, d, e, f, g, i) = tokio::join!(
        download(r(), 0, h.card(0), ac.clone()),
        download(r(), 1, h.card(1), ac.clone()),
        download(r(), 0, h.card(2), ac.clone()),
        download(r(), 1, h.card(3), ac.clone()),
        download(r(), 0, h.card(4), ac.clone()),
        download(r(), 1, h.card(5), ac.clone()),
        download(r(), 0, h.card(6), ac.clone()),
        download(r(), 1, h.card(7), ac.clone()),
    );
    let mut installed = HashSet::new();
    let mut refused = 0;
    for (out, _card) in [a, b, c, d, e, f, g, i] {
        match out {
            Ok(DownloadOutcome::Installed { iccid, .. }) => assert!(installed.insert(iccid.clone()), "{iccid} installed twice"),
            Ok(other) => panic!("{other:?}"),
            Err(_) => refused += 1,
        }
    }
    assert_eq!((installed.len(), refused), (6, 2));
    assert_eq!(installed, iccids.iter().cloned().collect::<HashSet<_>>());
    // each profile bound to one eUICC, as delivered
    let eids: HashSet<String> = iccids.iter().map(|i| h.profile(i).eid.unwrap()).collect();
    assert_eq!(eids.len(), 6);
}

/// Work that runs on one server at a time (the mailer) takes a lease.
#[test]
fn one_lease_holder() {
    let h = Harness::new("db-lease");
    let take = |who: &str, s: i64| h.db.with(|c| rsp_server::db::take_lease(c, "mailer", who, s)).unwrap();
    assert!(take("a", 60));
    assert!(!take("b", 60));
    // renewed by its holder; taken over once it has run out
    assert!(take("a", 60));
    assert!(take("a", -1));
    assert!(take("b", 60));
    assert!(!take("a", 60));
}

/// `db copy`: a SQLite database (encrypted UPPs, a portal tenant, history)
/// into a fresh server database; the UPPs open with the same master key.
#[tokio::test]
async fn copy_from_sqlite() {
    let Some(server) = test_db_url() else { return };
    let h = Harness::with("db-copy", Options { sqlite: true, portal: Some(Registration::Approval), ..Default::default() });
    let iccids = h.import(3, 1);
    let o = h.order(OrderKind::Pool, &iccids);
    let mut card = h.card(1);
    h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    let t = h.db.tx(|c| tenancy::create_tenant(c, &tenancy::NewTenant { slug: "acme".into(), name: "Acme".into(), status: "active".into(), ..Default::default() }, "test")).unwrap();
    let upp = rsp_asn1::saip::synthetic_upp("8900101000000000999", "t", 1, 10);
    rsp_server::inventory::import_profile(&h.db, &rsp_server::inventory::ImportCtx::operator(t.id, "test"), &upp, &Default::default(), None).unwrap();
    // SQLite compares e-mail addresses without case: one stored in mixed case
    // (as an older version might have) is found on the server too
    h.db.with(|c| {
        c.execute("INSERT INTO users(email, status, created_at) VALUES ('Alice@Example.COM', 'active', 1)", [])?;
        Ok(())
    })
    .unwrap();
    // a server database is not a source
    let (url0, name0) = make_database(&server);
    let other = Db::connect(&with_database(&url0, &name0), &Default::default(), h.cfg.keyring().unwrap()).unwrap();
    assert!(rsp_server::dbcopy::copy_all(&other, &other, |_, _| {}).unwrap_err().to_string().contains("SQLite"));
    // a target with data is refused, the tables named, and left as it was
    other.with(|c| Ok(c.execute("INSERT INTO outbox(to_addr, subject, body, created_at) VALUES ('a@example.com', 's', 'b', 1)", [])?)).unwrap();
    let e = rsp_server::dbcopy::copy_all(&h.db, &other, |_, _| {}).unwrap_err().to_string();
    assert!(e.contains("not empty") && e.contains("outbox (1)"), "{e}");
    assert_eq!(other.with(|c| Ok(c.query_row("SELECT count(*) FROM tenants", [], |r| r.get::<_, i64>(0))?)).unwrap(), 1);
    drop(other);
    drop_database(&url0, &name0);

    let (url, name) = make_database(&server);
    let target = Db::connect(&with_database(&url, &name), &Default::default(), h.cfg.keyring().unwrap()).unwrap();
    let counts = rsp_server::dbcopy::copy_all(&h.db, &target, |_, _| {}).unwrap();
    let n = |t: &str| counts.iter().find(|(name, _)| name == t).map(|(_, n)| *n).unwrap();
    assert_eq!((n("tenants"), n("profiles"), n("orders"), n("sessions")), (2, 4, 1, 1));
    assert!(n("notifications") >= 1 && n("events") > 0);
    // the same profiles, their UPPs opened with the same master key
    let ids: Vec<i64> = h.db.with(|c| {
        let mut st = c.prepare("SELECT id FROM profiles ORDER BY id")?;
        let rows = st.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<rsp_server::sql::Result<Vec<i64>>>()?)
    })
    .unwrap();
    for id in ids {
        let a = h.db.with(|c| h.db.keys.read_upp(c, id)).unwrap();
        let b = target.with(|c| target.keys.read_upp(c, id)).unwrap();
        assert_eq!(*a, *b);
    }
    assert_eq!(target.with(|c| rsp_server::db::get_profile_by_iccid(c, Scope::All, &iccids[0])).unwrap().unwrap().state, "installed");
    assert!(target.with(|c| rsp_server::accounts::get_user_by_email(c, "alice@example.com")).unwrap().is_some());
    // new rows get new ids
    let t2 = target.tx(|c| tenancy::create_tenant(c, &tenancy::NewTenant { slug: "later".into(), name: "Later".into(), status: "active".into(), ..Default::default() }, "test")).unwrap();
    assert!(t2.id > t.id);
    // a database that is not empty is not copied into
    let e = rsp_server::dbcopy::copy_all(&h.db, &target, |_, _| {}).unwrap_err();
    assert!(e.to_string().contains("not empty"), "{e}");
    drop(target);
    drop_database(&url, &name);
}

/// A batch whose second statement fails reports it (MySQL's client reports
/// only the first statement's error unless every result is read).
#[test]
fn a_failing_statement_in_a_batch_is_an_error() {
    let h = Harness::new("db-batch");
    let e = h.db.with(|c| Ok(c.execute_batch("CREATE TABLE batch_a(x INTEGER); CREATE TABLE batch_a(x INTEGER)")?)).unwrap_err();
    assert!(e.to_string().to_ascii_lowercase().contains("batch_a"), "{e}");
}

#[test]
fn test_database_urls() {
    assert_eq!(with_database("postgres://u:p/w@h:5432/postgres?sslmode=disable&dbname=x", "t1"), "postgres://u:p/w@h:5432/t1?sslmode=disable");
    assert_eq!(with_database("mysql://root:pw@127.0.0.1:3306/mysql", "t1"), "mysql://root:pw@127.0.0.1:3306/t1");
    assert_eq!(with_database("postgres://h/db", "t1"), "postgres://h/t1");
}

/// The CLI opens only a database that has freersp's schema; the schema is
/// made only in an empty database.
#[test]
fn only_existing_or_empty_databases() {
    let Some(server) = test_db_url() else { return };
    let (url, name) = make_database(&server);
    let mut cfg = rsp_server::Config { db_url: Some(with_database(&url, &name)), ..Default::default() };
    let e = Db::open_existing(&cfg).err().expect("no schema yet").to_string();
    assert!(e.contains("no freersp schema"), "{e}");
    // someone else's table: not a database to make the schema in
    let c = rsp_server::sql::Connection::connect(cfg.db_url.as_ref().unwrap(), &Default::default()).unwrap();
    c.execute_batch("CREATE TABLE other_app(x INTEGER)").unwrap();
    let e = Db::from_config(&cfg).err().expect("not empty").to_string();
    assert!(format!("{e:#}").contains("no freersp schema") || e.contains("table(s)"), "{e}");
    c.execute_batch("DROP TABLE other_app").unwrap();
    drop(c);
    let db = Db::from_config(&cfg).unwrap();
    assert_eq!(db.migrated, (0, rsp_server::db::SERVER_SCHEMA_VERSION));
    drop(db);
    let db = Db::open_existing(&cfg).unwrap();
    assert_eq!(db.migrated, (rsp_server::db::SERVER_SCHEMA_VERSION, rsp_server::db::SERVER_SCHEMA_VERSION));
    drop(db);
    // a database made at version 15 is brought up to date: the columns of
    // version 16 added (one already there, as after a MySQL step that
    // stopped part way)
    let c = rsp_server::sql::Connection::connect(cfg.db_url.as_ref().unwrap(), &Default::default()).unwrap();
    c.execute_batch("ALTER TABLE es9p_requests DROP COLUMN user_agent").unwrap();
    c.execute("UPDATE meta SET value = '15' WHERE key = 'schema_version'", []).unwrap();
    drop(c);
    let db = Db::open_existing(&cfg).unwrap();
    assert_eq!(db.migrated, (15, rsp_server::db::SERVER_SCHEMA_VERSION));
    db.with(|c| {
        c.execute("INSERT INTO es9p_requests(at, function, result, user_agent) VALUES (1, 'initiateAuthentication', 'ok', 'lpa/1')", [])?;
        assert_eq!(c.query_row("SELECT count(*) FROM sessions WHERE user_agent IS NOT NULL", [], |r| r.get::<_, i64>(0))?, 0);
        Ok(())
    })
    .unwrap();
    drop(db);
    // older than the first server schema: refused
    let c = rsp_server::sql::Connection::connect(cfg.db_url.as_ref().unwrap(), &Default::default()).unwrap();
    c.execute("UPDATE meta SET value = '14' WHERE key = 'schema_version'", []).unwrap();
    drop(c);
    let e = Db::open_existing(&cfg).err().expect("too old").to_string();
    assert!(format!("{e:#}").contains("version 14"), "{e}");
    cfg.db_url = None;
    drop_database(&url, &name);
}

/// Transaction guards nest: both run while the inner one lives, the outer
/// alone once it is dropped, none after both.
#[test]
fn transaction_guards_nest() {
    use std::cell::RefCell;
    use std::rc::Rc;
    let h = Harness::new("db-guards");
    let runs: Rc<RefCell<Vec<&'static str>>> = Rc::default();
    let tx = || h.db.tx(|_| -> anyhow::Result<()> { Ok(()) }).unwrap();
    {
        let r = runs.clone();
        let _outer = rsp_server::db::TxGuard::set(move |_| {
            r.borrow_mut().push("outer");
            Ok(())
        });
        {
            let r = runs.clone();
            let _inner = rsp_server::db::TxGuard::set(move |_| {
                r.borrow_mut().push("inner");
                Ok(())
            });
            tx();
            assert_eq!(*runs.borrow(), ["outer", "inner"]);
        }
        tx();
        assert_eq!(*runs.borrow(), ["outer", "inner", "outer"]);
    }
    tx();
    assert_eq!(runs.borrow().len(), 3);
}
