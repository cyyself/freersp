//! The portal without e-mail (`portal.mail = false`, the default): accounts
//! are active at sign-up, there is no password reset or address
//! confirmation, invitation links go to whoever invites, platform
//! administrators set passwords, and nothing is ever queued for sending.

mod common;

use common::*;
use rsp_server::config::Registration;
use serde_json::json;

fn no_mail(tag: &str, reg: Registration) -> Harness {
    Harness::with(tag, Options { portal: Some(reg), no_mail: true, ..Default::default() })
}

fn outbox(h: &Harness) -> i64 {
    h.db.with(|c| Ok(c.query_row("SELECT count(*) FROM outbox", [], |r| r.get(0))?)).unwrap()
}

async fn platform_admin(h: &Harness) -> Http {
    let hash = rsp_server::web::hash_password("platform admin pass", 1000);
    h.db.tx(|tx| -> anyhow::Result<_> { rsp_server::accounts::create_user(tx, "root@example.com", Some("Root"), Some(&hash), "active", true) }).unwrap();
    let mut p = h.portal_client();
    assert_eq!(p.post("/portal/auth/login", json!({"email": "root@example.com", "password": "platform admin pass"})).await.status, 200);
    p
}

#[test]
fn mail_is_off_by_default() {
    let cfg = rsp_server::Config::default();
    assert!(!cfg.portal.mail);
}

#[tokio::test]
async fn sign_up_and_password_reset_without_mail() {
    let h = no_mail("nomail-signup", Registration::Approval);
    let mut c = h.portal_client();
    assert_eq!(c.get("/portal/config").await.body["mail"], json!(false));

    // the account works at once; the organisation awaits approval
    let reg = json!({"email": "carol@example.com", "password": "correct horse battery", "name": "Carol", "organization": "Carol Labs"});
    let r = c.post("/portal/auth/register", reg.clone()).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    assert!(r.body["message"].as_str().unwrap().contains("sign in now"));
    let r = c.post("/portal/auth/login", json!({"email": "carol@example.com", "password": "correct horse battery"})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    let me = c.get("/portal/auth/me").await;
    assert_eq!(me.body["organisations"][0]["status"], json!("pending"));
    // the same address again: the same answer, nothing changes
    let mut other = h.portal_client();
    let r = other.post("/portal/auth/register", json!({"email": "carol@example.com", "password": "another passphrase", "name": "Eve", "organization": "Eve Labs"})).await;
    assert_eq!(r.status, 200);
    assert_eq!(other.post("/portal/auth/login", json!({"email": "carol@example.com", "password": "another passphrase"})).await.status, 401);

    // no address confirmation, no password reset
    for (path, body) in [
        ("/portal/auth/forgot", json!({"email": "carol@example.com"})),
        ("/portal/auth/reset", json!({"token": "x", "password": "correct horse battery"})),
        ("/portal/auth/verify", json!({"token": "x"})),
        ("/portal/auth/resend", json!({"email": "carol@example.com"})),
    ] {
        let r = other.post(path, body).await;
        assert_eq!(r.status, 404, "{path}: {:?}", r.body);
        assert!(r.body["error"].as_str().unwrap().contains("sends no e-mail"), "{path}");
    }
    assert_eq!(outbox(&h), 0, "nothing is ever queued");
}

#[tokio::test]
async fn invitations_and_passwords_without_mail() {
    let h = no_mail("nomail-invite", Registration::Approval);
    let (mut alice, slug) = h.tenant_owner("alice@example.com", "Org A").await;

    // the invitation link goes to whoever invites
    let r = alice.post(&format!("/portal/api/t/{slug}/org/invitations"), json!({"email": "bob@example.com", "role": "operator"})).await;
    assert_eq!(r.status, 201, "{:?}", r.body);
    let link = r.body["link"].as_str().unwrap().to_string();
    assert!(link.starts_with("https://portal.example.com/#/invite/"), "{link}");
    let token = link.rsplit('/').next().unwrap().to_string();
    let mut bob = h.portal_client();
    let r = bob.post("/portal/auth/accept-invite", json!({"token": token, "name": "Bob", "password": "bobs good passphrase"})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    assert_eq!(r.body["logged_in"], json!(true));
    assert_eq!(bob.get("/portal/auth/me").await.body["organisations"][0]["slug"], json!(slug));

    // a platform administrator sets a forgotten password: the user's sessions end
    let mut root = platform_admin(&h).await;
    let users = root.get("/portal/api/platform/users").await;
    let bob_id = users.body["users"].as_array().unwrap().iter().find(|u| u["email"] == "bob@example.com").unwrap()["id"].as_i64().unwrap();
    let r = root.patch(&format!("/portal/api/platform/users/{bob_id}"), json!({"password": "short"})).await;
    assert_eq!(r.status, 400, "{:?}", r.body);
    let r = root.patch(&format!("/portal/api/platform/users/{bob_id}"), json!({"password": "a brand new passphrase"})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    assert_eq!(bob.get("/portal/auth/me").await.status, 401, "the old session ended");
    let mut bob2 = h.portal_client();
    assert_eq!(bob2.post("/portal/auth/login", json!({"email": "bob@example.com", "password": "a brand new passphrase"})).await.status, 200);
    // only platform administrators set passwords
    let alice_users = alice.patch(&format!("/portal/api/platform/users/{bob_id}"), json!({"password": "alice chose this one"})).await;
    assert_eq!(alice_users.status, 403);

    // a new tenant's owner: the link comes back too; status changes mail nobody
    let r = root.post("/portal/api/platform/tenants", json!({"name": "Lab B", "owner_email": "boss@example.com"})).await;
    assert_eq!(r.status, 201, "{:?}", r.body);
    assert!(r.body["invitation_link"].as_str().unwrap().contains("/#/invite/"));
    let r = root.patch(&format!("/portal/api/platform/tenants/{}", r.body["tenant"]["slug"].as_str().unwrap()), json!({"status": "suspended"})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    assert_eq!(outbox(&h), 0, "nothing is ever queued");
}

#[tokio::test]
async fn with_mail_the_links_stay_in_the_mail() {
    let h = Harness::with("mail-on", Options { portal: Some(Registration::Approval), ..Default::default() });
    let (mut alice, slug) = h.tenant_owner("alice@example.com", "Org A").await;
    let r = alice.post(&format!("/portal/api/t/{slug}/org/invitations"), json!({"email": "bob@example.com", "role": "operator"})).await;
    assert_eq!(r.status, 201);
    assert!(r.body["link"].is_null(), "the inviter does not get the invitee's link");
    assert_eq!(outbox(&h), 1);
}

#[test]
fn configurations_that_need_mail_are_refused() {
    let h = no_mail("nomail-config", Registration::Approval);
    let mut cfg = (*h.cfg).clone();
    cfg.portal.registration = Registration::Open;
    let e = cfg.validate().unwrap_err().to_string();
    assert!(e.contains("portal.mail = true"), "{e}");
    let mut cfg = (*h.cfg).clone();
    cfg.portal.mail_command = vec!["/usr/bin/msmtp".into(), "-t".into()];
    let e = cfg.validate().unwrap_err().to_string();
    assert!(e.contains("e-mail is off"), "{e}");
    cfg.portal.mail = true;
    cfg.validate().unwrap();
}

/// HSTS: sent by the portal when it terminates TLS itself; behind a proxy,
/// the proxy sends it.
#[tokio::test]
async fn hsts_with_the_portals_own_tls() {
    let h = no_mail("hsts", Registration::Approval);
    let mut c = h.portal_client();
    let r = c.get("/portal/config").await;
    assert!(r.headers.get("strict-transport-security").is_none());
    let mut cfg = (*h.cfg).clone();
    cfg.portal.tls_cert = Some("portal.pem".into());
    cfg.portal.tls_key = Some("portal.key".into());
    let app = std::sync::Arc::new(rsp_server::admin::AdminState { cfg: std::sync::Arc::new(cfg), db: h.db.clone(), pki: h.state.pki.clone(), token: String::new(), started_at: 0, imports: Default::default() });
    let mut tls = Http::new(&rsp_server::portal::router(rsp_server::portal::PortalState::new(app)));
    let r = tls.get("/portal/config").await;
    assert_eq!(r.headers.get("strict-transport-security").map(|v| v.to_str().unwrap()), Some("max-age=31536000"));
}

/// An invitation for an address that already has an account goes to that
/// account only when it is signed in: without e-mail anyone may have
/// registered the address, so the link alone does not say whose it is.
#[tokio::test]
async fn invitations_for_existing_accounts_need_that_account() {
    let h = no_mail("nomail-squat", Registration::Approval);
    let (mut owner, slug) = h.tenant_owner("owner@example.com", "Org A").await;
    // someone registers carol's address first (active at once without e-mail)
    let mut squatter = h.portal_client();
    let r = squatter.post("/portal/auth/register", json!({"email": "carol@example.com", "password": "squatter passphrase", "name": "Not Carol", "organization": "Squat"})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    let r = owner.post(&format!("/portal/api/t/{slug}/org/invitations"), json!({"email": "carol@example.com", "role": "operator"})).await;
    assert_eq!(r.status, 201, "{:?}", r.body);
    let token = r.body["link"].as_str().unwrap().rsplit('/').next().unwrap().to_string();
    let info = h.portal_client().post("/portal/auth/invite", json!({"token": token})).await;
    assert_eq!(info.body["account_exists"], json!(true));
    // whoever holds the link cannot hand the membership to that account
    let mut carol = h.portal_client();
    let r = carol.post("/portal/auth/accept-invite", json!({"token": token})).await;
    assert_eq!(r.status, 400, "{:?}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("sign in to it to accept"), "{:?}", r.body);
    let members = owner.get(&format!("/portal/api/t/{slug}/org/members")).await;
    assert!(!members.body.to_string().contains("carol@example.com"), "{:?}", members.body);
    // signed in as another account: refused too
    let r = owner.post("/portal/auth/accept-invite", json!({"token": token})).await;
    assert_eq!(r.status, 400, "{:?}", r.body);
    // the account itself, signed in, accepts (the invitation is still valid)
    assert_eq!(squatter.post("/portal/auth/login", json!({"email": "carol@example.com", "password": "squatter passphrase"})).await.status, 200);
    let r = squatter.post("/portal/auth/accept-invite", json!({"token": token})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    let members = owner.get(&format!("/portal/api/t/{slug}/org/members")).await;
    assert!(members.body.to_string().contains("carol@example.com"), "{:?}", members.body);
}

/// An account still waiting for its e-mail confirmation (from when e-mail was
/// on) cannot be taken over with an invitation link once e-mail is off.
#[tokio::test]
async fn unconfirmed_accounts_are_not_claimed_without_mail() {
    let h = no_mail("nomail-unverified", Registration::Approval);
    let (mut owner, slug) = h.tenant_owner("owner@example.com", "Org A").await;
    let hash = rsp_server::web::hash_password("someone else's pass", 1000);
    h.db.tx(|tx| -> anyhow::Result<_> { rsp_server::accounts::create_user(tx, "dave@example.com", Some("Dave?"), Some(&hash), "unverified", false) }).unwrap();
    let r = owner.post(&format!("/portal/api/t/{slug}/org/invitations"), json!({"email": "dave@example.com", "role": "viewer"})).await;
    let token = r.body["link"].as_str().unwrap().rsplit('/').next().unwrap().to_string();
    let r = h.portal_client().post("/portal/auth/accept-invite", json!({"token": token, "name": "Dave", "password": "the inviter's choice"})).await;
    assert_eq!(r.status, 400, "{:?}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("waiting for its e-mail confirmation"), "{:?}", r.body);
    let mut dave = h.portal_client();
    assert_eq!(dave.post("/portal/auth/login", json!({"email": "dave@example.com", "password": "the inviter's choice"})).await.status, 401);
    // a platform administrator vouches for it by setting its password: it can sign in
    let mut root = platform_admin(&h).await;
    let users = root.get("/portal/api/platform/users").await;
    let id = users.body["users"].as_array().unwrap().iter().find(|u| u["email"] == "dave@example.com").unwrap()["id"].as_i64().unwrap();
    assert_eq!(root.patch(&format!("/portal/api/platform/users/{id}"), json!({"password": "dave's new passphrase"})).await.status, 200);
    let r = dave.post("/portal/auth/login", json!({"email": "dave@example.com", "password": "dave's new passphrase"})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
}
