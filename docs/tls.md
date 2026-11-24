# TLS: nginx or built-in

## nginx + systemd (SM-DP+ host)

* [deploy/nginx-rsp-server.conf](../deploy/nginx-rsp-server.conf): TLS for the
  public name, forwards only `/gsma/rsp2/es9plus/` to `127.0.0.1:8080`. It
  includes a block for the SM-DS name that forwards to the same backend. Any
  certificate works with lpac (it does not verify TLS), e.g. the SGP.26
  `CERT_S_SM_DP_TLS_NIST` for `testsmdpplus1.example.com`.
* [deploy/rsp-server.service](../deploy/rsp-server.service): the hardened unit
  (`DynamicUser`, `ProtectSystem=strict`, `StateDirectory=rsp-server` is the only
  writable path; the DB is created mode 600).
* Built-in TLS instead of nginx: `[es9p] tls = true, tls_cert, tls_key`
  (`serve --tls`). An expired TLS certificate only produces a warning.

## Without nginx (one port 443)

`freersp-server serve` can face the internet itself:

* **One port:** the ES9+ listener also serves the portal when `portal.listen`
  is the same address as `es9p.listen`. Requests for the host name of
  `portal.public_url` go to the portal; all others go to the SM-DP+ (and to
  the SM-DS for its name).
* **Certificates:** each name gets its own certificate by SNI. The portal
  needs one browsers trust, such as Let's Encrypt; the SM-DP+ and the SM-DS
  need ones that LPAs accept (`freersp certs generate`).
* **HSTS:** with its own TLS, the portal sends `Strict-Transport-Security`
  itself (behind nginx, the nginx site does).
* **Reload:** `systemctl reload rsp-server` (SIGHUP) reads every listener's
  certificate files again, without dropping connections. A certificate that
  doesn't load is logged, and the one in use stays.

```toml
smdp_address = "rsp.example.com"
[es9p]
listen = "0.0.0.0:443"
tls = true
tls_cert = "/etc/rsp-server/certs-acme/DPtls/CERT_S_SM_DP_TLS_NIST.pem"
tls_key = "/etc/rsp-server/certs-acme/DPtls/SK_S_SM_DP_TLS_NIST.pem"
[smds]
enabled = true
address = "smds.example.com"
tls_cert = "/etc/rsp-server/certs-acme/DStls/CERT_SM_DS_TLS_NIST.pem"
tls_key = "/etc/rsp-server/certs-acme/DStls/SK_SM_DS_TLS_NIST.pem"
[portal]
enabled = true
listen = "0.0.0.0:443"                    # the same as es9p.listen
public_url = "https://portal.example.com"
tls_cert = "/etc/rsp-server/tls/portal.pem"
tls_key = "/etc/rsp-server/tls/portal.key"
```

* **The unit:** in [deploy/rsp-server.service](../deploy/rsp-server.service),
  replace `CapabilityBoundingSet=` with `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`
  and add `AmbientCapabilities=CAP_NET_BIND_SERVICE`. Nothing else changes:
  the admin API stays on loopback.
* **Let's Encrypt:** the server does not use port 80, so certbot's standalone
  mode works:
  ```sh
  certbot certonly --standalone -d portal.example.com \
      --deploy-hook "install -m 640 -g rsp-tls \$RENEWED_LINEAGE/fullchain.pem /etc/rsp-server/tls/portal.pem; install -m 640 -g rsp-tls \$RENEWED_LINEAGE/privkey.pem /etc/rsp-server/tls/portal.key; systemctl reload rsp-server"
  ```
  The service user is dynamic, so it reads those files through a group
  (`groupadd rsp-tls`): add
  `SupplementaryGroups=rsp-tls` to the unit. Keys passed with
  `LoadCredential=` are copied only when the service starts, so for those,
  restart instead of reloading.
