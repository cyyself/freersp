# Certificates

## Certificates with your own names (SGP.26 profiles)

`freersp certs generate` makes certificates with the SGP.26 profiles. Each
has the extensions, criticality and extension order of the SGP.26 certificate
of its kind; CI, EUM, eUICC, DPauth, DPpb and DP TLS are checked byte for
byte against the SGP.26 files in `testdata/sgp26/` (DSauth and DS TLS follow
SGP.26's profiles, without a reference file there).
Only the names, OIDs, hosts, keys, serials and validity are yours. Signed with
the **SGP.26 test CI**, they are accepted by every SGP.26 test eUICC. The CI's
private key `SK_CI_ECDSA_NIST.pem` is part of the SGP.26 package from GSMA:

```sh
freersp certs generate --out /etc/rsp-server/certs-acme \
    --ci-cert CERT_CI_ECDSA_NIST.der --ci-key SK_CI_ECDSA_NIST.pem \
    --org 'ACME Inc' --smdp-cn 'ACME SM-DP+' --smdp-host smdp.acme.example \
    --smds-cn 'ACME SM-DS' --smds-host smds.acme.example
```

* **Output:** DPauth, DPpb, DP TLS, DSauth and DS TLS, under the SGP.26 file
  names in the osmo-smdpp layout (`CertificateIssuer/`, `DPauth/`, `DPpb/`,
  `DPtls/`, `DSauth/`, `DStls/`). `freersp.toml` in the output directory has
  the `[pki]` entries and the TLS settings for them.
* **Safety:** existing files are never overwritten, and keys are written mode 600.
  New directories are mode 700. An output directory that is a symbolic link, or that
  contains one where files go, is refused, and so are world-writable
  directories.
  Imported CI and EUM certificates must be valid now, and an EUM must name the
  given CI as its issuer.
* **Options:**
  * `--smdp-oid` and `--smds-oid` set the SM-DP+ and SM-DS OIDs (default
    SGP.26's test OIDs 2.999.10 and 2.999.15).
  * `--smdp` or `--smds` alone limits the output to that set.
  * Without `--smdp-host` or `--smds-host` there is no TLS certificate.
    lpac does not check TLS; phones' LPAs check that it chains to the CI.
  * As SGP.22 requires, a TLS certificate has at least one host name, and its
    CN is one of them. IP addresses can be added next to a host name.
* **Without `--ci-cert`:** a new CI is made, set with `--ci-cn`, `--ci-org`,
  `--ci-ou` and `--ci-country`. Its key goes to `CI-key/`, which the server
  does not need. Only eUICCs that trust that CI accept its certificates.
* **EUM and eUICC:** `--eum` (`--eum-org`, `--iin`, 8 digits starting with
  89) and `--euicc EID` make an EUM and eUICC certificates. `--euicc` needs
  an EUM: `--eum`, or `--eum-cert` and `--eum-key` for an existing one.
* **Which sets:** with any of `--smdp`, `--smds`, `--eum` or `--euicc`, only
  those sets are made; without them, the SM-DP+ and SM-DS sets. Options for a
  set that is not made are refused rather than ignored. `freersp.toml` is
  written only with SM-DP+ or SM-DS certificates.
* **CRL distribution points:** copied from the CI certificate, as SGP.26
  does; `--crl-url` replaces them. A new CI gets SGP.26's test URLs unless
  `--crl-url` is given; no CRL is published there.
* **Limitations:** NIST P-256 only.
  * As in SGP.26, the EUM's name constraint is the GSMA one (organisation plus
    the EID's IIN prefix), which SGP.22 checks. `openssl verify` rejects the
    eUICC certificates with "permitted subtree violation", as it rejects
    SGP.26's own.
* **Checking:** `freersp certs show FILE... [--issuer CI.der]` describes
  certificates and checks their signatures.
