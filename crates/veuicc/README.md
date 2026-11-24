# veuicc

A virtual SGP.22 eUICC (its ISD-R) for testing an SM-DP+ without a card:
it checks the server's signatures and certificate chain, does the key
agreement and decrypts and installs Bound Profile Packages for real. It is
how [freersp](../../README.md) tests downloads, notifications and SM-DS
discovery. Test tooling only: the shipped programs do not include it
(`freersp-server` and `freersp` have it as a dev-dependency).

* `pki`: a private RSP test PKI (CI, EUM, DPauth, DPpb, DP TLS, DSauth),
  and eUICC certificates with EIDs within the EUM's range.
* `card::Card`: the ES10 functions of the ISD-R (eUICC info, challenge,
  AuthenticateServer, PrepareDownload, BPP loading, profile list and
  operations, notification list and removal, cancel session) with real
  cryptography, and its state in a directory.
* `apdu`: STORE DATA / GET RESPONSE framing, and lpac's `stdio` APDU driver
  protocol.
* `lpa::Lpa`: a small in-process LPA for the cargo tests: downloads with an
  activation code, SM-DS discovery, notifications.

The `veuicc` program:

```sh
veuicc pki init --out pki                  # a test PKI (CI, EUM, DPauth, DPpb, DP TLS, DSauth)
veuicc card new --pki pki --card card1     # a virtual card with an EID from the EUM's range
veuicc lpac --card card1 -- profile download -a 'LPA:1$smdp.example.com$<matching id>'
veuicc card show card1                     # profiles and pending notifications
veuicc synth-upp --iccid 8999... --out p.der   # a synthetic test UPP
veuicc sample-base --out base.der          # a base profile for templates (tests only)
```

The server is then configured with `pki/` (its CI, DPauth and DPpb); `pki
init --tls-name` sets the TLS certificate's names.

`veuicc lpac` runs a real lpac whose APDU driver (`LPAC_APDU=stdio`) talks
to the virtual card. With `--abort-on TAG` it stops lpac when that ES10
command reaches the card, and with `--fail-install REASON` the next
installation fails, for testing interrupted downloads. `scripts/e2e.sh`
drives the server this way.

Not a real eUICC: profiles are stored, not run (no Java Card runtime, no
file system), and its keys are plain files. Never use it, or its PKI,
outside tests.
