# rsp-crypto

The cryptography of an SGP.22 SM-DP+, byte for byte like pySim (`bsp.py`,
`es8p.py`, `osmo-smdpp.py`). Part of [freersp](../../README.md); the
ASN.1 types are in [rsp-asn1](../rsp-asn1).

* `sig`: ECDSA on NIST P-256 with SHA-256, in SGP.22's raw `r || s` format
  and in DER.
* `cert`: X.509 for the GSMA RSP PKI: the eUICC → EUM → CI chain (with the
  EUM's permitted EID ranges), the server's own chains, key identifiers.
* `ecka`: ephemeral ECDH for the key agreement with the eUICC.
* `kdf`: the BSP session key derivation (SGP.22 §2.6.4.2).
* `bsp`: BSP (formerly SCP03t) segment protection: AES-128-CBC with a
  per-block ICV and AES-CMAC with chaining.
* `bpp`: the Bound Profile Package: InitialiseSecureChannel, ConfigureISDP,
  StoreMetadata, ReplaceSessionKeys (profile protection keys) and the
  protected profile segments.
* `keys`: loading keys and certificates from PEM and DER files.
* `milenage`: OPc from Ki and OP (3GPP TS 35.206).
* `suci`: 5G SUCI home network public keys (3GPP TS 33.501 Annex C:
  profile A, X25519, and profile B, P-256).
* `sgp26`, `x509build`: certificates with the SGP.26 profiles (CI, EUM,
  eUICC, DPauth, DPpb, DP TLS, DSauth, DS TLS) with names, keys and validity
  of your choice, and the small X.509 builder behind them.

The key types (signing keys, session keys, ephemeral ECKA keys) zeroize
their memory when dropped, and so do the buffers of key files read; some
encoded intermediates (e.g. the ReplaceSessionKeys request) are plain
buffers. The RSP PKI and the BSP use NIST P-256 only (no Brainpool).

Tests: `cargo test -p rsp-crypto`. They compare BSP, key derivation and BPP
output with vectors that pySim's own code produced
(`testdata/pysim-vectors.json`, from `scripts/gen-pysim-vectors.py`), and
the SGP.26 profiles with the published SGP.26 certificates (`testdata/sgp26`).
