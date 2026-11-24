# rsp-asn1

The SGP.22 (Remote SIM Provisioning) ASN.1 types that an SM-DP+ and a test
eUICC exchange, on a small strict DER codec, and the profile packages
(SAIP) they carry. Part of [freersp](../../README.md).

* `tlv`: a BER-TLV / DER codec. Decoding is strict DER: definite and
  minimally encoded lengths, no truncation; `parse_exact` refuses trailing
  bytes (`parse_one` hands them back). The typed decoders check BOOLEAN,
  INTEGER and BIT STRING values are canonical. Each TLV keeps its exact
  received encoding, and so do the signed parts of messages, because SGP.22
  signatures are verified over the bytes that were received, never over a
  re-encoding.
* `sgp22`: the SGP.22 v2 messages of ES9+ (LPA to SM-DP+) and ES10b (LPA to
  eUICC), hand-written from `RSPDefinitions` (pySim's `rsp.asn`). Signed
  parts keep their original bytes.
* `saip`: Unprotected Profile Packages (UPPs) at the TLV level: the header
  and its ICCID, the profile elements, and a summary of what a UPP would
  write (IMSIs, CDMA IMSIs, applets, other writes to EF.IMSI) for the
  server's checks of an imported UPP.
* `build`: a profile built from a base profile (a TS.48 test profile or a
  SIM vendor's) and one subscriber's values: ICCID, IMSI, Ki and OPc
  (Milenage), MSISDN, ISIM identities, PINs and PUKs, and the 5G SUCI
  calculation information.
* `bcd`: ICCID and EID conversions.

No cryptography and no I/O (those are in [rsp-crypto](../rsp-crypto) and
[rsp-server](../rsp-server)), and no `unsafe` code. Decoding never panics on
malformed input: it returns an error.

Tests: `cargo test -p rsp-asn1`. `tests/pysim_upps.rs` parses the sample
UPPs shipped with pySim when `PYSIM_DIR` names a pySim checkout (it is
skipped otherwise).
