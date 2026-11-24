#!/usr/bin/env python3
"""Generate reference test vectors with pySim's own SM-DP+ code.

The Rust implementation must reproduce these byte for byte (see
crates/rsp-crypto/tests/pysim_vectors.rs).  Everything random in pySim is
fixed here: ephemeral keys are derived from constant scalars and ECDSA uses
RFC 6979 deterministic nonces (cryptography >= 44), which is also what the
Rust `p256` crate does, so even the signatures must match.

Usage:
    python3 -I scripts/gen-pysim-vectors.py <path-to-pysim-checkout> > testdata/pysim-vectors.json

Requires: cryptography (>= 44), asn1tools, pycryptodomex, pyosmocom.
"""

import json
import sys
from types import SimpleNamespace

if len(sys.argv) != 2:
    sys.exit(__doc__)
sys.path.insert(0, sys.argv[1])

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402
from osmocom.utils import h2b, b2h, swap_nibbles  # noqa: E402

import pySim.esim.rsp as rsp  # noqa: E402
from pySim.esim import bsp  # noqa: E402
from pySim.esim import es8p  # noqa: E402
from pySim.esim.x509_cert import CertAndPrivkey, ecdsa_dss_to_tr03111  # noqa: E402


def det_sign(self, plaintext: bytes) -> bytes:
    sig = self.priv_key.sign(plaintext, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    return ecdsa_dss_to_tr03111(sig)


CertAndPrivkey.ecdsa_sign = det_sign

CURVE = ec.SECP256R1()


def key(scalar: int):
    return ec.derive_private_key(scalar, CURVE)


def point(k) -> bytes:
    return k.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def tlv(tag: bytes, val: bytes) -> bytes:
    from osmocom.tlv import bertlv_encode_len
    return tag + bertlv_encode_len(len(val)) + val


def synthetic_upp(iccid: str, sizes) -> bytes:
    """A header PE followed by opaque PEs of the given sizes and an end PE."""
    bcd = h2b(iccid + 'f' * (20 - len(iccid)))  # SAIP header: plain BCD (pySim personalization: h2b(rpad(iccid, 20)))
    hdr = tlv(b'\xa0', tlv(b'\x80', b'\x02') + tlv(b'\x81', b'\x03') + tlv(b'\x82', b'vector test')
              + tlv(b'\x83', bcd) + tlv(b'\xa5', tlv(b'\x81', b'')) + tlv(b'\xa6', b''))
    out = hdr
    for i, n in enumerate(sizes):
        body = bytes(((i * 31 + j * 7) % 251) for j in range(n))
        out += tlv(b'\xa1', tlv(b'\x04', body))
    out += tlv(b'\xaa', tlv(b'\xa0', tlv(b'\x80', b'\x00')))
    return out


dp_pb = CertAndPrivkey()
dp_pb.priv_key = key(0x1D1D1D1D_2E2E2E2E_3F3F3F3F_40404040_51515151_62626262_73737373_84848484)
dp_auth = CertAndPrivkey()
dp_auth.priv_key = key(0x0A0B0C0D_0E0F1011_12131415_16171819_1A1B1C1D_1E1F2021_22232425_26272829)
smdp_ot = key(0x1111111122222222333333334444444455555555666666667777777788888888)
euicc_ot = key(0x99999999AAAAAAAABBBBBBBBCCCCCCCCDDDDDDDDEEEEEEEE0000000011111111)

transaction_id = 'A1B2C3D4E5F60718293A4B5C6D7E8F90'
eid = '89049032000000000000000000001230'
host_id = b'rsp-server'
iccid = '8900101000000000017'
smdp_address = 'testsmdpplus1.example.com'
shared_secret = smdp_ot.exchange(ec.ECDH(), euicc_ot.public_key())

def pysim_commit() -> str:
    import subprocess
    try:
        return subprocess.run(['git', '-C', sys.argv[1], 'rev-parse', 'HEAD'], capture_output=True,
                              text=True, check=True).stdout.strip()
    except Exception:
        return 'unknown'


vectors = {
    'generator': 'pySim ' + pysim_commit(),
    'dp_pb_scalar': '%064x' % dp_pb.priv_key.private_numbers().private_value,
    'dp_auth_scalar': '%064x' % dp_auth.priv_key.private_numbers().private_value,
    'smdp_ot_scalar': '%064x' % smdp_ot.private_numbers().private_value,
    'euicc_ot_scalar': '%064x' % euicc_ot.private_numbers().private_value,
    'smdp_otpk': b2h(point(smdp_ot)),
    'euicc_otpk': b2h(point(euicc_ot)),
    'shared_secret': b2h(shared_secret),
    'transaction_id': transaction_id,
    'eid': eid,
    'host_id': b2h(host_id),
    'iccid': iccid,
}

# --- KDF
s_enc, s_mac, mcv = bsp.bsp_key_derivation(shared_secret, 0x88, 16, host_id, h2b(eid))
vectors['kdf'] = {'s_enc': b2h(s_enc), 's_mac': b2h(s_mac), 'initial_mcv': b2h(mcv)}

# --- BSP primitives on a multi-segment input
bi = bsp.BspInstance(s_enc, s_mac, mcv)
data = bytes(range(256)) * 9  # 2304 bytes -> 1008 + 1008 + 288
vectors['bsp'] = {
    'plaintext': b2h(data),
    'encrypt_and_mac_87': [b2h(x) for x in bi.encrypt_and_mac(0x87, data)],
    'mac_only_88': [b2h(x) for x in bi.mac_only(0x88, data[:500])],
    'encrypt_and_mac_86_after': [b2h(x) for x in bi.encrypt_and_mac(0x86, data[:17])],
}

# --- StoreMetadataRequest (profile metadata) with all four notification events
md = es8p.ProfileMetadata(iccid_bin=h2b(swap_nibbles(iccid + 'f')), spn='Private LTE', profile_name='Test profile 1')
for ev in ['install', 'enable', 'disable', 'delete']:
    md.add_notification(ev, smdp_address)
smr = md.gen_store_metadata_request()
vectors['store_metadata'] = {'spn': 'Private LTE', 'name': 'Test profile 1', 'address': smdp_address,
                             'der': b2h(smr)}

# --- InitialiseSecureChannelRequest
iscr = es8p.gen_initialiseSecureChannel(transaction_id, host_id, point(smdp_ot), point(euicc_ot), dp_pb)
vectors['iscr'] = b2h(rsp.asn1.encode('InitialiseSecureChannelRequest', iscr))

# --- Full BPPs
upp = synthetic_upp(iccid, [300, 1500, 40, 980, 2100])
vectors['upp'] = b2h(upp)
ss = SimpleNamespace(shared_secret=shared_secret, host_id=host_id, eid=eid, transactionId=transaction_id,
                     smdp_otpk=point(smdp_ot), euicc_otpk=point(euicc_ot))

u = es8p.UnprotectedProfilePackage.from_der(upp, metadata=md)
vectors['bpp_session_keys'] = b2h(es8p.BoundProfilePackage.from_upp(u).encode(ss, dp_pb))

# osmo-smdpp's runtime path: PPK with fixed keys 00.., 11.., 22..
u = es8p.UnprotectedProfilePackage.from_der(upp, metadata=md)
ppp = es8p.ProtectedProfilePackage.from_upp(u, bsp.BspInstance(b'\x00' * 16, b'\x11' * 16, b'\x22' * 16))
vectors['bpp_ppk'] = {'ppk_enc': '00' * 16, 'ppk_mac': '11' * 16, 'ppk_mcv': '22' * 16,
                      'der': b2h(es8p.BoundProfilePackage.from_ppp(ppp).encode(ss, dp_pb))}

# --- ES9+ signed objects as built by osmo-smdpp
euicc_challenge = bytes(range(16))
server_challenge = bytes(range(16, 32))
ss1 = rsp.asn1.encode('ServerSigned1', {'transactionId': h2b(transaction_id), 'euiccChallenge': euicc_challenge,
                                         'serverAddress': smdp_address, 'serverChallenge': server_challenge})
vectors['server_signed1'] = {
    'euicc_challenge': b2h(euicc_challenge), 'server_challenge': b2h(server_challenge), 'address': smdp_address,
    'der': b2h(ss1), 'server_signature1': b2h(b'\x5f\x37\x40' + dp_auth.ecdsa_sign(ss1)),
}
euicc_sig1 = bytes(range(64))
for cc in (False, True):
    sd2 = rsp.asn1.encode('SmdpSigned2', {'transactionId': h2b(transaction_id), 'ccRequiredFlag': cc})
    vectors['smdp_signed2_cc' if cc else 'smdp_signed2'] = {
        'der': b2h(sd2), 'euicc_signature1': b2h(euicc_sig1),
        'smdp_signature2': b2h(b'\x5f\x37\x40' + dp_pb.ecdsa_sign(sd2 + b'\x5f\x37\x40' + euicc_sig1)),
    }

# --- ASN.1 encodings of eUICC-side messages, for decoder round trips
nm = {'seqNumber': 300, 'profileManagementOperation': (b'\x40', 2), 'notificationAddress': smdp_address,
      'iccid': h2b(swap_nibbles(iccid + 'f'))}
pird = {'transactionId': h2b(transaction_id),
        'notificationMetadata': {'seqNumber': 7, 'profileManagementOperation': (b'\x80', 1),
                                 'notificationAddress': smdp_address, 'iccid': h2b(swap_nibbles(iccid + 'f'))},
        'smdpOid': '2.999.10',
        'finalResult': ('successResult', {'aid': h2b('A0000005591010FFFFFFFF8900001100'),
                                          'simaResponse': h2b('300a0201008101009000')})}
pird_err = dict(pird, finalResult=('errorResult', {'bppCommandId': 5, 'errorReason': 9}))
vectors['asn1'] = {
    'notification_metadata': b2h(rsp.asn1.encode('NotificationMetadata', nm)),
    'pir_data_success': b2h(rsp.asn1.encode('ProfileInstallationResultData', pird)),
    'pir_data_error': b2h(rsp.asn1.encode('ProfileInstallationResultData', pird_err)),
    'pir': b2h(rsp.asn1.encode('ProfileInstallationResult',
                               {'profileInstallationResultData': pird, 'euiccSignPIR': bytes(64)})),
    'euicc_info1': b2h(rsp.asn1.encode('EUICCInfo1', {
        'svn': b'\x02\x02\x00',
        'euiccCiPKIdListForVerification': [h2b('81370f5125d0b1d408d4c3b232e6d25e795bebfb'), bytes(20)],
        'euiccCiPKIdListForSigning': [h2b('81370f5125d0b1d408d4c3b232e6d25e795bebfb')]})),
    'prepare_download_response': b2h(rsp.asn1.encode('PrepareDownloadResponse', ('downloadResponseOk', {
        'euiccSigned2': {'transactionId': h2b(transaction_id), 'euiccOtpk': point(euicc_ot)},
        'euiccSignature2': bytes(64)}))),
    'prepare_download_error': b2h(rsp.asn1.encode('PrepareDownloadResponse', ('downloadResponseError', {
        'transactionId': h2b(transaction_id), 'downloadErrorCode': 2}))),
    'cancel_session_error': b2h(rsp.asn1.encode('CancelSessionResponse', ('cancelSessionResponseError', 5))),
    'cancel_session_ok': b2h(rsp.asn1.encode('CancelSessionResponse', ('cancelSessionResponseOk', {
        'euiccCancelSessionSigned': {'transactionId': h2b(transaction_id), 'smdpOid': '2.999.10', 'reason': 0},
        'euiccCancelSessionSignature': bytes(64)}))),
    'replace_session_keys': b2h(es8p.gen_replace_session_keys(b'\x00' * 16, b'\x11' * 16, b'\x22' * 16)),
    'configure_isdp': b2h(rsp.asn1.encode('ConfigureISDPRequest', {})),
}

# SUCI files (3GPP TS 31.102 §4.4.11.8 and §4.4.11.11), with pySim's encoders
from pySim.ts_31_102 import EF_SUCI_Calc_Info, EF_Routing_Indicator, EF_UST
suci_a = h2b('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')
suci_b = h2b('036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296')
vectors['suci'] = {
    'calc_info_a_10': EF_SUCI_Calc_Info().encode_hex({
        'prot_scheme_id_list': [{'priority': 0, 'identifier': 1, 'key_index': 1}],
        'hnet_pubkey_list': [{'hnet_pubkey_identifier': 10, 'hnet_pubkey': suci_a}]}),
    'calc_info_b_255': EF_SUCI_Calc_Info().encode_hex({
        'prot_scheme_id_list': [{'priority': 0, 'identifier': 2, 'key_index': 1}],
        'hnet_pubkey_list': [{'hnet_pubkey_identifier': 255, 'hnet_pubkey': suci_b}]}),
    'calc_info_null': EF_SUCI_Calc_Info().encode_hex({
        'prot_scheme_id_list': [{'priority': 0, 'identifier': 0, 'key_index': 0}],
        'hnet_pubkey_list': []}),
    'routing_indicator_17': EF_Routing_Indicator().encode_hex({'routing_indicator': '17', 'rfu': h2b('ffff')}),
    'routing_indicator_0123': EF_Routing_Indicator().encode_hex({'routing_indicator': '0123', 'rfu': h2b('ffff')}),
    # services 124 and 125 of a 17-byte EF.UST that has no other service
    'ust_124_125': EF_UST().encode_hex({124: {'activated': True}, 125: {'activated': True}}, total_len=17),
}

json.dump(vectors, sys.stdout, indent=1, sort_keys=True)
print()
