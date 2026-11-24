#!/usr/bin/env bash
# End-to-end tests (spec §10.2): lpac + virtual eUICC (veuicc, lpac stdio APDU
# driver) against freersp-server with built-in TLS, with a private test PKI.
#
#   LPAC=/path/to/lpac scripts/e2e.sh            # run against freersp-server
#   LPAC=... OSMO_SMDPP=/path/to/pysim scripts/e2e.sh --interop
#                                                 # also run the single-download
#                                                 # scenario against osmo-smdpp
#   E2E_CERTS=certgen scripts/e2e.sh              # with the PKI from
#                                                 # `freersp certs generate`
#   E2E_DB_URL=postgres://u:p@host/db scripts/e2e.sh
#                                                 # the server on PostgreSQL or
#                                                 # MySQL (an empty database)
#
# lpac must be built with the stdio APDU driver (it is by default).
# Requires: cargo, python3 (JSON parsing), curl.
set -euo pipefail
# the variables that choose where freersp goes (and with which key) come from
# this script only: an operator's RSP_SERVER_CONFIG must not send the
# organisation commands below to a real database
unset RSP_SERVER_CONFIG RSP_TENANT RSP_MASTER_KEY_FILE RSP_DB_URL FREERSP_SERVER FREERSP_API_KEY FREERSP_CA_FILE
DB_URL=${E2E_DB_URL:-}

ROOT=$(cd "$(dirname "$0")/.." && pwd)
INTEROP=0
[[ "${1:-}" == "--interop" ]] && INTEROP=1
LPAC=${LPAC:-$(command -v lpac || true)}
if [[ -z "$LPAC" || ! -x "$LPAC" ]]; then
  echo "lpac not found: set LPAC=/path/to/lpac" >&2
  exit 2
fi
PORT=${PORT:-18443}
APORT=${APORT:-18081}
WPORT=${WPORT:-18090}
PPORT=${PPORT:-18082}
# the test eSIM page's own SM-DP+ (its own database)
DEPORT=${DEPORT:-18085}
# a second server: ES9+ and the portal on one TLS port (no reverse proxy)
SPORT=${SPORT:-18444}
ADDR="localhost:$PORT"
# the built-in SM-DS: another name for the same listener
SMDS="127.0.0.1:$PORT"
for port in "$PORT" "$APORT" "$WPORT" "$PPORT" "$SPORT" "$DEPORT"; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "port $port is already in use (left-over server?); set PORT/APORT/WPORT/PPORT/SPORT/DEPORT" >&2
    exit 2
  fi
done
WORK=$(mktemp -d "${TMPDIR:-/tmp}/rsp-e2e.XXXXXX")
PROFILE=${CARGO_PROFILE:-debug}
SERVER_PID=""
WEB_PID=""
SHARED_PID=""

cleanup() {
  [[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null || true
  [[ -n "$WEB_PID" ]] && kill "$WEB_PID" 2>/dev/null || true
  [[ -n "$SHARED_PID" ]] && kill "$SHARED_PID" 2>/dev/null || true
  wait 2>/dev/null || true
  if [[ "${KEEP:-0}" != 1 ]]; then rm -rf "$WORK"; else echo "work dir kept: $WORK"; fi
}
trap cleanup EXIT

pass=0; fail=0
ok()   { echo "  ✓ $*"; pass=$((pass + 1)); }
bad()  { echo "  ✗ $*" >&2; fail=$((fail + 1)); }
# a file's permission bits (GNU stat, or BSD stat on macOS)
mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
check() { # check <description> <expected> <actual>
  if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1: expected '$2', got '$3'"; fi
}

echo "== building"
( cd "$ROOT" && cargo build -q $([[ $PROFILE == release ]] && echo --release) -p rsp-server -p freersp -p veuicc )
BIN="$ROOT/target/$PROFILE"
RSP="$BIN/freersp-server"
# every tool (on the database with -c, or as an organisation after login)
RCLI="$BIN/freersp"
VE="$BIN/veuicc"

echo "== test PKI and configuration in $WORK"
if [[ "${E2E_CERTS:-veuicc}" == certgen ]]; then
  # the PKI from `freersp certs generate` (SGP.26 profiles, own names),
  # copied into the layout veuicc reads
  "$RCLI" certs generate --out "$WORK/gen" --ci-cn "E2E Own CI" --ci-org "E2E Org" --org "E2E Org" \
    --smdp --smdp-cn "E2E SM-DP+" --smdp-host localhost --smdp-host 127.0.0.1 \
    --smds --smds-cn "E2E SM-DS" --smds-host localhost --smds-host 127.0.0.1 --eum --eum-org "E2E EUM" --iin 89049032 >/dev/null
  G="$WORK/gen"
  for pair in ci:CertificateIssuer/CERT_CI_ECDSA_NIST:CI-key/SK_CI_ECDSA_NIST \
              dpauth:DPauth/CERT_S_SM_DPauth_ECDSA_NIST:DPauth/SK_S_SM_DPauth_ECDSA_NIST \
              dppb:DPpb/CERT_S_SM_DPpb_ECDSA_NIST:DPpb/SK_S_SM_DPpb_ECDSA_NIST \
              dptls:DPtls/CERT_S_SM_DP_TLS_NIST:DPtls/SK_S_SM_DP_TLS_NIST \
              eum:EUM/CERT_EUM_ECDSA_NIST:EUM/SK_EUM_ECDSA_NIST \
              dsauth:DSauth/CERT_S_SM_DSauth_ECDSA_NIST:DSauth/SK_S_SM_DSauth_ECDSA_NIST; do
    IFS=: read -r name cert key <<< "$pair"
    mkdir -p "$WORK/pki/$name"
    cp "$G/$cert.der" "$WORK/pki/$name/$name.der"
    openssl x509 -inform der -in "$G/$cert.der" -out "$WORK/pki/$name/$name.pem"
    install -m 600 "$G/$key.pem" "$WORK/pki/$name/$name.key.pem"
  done
  echo 89049032 > "$WORK/pki/iin"
  mkdir -p "$WORK/pki/osmo-certs"
  cp -r "$G/CertificateIssuer" "$G/DPauth" "$G/DPpb" "$G/DPtls" "$WORK/pki/osmo-certs/"
else
  "$VE" pki init --out "$WORK/pki" >/dev/null
fi
TOKEN=$("$RCLI" gen-token)
"$RCLI" gen-master-key --out "$WORK/master.key" 2>/dev/null
mkdir -p "$WORK/mail"
# admin API over TLS, as needed when the web console runs on another host
"$RCLI" gen-admin-tls --out "$WORK/admintls" --name localhost --ip 127.0.0.1 >/dev/null
cat > "$WORK/config.toml" <<EOF
smdp_address = "$ADDR"
db_path = "$WORK/rsp.db"
${DB_URL:+db_url = \"$DB_URL\"}
default_spn = "E2E Test"
[es9p]
listen = "127.0.0.1:$PORT"
tls = true
tls_cert = "$WORK/pki/dptls/dptls.pem"
tls_key = "$WORK/pki/dptls/dptls.key.pem"
[admin]
listen = "127.0.0.1:$APORT"
token = "$TOKEN"
tls_cert = "$WORK/admintls/admin.pem"
tls_key = "$WORK/admintls/admin.key.pem"
[pki]
ci_certs = ["$WORK/pki/ci/ci.der"]
[[pki.credentials]]
name = "e2e"
dpauth_cert = "$WORK/pki/dpauth/dpauth.der"
dpauth_key = "$WORK/pki/dpauth/dpauth.key.pem"
dppb_cert = "$WORK/pki/dppb/dppb.der"
dppb_key = "$WORK/pki/dppb/dppb.key.pem"
[[pki.ds_credentials]]
name = "e2e-ds"
dsauth_cert = "$WORK/pki/dsauth/dsauth.der"
dsauth_key = "$WORK/pki/dsauth/dsauth.key.pem"
[smds]
enabled = true
address = "$SMDS"
[limits]
auth_failures_per_minute = 50
[demo]
enabled = true
templates = ["E2E LTE"]
smdp_address = "127.0.0.1:$DEPORT"
listen = "127.0.0.1:$DEPORT"
[storage]
master_key_file = "$WORK/master.key"
[portal]
enabled = true
listen = "127.0.0.1:$PPORT"
public_url = "http://127.0.0.1:$PPORT"
registration = "approval"
password_iterations = 2000
secure_cookies = false
mail = true
mail_command = ["sh", "-c", "cat > $WORK/mail/\$(date +%s%N).eml"]
EOF
R() { "$RCLI" -c "$WORK/config.toml" "$@"; }
R db migrate >/dev/null

# profiles: 1 single, 3 pool, 3 bundle, 1 retry, 2 expiry/revocation
mkdir -p "$WORK/upp"
i=0
for n in $(seq 1 10); do
  iccid=$(printf "8900101999%09d" "$n")
  "$VE" synth-upp --iccid "$iccid" --out "$WORK/upp/p$n.der"
  printf '{"name":"E2E %s","iccid":"%s","imsi":"00101%010d","msisdn":"+1555%07d","k":"00112233445566778899aabbccddeeff","opc":"ffeeddccbbaa99887766554433221100"}\n' "$n" "$iccid" "$n" "$n" > "$WORK/upp/p$n.json"
done
R profile import "$WORK/upp" --meta "$WORK/upp" > "$WORK/import.log"
if grep -qi "00112233445566778899aabbccddeeff\|ffeeddccbbaa" "$WORK/import.log" "$WORK/rsp.db" 2>/dev/null; then
  bad "k/opc from metadata must never be stored or printed"
else ok "imported 10 UPPs, k/opc from metadata not stored or printed"; fi
ICC() { printf "8900101999%09d" "$1"; }

echo "== starting freersp-server (TLS on $ADDR)"
"$RSP" -c "$WORK/config.toml" serve > "$WORK/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 50); do
  curl -sk -o /dev/null "https://$ADDR/" && break
  sleep 0.1
done

state() { R profile show "$1" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["profile"]["state"])'; }
eid_of() { R profile show "$1" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["profile"]["eid"] or "")'; }
lpac() { # lpac <card> <args...>: run lpac against a virtual card, print its last JSON line
  local card=$1; shift
  "$VE" lpac --card "$WORK/$card" --lpac "$LPAC" --trace "$WORK/trace-$card.txt" -- "$@" 2>>"$WORK/lpac.stderr" | tail -1 || true
}
code_of() { python3 -c 'import json,sys
try:
  d=json.loads(sys.stdin.read()); p=d["payload"]; print(p["code"])
except Exception: print("?")'; }
msg_of() { python3 -c 'import json,sys
try:
  d=json.loads(sys.stdin.read()); p=d["payload"]; print(p.get("message",""), json.dumps(p.get("data")))
except Exception: print("?")'; }
newcard() { "$VE" card new --pki "$WORK/pki" --card "$WORK/$1"; }
order() { R order create --no-terminal-qr "$@" 2>/dev/null | head -1; }
notify() { lpac "$1" notification process -a -r >/dev/null; }

echo "== single download → PIR → enable → disable → delete"
EID1=$(newcard c1)
AC=$(order --single --profiles "$(ICC 1)" --qr "$WORK/qr")
QRP=$(ls "$WORK"/qr/order-*.png 2>/dev/null | head -1)
[[ -n "$QRP" && -f "${QRP%.png}.svg" && "$QRP" != *"${AC##*\$}"* && "$(mode_of "$QRP")" == 600 ]] && ok "QR PNG/SVG written (owner-only, no matching ID in the name)" || bad "QR files missing or readable by others"
out=$(lpac c1 profile download -a "$AC")
check "lpac download succeeds" 0 "$(echo "$out" | code_of)"
check "state after download (BPP sent, no PIR yet)" downloaded "$(state "$(ICC 1)")"
notify c1
check "state after PIR" installed "$(state "$(ICC 1)")"
check "bound to the EID" "$EID1" "$(eid_of "$(ICC 1)")"
lpac c1 profile enable "$(ICC 1)" >/dev/null; notify c1
check "state after enable notification" enabled "$(state "$(ICC 1)")"
lpac c1 profile disable "$(ICC 1)" >/dev/null; notify c1
check "state after disable notification" disabled "$(state "$(ICC 1)")"
lpac c1 profile delete "$(ICC 1)" >/dev/null; notify c1
check "state after delete notification" deleted "$(state "$(ICC 1)")"
n=$(R notifications list --eid "$EID1" --json | python3 -c 'import json,sys; print(sum(1 for n in json.load(sys.stdin) if n["signature_ok"]))')
check "verified notifications stored for the EID" 4 "$n"

echo "== pool: three cards get three profiles, a fourth is refused"
AC=$(order --pool --profiles "$(ICC 2),$(ICC 3),$(ICC 4)")
got=()
for c in p1 p2 p3; do
  newcard $c >/dev/null
  out=$(lpac $c profile download -a "$AC")
  check "pool download $c" 0 "$(echo "$out" | code_of)"
  got+=("$(echo "$out" | python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["payload"]["data"]["iccid"])')")
  notify $c
done
uniq=$(printf "%s\n" "${got[@]}" | sort -u | wc -l | tr -d " ")
check "three different profiles" 3 "$uniq"
newcard p4 >/dev/null
out=$(lpac p4 profile download -a "$AC")
check "fourth card refused" -1 "$(echo "$out" | code_of)"
grep -q "authenticateClient failed: 8.2 3.7" "$WORK/server.log" && ok "refusal carries SGP.22 8.2/3.7 ($(echo "$out" | msg_of))" || bad "unexpected refusal: $(echo "$out" | msg_of)"

echo "== bundle: same card gets profiles 1, 2, 3 with one code; another card is refused"
EIDB=$(newcard b1)
AC=$(order --bundle --profiles "$(ICC 5),$(ICC 6),$(ICC 7)")
for k in 1 2 3; do
  out=$(lpac b1 profile download -a "$AC")
  check "bundle download $k" 0 "$(echo "$out" | code_of)"
done
notify b1
for n in 5 6 7; do check "bundle profile $n installed on the same EID" "installed $EIDB" "$(state "$(ICC $n)") $(eid_of "$(ICC $n)")"; done
newcard b2 >/dev/null
out=$(lpac b2 profile download -a "$AC")
check "other card refused for the bundle" -1 "$(echo "$out" | code_of)"

echo "== retry: lpac killed after authenticateClient, then re-run"
newcard r1 >/dev/null
AC=$(order --pool --profiles "$(ICC 8)")
"$VE" lpac --card "$WORK/r1" --lpac "$LPAC" --abort-on BF21 -- profile download -a "$AC" >/dev/null 2>>"$WORK/lpac.stderr" || true
check "profile reserved after the interrupted download" reserved "$(state "$(ICC 8)")"
out=$(lpac r1 profile download -a "$AC")
check "re-run succeeds" 0 "$(echo "$out" | code_of)"
check "same profile offered" "$(ICC 8)" "$(echo "$out" | python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["payload"]["data"]["iccid"])')"

echo "== expiry and revocation are refused"
newcard x1 >/dev/null
AC=$(order --single --profiles "$(ICC 9)" --expires 1s)
sleep 2
out=$(lpac x1 profile download -a "$AC")
check "expired code refused" -1 "$(echo "$out" | code_of)"
R order revoke "${AC##*\$}" >/dev/null
AC=$(order --single --profiles "$(ICC 10)")
R order revoke "${AC##*\$}" >/dev/null
out=$(lpac x1 profile download -a "$AC")
check "revoked code refused" -1 "$(echo "$out" | code_of)"
check "revoked profile still available" available "$(state "$(ICC 10)")"

echo "== SM-DS push: the device discovers the profile, then downloads it without a code"
"$VE" synth-upp --iccid "$(ICC 11)" --out "$WORK/p11.der"
R profile import "$WORK/p11.der" >/dev/null
EIDP=$(newcard cp)
newcard cq >/dev/null
AC=$(order --single --profiles "$(ICC 11)" --bind-eid "$EIDP")
R order push "${AC##*\$}" >/dev/null && ok "activation code pushed to $EIDP" || bad "push failed"
first() { python3 -c 'import json,sys
try:
  d=json.loads(sys.stdin.read())["payload"]["data"]; print(d[0] if d else "none")
except Exception: print("?")'; }
check "lpac discovery on another eUICC finds nothing" none "$(lpac cq profile discovery -s "$SMDS" | first)"
check "lpac discovery finds our SM-DP+" "$ADDR" "$(lpac cp profile discovery -s "$SMDS" | first)"
out=$(lpac cp profile download -s "$ADDR")
check "download from the discovered SM-DP+ (no matching ID)" 0 "$(echo "$out" | code_of)"
notify cp
check "pushed profile installed" installed "$(state "$(ICC 11)")"
check "the push ended with the installation" 0 "$(R order pushes --open --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"
check "discovery is empty afterwards" none "$(lpac cp profile discovery -s "$SMDS" | first)"

echo "== admin API (TLS) and single-host web console"
ADM="https://localhost:$APORT"
CA=(--cacert "$WORK/admintls/admin-ca.pem")
code=$(curl -s "${CA[@]}" -o /dev/null -w '%{http_code}' "$ADM/api/stats")
check "admin API requires the token" 401 "$code"
code=$(curl -s "${CA[@]}" -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$ADM/api/stats")
check "admin API with token (TLS verified against the admin CA)" 200 "$code"
curl -s "${CA[@]}" "$ADM/" | grep -q "RSP Console" && ok "web console served by the SM-DP+" || bad "web console missing"

echo "== Generate AC: one card from a template (CLI), keys on standard input"
"$VE" sample-base --out "$WORK/base.der"
R template create "E2E LTE" --base "$WORK/base.der" --spn "E2E LTE" >/dev/null
GKI=465b5ce8b199b49faa5f0a2ee238a6bc; GOPC=53c15671c60a4b731c55b4a441c0bde2
printf '%s\n%s\n' "$GKI" "$GOPC" | R template issue "E2E LTE" --iccid 8944000000000000074 --imsi 001010000000074 \
  --msisdn +15550000074 --no-terminal-qr --qr "$WORK/qr-issue" > "$WORK/issue.out" 2> "$WORK/issue.err"
GAC=$(grep '^LPA:1\$' "$WORK/issue.out" | head -1)
check "template issue prints an activation code and an install link" "1 1" "$([[ -n "$GAC" ]] && echo 1 || echo 0) $(grep -c '^install link: https://esimsetup.apple.com/esim_qrcode_provisioning?carddata=LPA%3A1%24' "$WORK/issue.out")"
check "template issue writes the QR code files" 2 "$(ls "$WORK/qr-issue" | wc -l | tr -d ' ')"
if grep -qi "$GKI\|$GOPC" "$WORK/issue.out" "$WORK/issue.err" "$WORK/server.log"; then bad "KI/OPC printed or logged"; else ok "KI/OPC not printed or logged"; fi
newcard g1
out=$(lpac g1 profile download -a "$GAC")
check "the generated activation code downloads" 0 "$(echo "$out" | code_of)"
notify g1
check "card from the template installed" installed "$(state 8944000000000000074)"

echo "== test eSIM page of the portal: random values, no account"
D="http://127.0.0.1:$PPORT"
dcurl() { curl -s -H 'X-RSP-Demo: 1' -H 'Content-Type: application/json' "$@"; }
jget() { python3 -c 'import json,sys; v=json.load(sys.stdin).get(sys.argv[1]); print("" if v is None else v)' "$1"; }
check "the portal offers the test eSIM page" True "$(curl -s "$D/portal/config" | python3 -c 'import json,sys; print(json.load(sys.stdin)["demo"])')"
check "it offers the platform's template" "E2E LTE" "$(curl -s "$D/demo/config" | python3 -c 'import json,sys; print(json.load(sys.stdin)["templates"][0]["name"])')"
check "a request without the X-RSP-Demo header (another site's) is refused" 403 "$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' --data '{}' "$D/demo/profiles")"
check "an IMSI outside the test networks is refused" 400 "$(dcurl -o /dev/null -w '%{http_code}' --data '{"imsi":"310150123456789"}' "$D/demo/profiles")"
# (the answer holds the generated keys: kept in memory, not in a file)
DRES=$(dcurl --data '{}' "$D/demo/profiles")
DAC=$(jget activation_code <<< "$DRES"); DKI=$(jget ki <<< "$DRES"); DOPC=$(jget opc <<< "$DRES")
DICC=$(jget iccid <<< "$DRES"); DIMSI=$(jget imsi <<< "$DRES"); unset DRES
check "a profile with a random ICCID, IMSI, Ki and OPc (keys shown once)" "19 15 32 32" "${#DICC} ${#DIMSI} ${#DKI} ${#DOPC}"
newcard d1 >/dev/null
out=$(lpac d1 profile download -a "$DAC")
check "the demo profile downloads" 0 "$(echo "$out" | code_of)"
notify d1
check "the demo page shows it installed" installed "$(dcurl --data "{\"code\":\"$DAC\"}" "$D/demo/status" | jget state)"
check "the code names the page's own SM-DP+" "127.0.0.1:$DEPORT" "$(echo "$DAC" | cut -d'$' -f2)"
check "the demo has its own database, in its own directory" "700 600" "$(mode_of "$WORK/demo") $(mode_of "$WORK/demo/demo.db")"
has_iccid() { python3 -c 'import json,sys; d=json.load(sys.stdin); d=d if isinstance(d, list) else d.get("profiles", []); print(sum(1 for p in d if p["iccid"] == sys.argv[1]))' "$1"; }
check "the demo profile is in the demo database, not the main one" "1 0" "$(R --db "$WORK/demo/demo.db" profile list --json | has_iccid "$DICC") $(R profile list --json | has_iccid "$DICC")"
check "its maker deletes it" 200 "$(dcurl -o /dev/null -w '%{http_code}' --data "{\"code\":\"$DAC\"}" "$D/demo/delete")"
check "then its code is unknown" 404 "$(dcurl -o /dev/null -w '%{http_code}' --data "{\"code\":\"$DAC\"}" "$D/demo/status")"
if grep -qi "$DKI\|$DOPC" "$WORK/server.log"; then bad "the demo's random Ki/OPc were logged"; else ok "the demo's random Ki/OPc are not logged"; fi

echo "== web console on its own host (freersp-server web -> admin API over TLS)"
HASH=$(printf 'correct horse battery' | "$RCLI" hash-password --iterations 2000)
cat > "$WORK/web.toml" <<EOF
listen = "127.0.0.1:$WPORT"
upstream = "$ADM"
upstream_ca = "$WORK/admintls/admin-ca.pem"
upstream_token = "$TOKEN"
secure_cookies = false
[[users]]
name = "alice"
password_hash = "$HASH"
EOF
"$RSP" web -w "$WORK/web.toml" > "$WORK/web.log" 2>&1 &
WEB_PID=$!
WEB="http://127.0.0.1:$WPORT"
for _ in $(seq 50); do curl -s -o /dev/null "$WEB/" && break; sleep 0.1; done
mode=$(curl -s "$WEB/auth/mode" | python3 -c 'import json,sys; print(json.load(sys.stdin)["mode"])')
check "console reports password mode" password "$mode"
check "API needs a session" 401 "$(curl -s -o /dev/null -w '%{http_code}' -H 'X-RSP-Console: 1' "$WEB/api/stats")"
echo '{"username":"alice","password":"nope"}' > "$WORK/bad-login.json"
echo '{"username":"alice","password":"correct horse battery"}' > "$WORK/login.json"
check "wrong password refused" 401 "$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' --data @"$WORK/bad-login.json" "$WEB/auth/login")"
JAR="$WORK/cookies"
check "login" 200 "$(curl -s -c "$JAR" -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' --data @"$WORK/login.json" "$WEB/auth/login")"
check "CSRF header required" 403 "$(curl -s -b "$JAR" -o /dev/null -w '%{http_code}' "$WEB/api/stats")"
check "stats through the proxy" 200 "$(curl -s -b "$JAR" -H 'X-RSP-Console: 1' -o /dev/null -w '%{http_code}' "$WEB/api/stats")"
python3 -c 'import json,sys; print(json.dumps({"kind":"single","profiles":[sys.argv[1]],"note":"via web"}))' "$(ICC 10)" > "$WORK/order-req.json"
code=$(curl -s -b "$JAR" -H 'X-RSP-Console: 1' -H 'Content-Type: application/json' -o "$WORK/order.json" -w '%{http_code}' --data @"$WORK/order-req.json" "$WEB/api/orders")
check "create an order through the remote console" 201 "$code"
OID=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["order"]["id"])' "$WORK/order.json")
check "QR PNG through the proxy" image/png "$(curl -s -b "$JAR" -H 'X-RSP-Console: 1' -o /dev/null -w '%{content_type}' "$WEB/api/orders/$OID/qr.png")"
actor=$(R events --order "$OID" --json | python3 -c 'import json,sys; print(sorted({e["actor"] for e in json.load(sys.stdin)})[0])')
check "audit log names the console user" web:alice "$actor"

echo "== multi-tenant portal: sign-up, approval, tenant API, download, isolation"
P="http://127.0.0.1:$PPORT"
PJ="$WORK/portal-cookies"
pcurl() { curl -s -H 'X-RSP-Console: 1' -H 'Content-Type: application/json' "$@"; }
mail_token() { # mail_token <kind>: newest link token of that kind in the mail spool
  for _ in $(seq 150); do
    t=$(grep -ho "#/$1/[0-9a-f]\{64\}" "$WORK"/mail/*.eml 2>/dev/null | tail -1 | sed "s|#/$1/||")
    [[ -n "$t" ]] && { echo "$t"; return; }
    sleep 0.2
  done
}
check "portal console in portal mode" portal "$(curl -s "$P/auth/mode" | python3 -c 'import json,sys; print(json.load(sys.stdin)["mode"])')"
code=$(pcurl -o /dev/null -w '%{http_code}' --data '{"email":"alice@example.com","password":"correct horse battery","name":"Alice","organization":"Alice Labs"}' "$P/portal/auth/register")
check "register" 200 "$code"
VT=$(mail_token verify)
[[ -n "$VT" ]] && ok "verification mail delivered by the mail command" || bad "no verification mail"
check "verify e-mail" 200 "$(pcurl -o /dev/null -w '%{http_code}' --data "{\"token\":\"$VT\"}" "$P/portal/auth/verify")"
check "login" 200 "$(pcurl -c "$PJ" -o /dev/null -w '%{http_code}' --data '{"email":"alice@example.com","password":"correct horse battery"}' "$P/portal/auth/login")"
TA=$(pcurl -b "$PJ" "$P/portal/auth/me" | python3 -c 'import json,sys; print(json.load(sys.stdin)["organisations"][0]["slug"])')
check "tenant created at sign-up" alice-labs "$TA"
"$VE" synth-upp --iccid 8900101777000000013 --imsi 001017770000013 --out "$WORK/upp/t1.der"
"$VE" synth-upp --iccid 8900101777000000021 --imsi 001017770000021 --out "$WORK/upp/t2.der"
"$VE" synth-upp --iccid 8900101777000000039 --imsi 310417770000039 --out "$WORK/upp/t3.der"
python3 - "$WORK" > "$WORK/import-req.json" <<'PY'
import base64, json, sys
w = sys.argv[1]
print(json.dumps({"files": [{"filename": f, "upp": base64.b64encode(open(f"{w}/upp/{f}", "rb").read()).decode()} for f in ("t1.der", "t2.der", "t3.der")]}))
PY
check "pending organisation is read-only" 403 "$(pcurl -b "$PJ" -o /dev/null -w '%{http_code}' --data @"$WORK/import-req.json" "$P/portal/api/t/$TA/profiles/import")"
R tenant approve "$TA" >/dev/null
pcurl -b "$PJ" --data @"$WORK/import-req.json" "$P/portal/api/t/$TA/profiles/import" > "$WORK/import-res.json"
check "test-network UPPs accepted, a real network refused" "True True False" "$(python3 -c 'import json,sys; print(*[r["ok"] for r in json.load(open(sys.argv[1]))["results"]])' "$WORK/import-res.json")"
if [[ -z "$DB_URL" ]]; then
  python3 -c 'import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); print(c.execute("SELECT count(*) FROM profiles WHERE substr(upp,1,5) <> ?", (b"RSPE1",)).fetchone()[0])' "$WORK/rsp.db" > "$WORK/plain-count"
  check "every UPP in the database is encrypted" 0 "$(cat "$WORK/plain-count")"
fi
pcurl -b "$PJ" --data '{"kind":"pool","count":2,"note":"portal e2e"}' "$P/portal/api/t/$TA/orders" > "$WORK/porder.json"
PAC=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["order"]["activation_code"])' "$WORK/porder.json")
newcard m1 >/dev/null
out=$(lpac m1 profile download -a "$PAC")
check "lpac downloads a tenant's profile" 0 "$(echo "$out" | code_of)"
notify m1
MI=$(echo "$out" | python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["payload"]["data"]["iccid"])')
check "the tenant sees it installed" installed "$(pcurl -b "$PJ" "$P/portal/api/t/$TA/profiles/$MI" | python3 -c 'import json,sys; print(json.load(sys.stdin)["profile"]["state"])')"
KEY=$(pcurl -b "$PJ" --data '{"name":"e2e","role":"viewer"}' "$P/portal/api/t/$TA/org/api-keys" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
check "API key lists the tenant's profiles" 2 "$(curl -s -H "Authorization: Bearer $KEY" "$P/portal/api/t/$TA/profiles" | python3 -c 'import json,sys; print(json.load(sys.stdin)["total"])')"
R tenant create bobs-lab --name "Bob's Lab" >/dev/null
printf 'another good passphrase\n' | R user create bob@example.com --name Bob >/dev/null 2>&1
R --tenant bobs-lab user add-member bob@example.com --role owner >/dev/null
BJ="$WORK/bob-cookies"
check "second tenant's owner logs in" 200 "$(pcurl -c "$BJ" -o /dev/null -w '%{http_code}' --data '{"email":"bob@example.com","password":"another good passphrase"}' "$P/portal/auth/login")"
check "the first tenant is invisible to the second" 404 "$(pcurl -b "$BJ" -o /dev/null -w '%{http_code}' "$P/portal/api/t/$TA/profiles")"
check "the API key does not reach the second tenant" 404 "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" "$P/portal/api/t/bobs-lab/profiles")"
check "the second tenant's inventory is empty" 0 "$(pcurl -b "$BJ" "$P/portal/api/t/bobs-lab/profiles" | python3 -c 'import json,sys; print(json.load(sys.stdin)["total"])')"
check "platform view (CLI) lists both tenants (and default)" "alice-labs bobs-lab default" "$(R tenant list --json | python3 -c 'import json,sys; print(" ".join(sorted(t["slug"] for t in json.load(sys.stdin))))')"

echo "== the freersp CLI as an organisation (login with an API key, through the portal)"
OKEY=$(pcurl -b "$PJ" --data '{"name":"laptop","role":"operator"}' "$P/portal/api/t/$TA/org/api-keys" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
export XDG_CONFIG_HOME="$WORK/xdg"
RC() { "$RCLI" "$@"; }
printf '%s\n' "$OKEY" | RC login --server "$P" > "$WORK/login.out" 2>&1
check "freersp login with the organisation's API key" 1 "$(grep -c "as organisation Alice Labs ($TA)" "$WORK/login.out")"
check "the saved login is private" 600 "$(mode_of "$WORK/xdg/freersp/login.toml")"
check "commands go to the test portal" 1 "$(RC whoami | grep -c "^platform:     $P\$")"
RC template create "Alice LTE" --base "$WORK/base.der" --spn "Alice LTE" > /dev/null
printf '%s\n%s\n' "$GKI" "$GOPC" | RC template issue "Alice LTE" --iccid 8944000000000000208 --imsi 001010000000208 --no-terminal-qr > "$WORK/rissue.out" 2> "$WORK/rissue.err"
RAC=$(grep '^LPA:1\$' "$WORK/rissue.out" | head -1)
check "Generate AC through the portal from the CLI" 1 "$([[ -n "$RAC" ]] && echo 1 || echo 0)"
newcard r1
out=$(lpac r1 profile download -a "$RAC")
check "that activation code downloads" 0 "$(echo "$out" | code_of)"
notify r1
check "the organisation sees it installed (CLI)" 1 "$(RC profile show 8944000000000000208 | grep -c '^state      installed')"
check "the server's database commands are refused as an organisation" 1 "$(RC tenant list 2>&1 | grep -c "works on the platform's server")"
check "the same command with -c works on the server's database" 1 "$(RC -c "$WORK/config.toml" tenant list | grep -c '^default ')"
if grep -q "$OKEY" "$WORK/login.out" "$WORK/rissue.out" "$WORK/rissue.err" "$WORK/server.log"; then bad "the API key was printed or logged"; else ok "the API key is not printed or logged"; fi
RC logout > /dev/null
unset XDG_CONFIG_HOME

echo "== without a reverse proxy: ES9+ and the portal on one TLS port, certificates reloaded on SIGHUP"
PH=portal.e2e.test
"$RCLI" gen-admin-tls --out "$WORK/ptls1" --name "$PH" >/dev/null
"$RCLI" gen-admin-tls --out "$WORK/ptls2" --name "$PH" >/dev/null
mkdir -p "$WORK/ptls"
cp "$WORK/ptls1/admin.pem" "$WORK/ptls/cert.pem"; cp "$WORK/ptls1/admin.key.pem" "$WORK/ptls/key.pem"
# the same configuration on one port (python3, not sed: BSD sed on macOS differs)
python3 - "$WORK/config.toml" "$WORK/shared.toml" "$SPORT" "$PORT" "$PPORT" "$PH" "$WORK" <<'PY'
import sys
src, dst, sport, port, pport, ph, work = sys.argv[1:]
out, after_portal = [], False
for line in open(src).read().split('\n'):
    after_portal = after_portal or line == '[portal]'
    if line.startswith('smdp_address = '):
        line = f'smdp_address = "localhost:{sport}"'
    elif line.startswith('db_path = '):
        line = f'db_path = "{work}/shared.db"'
    elif line.startswith('db_url = '):
        # (the second server keeps a SQLite file of its own)
        continue
    elif line in (f'listen = "127.0.0.1:{port}"', f'listen = "127.0.0.1:{pport}"'):
        line = f'listen = "127.0.0.1:{sport}"'
    elif line.startswith('public_url = '):
        line = f'public_url = "https://{ph}:{sport}"\ntls_cert = "{work}/ptls/cert.pem"\ntls_key = "{work}/ptls/key.pem"'
    elif line in ('enabled = true', 'enabled = false'):
        # off before the portal's section, on from it to the end
        line = 'enabled = true' if after_portal else 'enabled = false'
    out.append(line)
    if line == '[admin]':
        out.append('enabled = false')
open(dst, 'w').write('\n'.join(out))
PY
"$RSP" -c "$WORK/shared.toml" serve > "$WORK/shared.log" 2>&1 &
SHARED_PID=$!
for _ in $(seq 50); do curl -sk --noproxy "*" -o /dev/null "https://localhost:$SPORT/" && break; sleep 0.1; done
pcfg=$(curl -sk --noproxy "*" --resolve "$PH:$SPORT:127.0.0.1" "https://$PH:$SPORT/portal/config" | python3 -c 'import json,sys; print(json.load(sys.stdin)["registration"])' 2>/dev/null)
check "the portal answers for its host name" approval "$pcfg"
check "other names reach ES9+, not the portal" 404 "$(curl -sk --noproxy "*" -o /dev/null -w '%{http_code}' "https://localhost:$SPORT/portal/config")"
es9=$(curl -sk --noproxy "*" -X POST -H 'Content-Type: application/json' -H 'X-Admin-Protocol: gsma/rsp/v2.2.0' --data '{}' "https://localhost:$SPORT/gsma/rsp2/es9plus/initiateAuthentication")
check "ES9+ answers on the same port" 1 "$(echo "$es9" | grep -c functionExecutionStatus)"
fp() { openssl s_client -connect "127.0.0.1:$SPORT" -servername "$1" </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null; }
fpf() { openssl x509 -in "$1" -noout -fingerprint -sha256; }
check "the portal's certificate for its name (SNI)" "$(fpf "$WORK/ptls1/admin.pem")" "$(fp "$PH")"
check "the SM-DP+'s certificate for its name" "$(fpf "$WORK/pki/dptls/dptls.pem")" "$(fp localhost)"
cp "$WORK/ptls2/admin.pem" "$WORK/ptls/cert.pem"; cp "$WORK/ptls2/admin.key.pem" "$WORK/ptls/key.pem"
kill -HUP "$SHARED_PID"; sleep 0.5
check "SIGHUP: the renewed certificate is served without a restart" "$(fpf "$WORK/ptls2/admin.pem")" "$(fp "$PH")"
check "the server still runs after SIGHUP" 0 "$(kill -0 "$SHARED_PID" 2>/dev/null; echo $?)"
kill "$SHARED_PID" 2>/dev/null; wait "$SHARED_PID" 2>/dev/null || true; SHARED_PID=""

# every server's log: the main one, the shared-listener one, the web console's
LOGS=("$WORK/server.log" "$WORK/shared.log" "$WORK/web.log")
for f in "${LOGS[@]}"; do [[ -f $f ]] || bad "missing log $f"; done
if grep -qiE "00112233445566778899aabbccddeeff|[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}" "${LOGS[@]}"; then
  bad "a server log contains key material or full matching IDs"
else ok "the server logs have no key material or full matching IDs"; fi
if grep -qE "#/(verify|reset|invite)/[0-9a-f]{64}|rsk_[0-9]+_[0-9a-f]{64}" "${LOGS[@]}"; then
  bad "a server log contains one-time links or API keys"
else ok "the server logs have no one-time links or API keys"; fi

if [[ $INTEROP == 1 ]]; then
  echo "== interop: same virtual eUICC against osmo-smdpp"
  OSMO=${OSMO_SMDPP:?set OSMO_SMDPP to a pySim checkout}
  PY=${PYTHON:-python3}
  kill "$SERVER_PID"; wait "$SERVER_PID" 2>/dev/null || true; SERVER_PID=""
  mkdir -p "$WORK/osmo/smdpp-data/upp"
  cp -r "$WORK/pki/osmo-certs" "$WORK/osmo/smdpp-data/certs"
  # osmo-smdpp decodes the whole UPP with pySim's SAIP decoder: use one of its sample UPPs
  cp "$OSMO/smdpp-data/upp/${OSMO_UPP:-TS48V1-A-UNIQUE.der}" "$WORK/osmo/smdpp-data/upp/OSMOTEST.der"
  ( cd "$WORK/osmo" && exec "$PY" "$OSMO/osmo-smdpp.py" -H 127.0.0.1 -p "$PORT" --smdp-address "$ADDR" -m > "$WORK/osmo.log" 2>&1 ) &
  SERVER_PID=$!
  # first start generates DH parameters (can take a while)
  for _ in $(seq 600); do
    curl -sk -o /dev/null "https://$ADDR/" && break
    kill -0 "$SERVER_PID" 2>/dev/null || { tail -5 "$WORK/osmo.log" >&2; break; }
    sleep 0.5
  done
  newcard o1 >/dev/null
  out=$(lpac o1 profile download -a "LPA:1\$$ADDR\$OSMOTEST")
  check "download from osmo-smdpp" 0 "$(echo "$out" | code_of)"
  out=$(lpac o1 notification process -a -r)
  check "notifications to osmo-smdpp" 0 "$(echo "$out" | code_of)"
  n=$("$VE" card show "$WORK/o1" --json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d["profiles"]), len(d["notifications"]))')
  check "profile from osmo-smdpp installed, notifications delivered" "1 0" "$n"
fi

if [[ -n "${CAPTURE_OUT:-}" ]]; then
  # ES10 traffic of real lpac runs, for crates/rsp-server/tests/captured_traffic.rs
  mkdir -p "$CAPTURE_OUT"
  cp "$WORK/trace-c1.txt" "$CAPTURE_OUT/rsp-server-lpac.trace"
  [[ -f "$WORK/trace-o1.txt" ]] && cp "$WORK/trace-o1.txt" "$CAPTURE_OUT/osmo-smdpp-lpac.trace"
  echo "captures written to $CAPTURE_OUT"
fi

echo
echo "== $pass passed, $fail failed"
[[ $fail == 0 ]]
