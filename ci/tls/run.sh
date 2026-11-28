#!/usr/bin/env bash
# End-to-end VeNCrypt/TLS (no real screen: empty Xvnc and test-pattern).
#  1. openvnc (client) x TigerVNC's Xvnc with -SecurityTypes X509Vnc
#  2. openvnc (client) x openvnc-server --require-tls --pairing
# Usage: BIN=.../openvnc-server CLI=.../openvnc bash ci/tls/run.sh
set -euo pipefail
BIN=${BIN:-target/release/openvnc-server}
CLI=${CLI:-target/release/openvnc}
S=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$S"' EXIT
fail() { echo "FAILED: $*"; exit 1; }

FP=$("$BIN" --state-dir "$S" fingerprint)
echo "fingerprint: $FP"

# 1. TigerVNC Xvnc with the same certificate
echo secret1 | vncpasswd -f > "$S/pw"
Xvnc :7 -geometry 320x200 -SecurityTypes X509Vnc -X509Cert "$S/server.crt" \
  -X509Key "$S/server.key" -PasswordFile "$S/pw" >"$S/xvnc.log" 2>&1 &
sleep 2
echo secret1 | "$CLI" info 127.0.0.1:7 --pin "$FP" --password-stdin | tee "$S/o"
grep -q "TLS 1.3" "$S/o" || fail "Xvnc X509Vnc"
echo secret1 | "$CLI" info 127.0.0.1:7 --password-stdin && fail "accepted without TLS"
echo other | "$CLI" info 127.0.0.1:7 --pin "$FP" --password-stdin && fail "wrong password accepted"
# change the first byte (if it is already 00, use ff)
BAD="00${FP:2}"; [ "$BAD" = "$FP" ] && BAD="ff${FP:2}"
echo secret1 | "$CLI" info 127.0.0.1:7 --pin "$BAD" --password-stdin && fail "wrong pin accepted"

# 2. reference server with pairing
OUT=$("$BIN" --state-dir "$S" pair add ci)
ID=$(awk '/^device:/{print $2}' <<<"$OUT")
TOK=$(awk '/^token/{print $2}' <<<"$OUT")
"$BIN" --state-dir "$S" --listen 127.0.0.1:5977 --require-tls --pairing >"$S/srv.log" 2>&1 &
sleep 1
echo "$TOK" | "$CLI" info 127.0.0.1::5977 --pin "$FP" --user "$ID" --password-stdin | tee "$S/o"
grep -q "X509Plain" "$S/o" || fail "paired device"
echo "$TOK" | "$CLI" screenshot 127.0.0.1::5977 --pin "$FP" --user "$ID" --password-stdin -o "$S/s.png"
"$BIN" --state-dir "$S" pair revoke "$ID"
echo "$TOK" | "$CLI" info 127.0.0.1::5977 --pin "$FP" --user "$ID" --password-stdin && fail "revoked device accepted"
grep -q '"reason":"revoked"' "$S/audit.log" || fail "audit log has no revocation"
echo "OK: VeNCrypt with Xvnc and with the reference server"
