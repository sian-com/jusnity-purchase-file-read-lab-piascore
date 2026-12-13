#!/usr/bin/env bash
# main ブランチ（脆弱な構成）専用：4つの層の欠陥を、無害なテスト入力とダミーファイルだけで再現する。
# 127.0.0.1 の演習環境以外（第三者が管理するシステム）には絶対に実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-25280}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

psql_q() {
  docker compose exec -T db psql -U postgres -d store_lab -v ON_ERROR_STOP=1 -t -A -c "$1"
}

# 期待するステータスと本文の目印を1件ずつ確かめる GET
expect_get() {
  local label="$1" want_code="$2" want_marker="$3" token="$4" path="$5"
  local code
  if [[ -n "$token" ]]; then
    code="$(curl -sS -o "$TMP_DIR/body" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${token}" "${BASE_URL}${path}")"
  else
    code="$(curl -sS -o "$TMP_DIR/body" -w '%{http_code}' -m 5 "${BASE_URL}${path}")"
  fi
  if [[ "$code" != "$want_code" ]]; then
    echo "FAIL: ${label}: expected HTTP ${want_code}, got ${code}" >&2
    exit 1
  fi
  if [[ -n "$want_marker" ]] && ! grep -qF -- "$want_marker" "$TMP_DIR/body"; then
    echo "FAIL: ${label}: marker '${want_marker}' not found in response" >&2
    exit 1
  fi
  echo "  REPRODUCED ${label}: HTTP ${code}${want_marker:+ (contains '${want_marker}')}"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-purchase-file-read-lab" and d.get("variant")=="vulnerable-main" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-purchase-file-read-lab (vulnerable-main) did not become ready on ${BASE_URL}" >&2
  exit 1
fi
start_max_id="$(psql_q "SELECT coalesce(max(log_id), 0) FROM access_audit_logs;")"

echo "=== [1] Layer 1: delivery endpoint returns files without checking the purchase record ==="
# 正常系：自分の支払い済み注文 1001 で、購入した楽譜 s-001 を受け取る
expect_get "own purchased score (order 1001)" 200 "SCORE-S-001" tok_lab_aoi "/api/orders/1001/download?key=scores/s-001.txt"
# ../ を使わず、同じ保存領域の別ディレクトリを正規のキー形式で指定するだけで届く
expect_get "other buyer's receipt via own order" 200 "RECEIPT-1002" tok_lab_aoi "/api/orders/1001/download?key=receipts/dummy_receipt_1002.txt"
expect_get "seller's license document" 200 "LICENSE-DOC-S-002" tok_lab_aoi "/api/orders/1001/download?key=licenses/dummy_license_s-002.txt"
expect_get "database backup fragment" 200 "BACKUP-2017" tok_lab_aoi "/api/orders/1001/download?key=backups/dummy_backup_2017.sql"
expect_get "application log" 200 "register_failed" tok_lab_aoi "/api/orders/1001/download?key=logs/app.log"
# 他人の注文番号・未払いの注文・購入していない楽譜でも通る
expect_get "another member's order 1001" 200 "SCORE-S-001" tok_lab_bravo "/api/orders/1001/download?key=scores/s-001.txt"
expect_get "unpaid order 1003" 200 "SCORE-S-003" tok_lab_aoi "/api/orders/1003/download?key=scores/s-003.txt"
expect_get "unpurchased score via order 1001" 200 "SCORE-S-002" tok_lab_aoi "/api/orders/1001/download?key=scores/s-002.txt"

echo "=== [2] Layer 2: failed registration writes the plaintext password into the readable app log ==="
fail_pw="Repro-Fail-$(date +%s)-$RANDOM"
code="$(curl -sS -o "$TMP_DIR/reg.json" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' \
  -d "{\"email\":\"aoi@example.invalid\",\"display_name\":\"lab duplicate\",\"password\":\"${fail_pw}\"}" \
  "${BASE_URL}/api/register")"
if [[ "$code" != "409" ]]; then
  echo "FAIL: expected duplicate registration to fail with 409, got ${code}" >&2
  exit 1
fi
expect_get "fresh plaintext password readable via delivery endpoint" 200 "$fail_pw" tok_lab_aoi "/api/orders/1001/download?key=logs/app.log"
if ! docker compose exec -T api grep -qF -- "$fail_pw" /srv/store-data/logs/app.log; then
  echo "FAIL: expected the plaintext test password in /srv/store-data/logs/app.log" >&2
  exit 1
fi
for seeded in Chika-Plain-2024 Daichi-Plain-2024 Hiro-Plain-2024; do
  if ! docker compose exec -T api grep -qF -- "$seeded" /srv/store-data/logs/app.log; then
    echo "FAIL: expected seeded plaintext '${seeded}' to remain in the existing log" >&2
    exit 1
  fi
done
flagged="$(psql_q "SELECT count(*) FROM members WHERE password_reset_required;")"
if [[ "$flagged" != "0" ]]; then
  echo "FAIL: expected no member to be flagged for password reset on main, got ${flagged}" >&2
  exit 1
fi
echo "  REPRODUCED: plaintext passwords remain in the log (3 seeded entries + 1 fresh) and no affected member is flagged."

echo "=== [3] Layer 3: legacy unsalted fast hash for new and existing members ==="
new_email="repro-$(date +%s)-$RANDOM@example.invalid"
new_pw="Repro-New-$RANDOM-Pass"
code="$(curl -sS -o "$TMP_DIR/reg2.json" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' \
  -d "{\"email\":\"${new_email}\",\"display_name\":\"lab new\",\"password\":\"${new_pw}\"}" \
  "${BASE_URL}/api/register")"
if [[ "$code" != "201" ]]; then
  echo "FAIL: expected new registration to succeed with 201, got ${code}" >&2
  exit 1
fi
row="$(psql_q "SELECT password_scheme || '|' || password_hash FROM members WHERE email = '${new_email}';")"
want="legacy_sha1|$(python3 -c 'import hashlib,sys; print(hashlib.sha1(sys.argv[1].encode()).hexdigest())' "$new_pw")"
if [[ "$row" != "$want" ]]; then
  echo "FAIL: expected new member to be stored as unsalted SHA-1 (${want}), got ${row}" >&2
  exit 1
fi
echo "  REPRODUCED: new registration stored as legacy_sha1 (unsalted, equals SHA-1 of the test password)."
same="$(psql_q "SELECT count(DISTINCT password_hash) FROM members WHERE email IN ('fumi@example.invalid','goro@example.invalid');")"
if [[ "$same" != "1" ]]; then
  echo "FAIL: expected two members with the same password to share one hash value, got ${same} distinct" >&2
  exit 1
fi
echo "  REPRODUCED: two members with the same password have the identical stored value (no salt)."

login_code() {
  curl -sS -o "$TMP_DIR/login.json" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' \
    -d "{\"email\":\"$1\",\"password\":\"$2\"}" "${BASE_URL}/api/login"
}
code="$(login_code goro@example.invalid Shared-Lab-2026)"
scheme="$(psql_q "SELECT password_scheme FROM members WHERE email = 'goro@example.invalid';")"
if [[ "$code" != "200" || "$scheme" != "legacy_sha1" ]]; then
  echo "FAIL: expected legacy login to succeed and stay legacy_sha1 (code=${code}, scheme=${scheme})" >&2
  exit 1
fi
echo "  REPRODUCED: a successful login does not migrate the legacy hash (still legacy_sha1)."
psql_q "UPDATE members SET password_reset_required = TRUE WHERE email = 'fumi@example.invalid';" >/dev/null
code="$(login_code fumi@example.invalid Shared-Lab-2026)"
psql_q "UPDATE members SET password_reset_required = FALSE WHERE email = 'fumi@example.invalid';" >/dev/null
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected login to ignore password_reset_required on main, got ${code}" >&2
  exit 1
fi
echo "  REPRODUCED: a member flagged password_reset_required can still log in with the old password."
code="$(login_code emi@example.invalid Emi-Dormant-2019)"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected dormant legacy member (last login 2023) to log in on main, got ${code}" >&2
  exit 1
fi
echo "  REPRODUCED: a dormant legacy row (last login before 2025-01-01) is still usable without reset."

echo "=== [4] Layer 4: delivery access is not recorded and old records are purged quickly ==="
dl_rows="$(psql_q "SELECT count(*) FROM access_audit_logs WHERE log_id > ${start_max_id} AND (event_type <> 'login' OR order_id IS NOT NULL);")"
if [[ "$dl_rows" != "0" ]]; then
  echo "FAIL: expected no delivery audit rows on main, got ${dl_rows}" >&2
  exit 1
fi
old_rows="$(psql_q "SELECT count(*) FROM access_audit_logs WHERE target_ref IN ('seed:login-30d','seed:login-200d','seed:login-364d');")"
recent_rows="$(psql_q "SELECT count(*) FROM access_audit_logs WHERE target_ref = 'seed:login-2d';")"
if [[ "$old_rows" != "0" || "$recent_rows" != "1" ]]; then
  echo "FAIL: expected 30d/200d/364d seed records purged and 2d kept (old=${old_rows}, recent=${recent_rows})" >&2
  exit 1
fi
echo "  REPRODUCED: 9 delivery requests left 0 audit rows; records older than 3 days were purged at startup."

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
