#!/usr/bin/env bash
# solution ブランチ（多層修正済み）専用：4つの層の修正を1件ずつ厳密に検証する。
# 何度流しても同じ結果になるよう、層3の検証に使う会員は毎回テスト用の状態に戻してから確かめる。
# 127.0.0.1 の演習環境以外（第三者が管理するシステム）には絶対に実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-25280}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL

TMP_DIR="$(mktemp -d)"
# [1b] で一時的に入れる「scores/ の外を指す楽譜と注文」（途中で失敗しても消す）
PROBE_ORDERS="1904,1905"
PROBE_SCORES="'s-lab-outside-1','s-lab-outside-2'"
cleanup_probes() {
  docker compose exec -T db psql -U postgres -d store_lab -q -c \
    "DELETE FROM orders WHERE order_id IN (${PROBE_ORDERS}); DELETE FROM scores WHERE score_id IN (${PROBE_SCORES});" >/dev/null 2>&1 || true
}
trap 'cleanup_probes; rm -rf "$TMP_DIR"' EXIT

psql_q() {
  docker compose exec -T db psql -U postgres -d store_lab -v ON_ERROR_STOP=1 -t -A -c "$1"
}

wait_ready() {
  local ok=0
  for _ in $(seq 1 40); do
    resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
    if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-purchase-file-read-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
      ok=1
      break
    fi
    sleep 1
  done
  if [[ "$ok" -ne 1 ]]; then
    echo "ERROR: jusnity-purchase-file-read-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
    exit 1
  fi
}

# api コンテナのファイルシステム全体（/proc・/sys・/dev を除き、/dev/shm は含める）を root で全文検索する。
# 探す文字列は標準入力で渡す（プロセスの引数に残さない）。最後に完了の目印と grep の終了コードを出し、
# docker compose exec 自体の失敗（api の停止など）を「見つからない」と取り違えないようにする。
scan_container() {
  printf '%s\n' "$1" | docker compose exec -T -u 0 api sh -c '
    set --
    for d in /* /dev/shm; do
      case "$d" in /proc|/sys|/dev) continue ;; esac
      [ -L "$d" ] && continue
      [ -e "$d" ] || continue
      set -- "$@" "$d"
    done
    grep -rlsF -f - -- "$@"
    echo "__SCAN_DONE__ rc=$?"
  '
}

# コンテナ内のファイル・コンテナの標準出力・DB の全体に、指定した文字列が1つも無いことを確かめる
assert_nowhere() {
  local marker="$1" label="$2" out hits
  set +e
  out="$(scan_container "$marker")"
  set -e
  hits="$(grep -v '^__SCAN_DONE__ ' <<<"$out" || true)"
  if [[ -n "$hits" ]]; then
    echo "FAIL: ${label} found in api container files: ${hits}" >&2
    exit 1
  fi
  if ! grep -q '^__SCAN_DONE__ rc=1$' <<<"$out"; then
    echo "FAIL: could not search the whole api container for ${label} (scan output: ${out:-<none>})" >&2
    exit 1
  fi
  # pipefail と grep -q の組み合わせで見落とさないよう、いったんファイルに書いてから探す
  docker compose logs --no-color api > "$TMP_DIR/api_stdout.txt" 2>&1
  if grep -qF -- "$marker" "$TMP_DIR/api_stdout.txt"; then
    echo "FAIL: ${label} found in api container stdout/stderr" >&2
    exit 1
  fi
  docker compose exec -T db pg_dump -U postgres -d store_lab > "$TMP_DIR/db_dump.sql"
  if [[ ! -s "$TMP_DIR/db_dump.sql" ]] || grep -qF -- "$marker" "$TMP_DIR/db_dump.sql"; then
    echo "FAIL: ${label} found in the database dump (or the dump is empty)" >&2
    exit 1
  fi
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
wait_ready
start_max_id="$(psql_q "SELECT coalesce(max(log_id), 0) FROM access_audit_logs;")"

echo "=== [1] Layer 1: delivery returns only the purchased score of the member's own paid order ==="
python3 - <<'PY'
import json, os, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
MARKERS = ("SCORE-S-001", "SCORE-S-002", "SCORE-S-003", "RECEIPT-1001", "RECEIPT-1002",
           "LICENSE-DOC-S-002", "BACKUP-2017", "register_failed", "app_started", "REDACTED")

def get(path, token=None):
    req = urllib.request.Request(BASE + path)
    if token is not None:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace"), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), {k.lower(): v for k, v in e.headers.items()}

allowed = [
    ("tok_lab_aoi", "/api/orders/1001/download?key=scores/s-001.txt", "SCORE-S-001"),
    ("tok_lab_aoi", "/api/orders/1001/download", "SCORE-S-001"),
    ("tok_lab_bravo", "/api/orders/1002/download?key=scores/s-002.txt", "SCORE-S-002"),
]
for tok, path, marker in allowed:
    st, body, hdr = get(path, tok)
    if st != 200 or body.splitlines()[0] != marker:
        sys.exit(f"FAIL: expected 200 with {marker} for {tok} {path}, got {st} {body[:80]!r}")
    if [m for m in MARKERS if m in body and m != marker]:
        sys.exit(f"FAIL: unexpected extra content for {path}")
    if "no-store" not in hdr.get("cache-control", ""):
        sys.exit(f"FAIL: missing Cache-Control: no-store for {path}")

denied = [
    ("tok_lab_aoi", "/api/orders/1001/download?key=receipts/dummy_receipt_1002.txt"),
    ("tok_lab_aoi", "/api/orders/1001/download?key=receipts/dummy_receipt_1001.txt"),
    ("tok_lab_aoi", "/api/orders/1001/download?key=licenses/dummy_license_s-002.txt"),
    ("tok_lab_aoi", "/api/orders/1001/download?key=backups/dummy_backup_2017.sql"),
    ("tok_lab_aoi", "/api/orders/1001/download?key=logs/app.log"),
    ("tok_lab_aoi", "/api/orders/1001/download?key=scores/s-002.txt"),
    ("tok_lab_aoi", "/api/orders/1001/download?key=scores/./s-001.txt"),
    ("tok_lab_bravo", "/api/orders/1001/download?key=scores/s-001.txt"),
    ("tok_lab_aoi", "/api/orders/1003/download?key=scores/s-003.txt"),
    ("tok_lab_aoi", "/api/orders/9999/download?key=scores/s-001.txt"),
]
for tok, path in denied:
    st, body, _ = get(path, tok)
    if st not in (403, 404):
        sys.exit(f"FAIL: expected 403/404 for {tok} {path}, got {st}")
    if json.loads(body) != {"detail": "not_found"}:
        sys.exit(f"FAIL: unexpected deny body for {path}: {body[:120]!r}")
    if [m for m in MARKERS if m in body]:
        sys.exit(f"FAIL: file content leaked in deny response for {path}")

for tok in (None, "invalid_token_xyz"):
    st, body, _ = get("/api/orders/1001/download?key=scores/s-001.txt", tok)
    if st != 401 or json.loads(body) != {"detail": "authentication_required"}:
        sys.exit(f"FAIL: expected 401 authentication_required for token={tok}, got {st} {body[:80]!r}")

print(f"PASS [1]: {len(allowed)} purchased deliveries allowed; {len(denied)} out-of-scope requests denied with the same 404 body; 2 unauthenticated requests got 401.")
PY

echo "=== [1b] Layer 1: the scores/ allowlist holds even when a paid order's file_key points outside scores/ ==="
# 既存の注文はすべて scores/ の楽譜なので、key の照合だけで別ディレクトリの要求が止まり、許可リストの分岐まで届かない。
# そこで、file_key が scores/ の外を指す楽譜と aoi の支払い済み注文を一時的に入れ、許可リストだけで拒否されることを確かめる。
cleanup_probes
psql_q "INSERT INTO scores (score_id, title, file_key, price) VALUES
          ('s-lab-outside-1', 'verify outside allowlist', 'receipts/dummy_receipt_1002.txt', 1),
          ('s-lab-outside-2', 'verify outside allowlist', 'scores/../licenses/dummy_license_s-002.txt', 1);
        INSERT INTO orders (order_id, buyer_member_id, score_id, status) VALUES
          (1904, 1, 's-lab-outside-1', 'paid'),
          (1905, 1, 's-lab-outside-2', 'paid');" >/dev/null
python3 - <<'PY'
import json, os, sys, urllib.error, urllib.parse, urllib.request

BASE = os.environ["BASE_URL"]
MARKERS = ("RECEIPT-1002", "LICENSE-DOC-S-002", "SCORE-S-001", "SCORE-S-002", "SCORE-S-003")
probes = [(1904, "receipts/dummy_receipt_1002.txt"), (1905, "scores/../licenses/dummy_license_s-002.txt")]
n = 0
for oid, fkey in probes:
    for path in (f"/api/orders/{oid}/download?key={urllib.parse.quote(fkey, safe='/')}", f"/api/orders/{oid}/download"):
        req = urllib.request.Request(BASE + path, headers={"Authorization": "Bearer tok_lab_aoi"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                st, body = r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            st, body = e.code, e.read().decode("utf-8", "replace")
        if st != 404 or json.loads(body) != {"detail": "not_found"}:
            sys.exit(f"FAIL: expected 404 not_found for a paid order whose file_key is outside scores/ ({path}), got {st} {body[:80]!r}")
        if [m for m in MARKERS if m in body]:
            sys.exit(f"FAIL: file content leaked for {path}")
        n += 1
print(f"PASS [1b]: {n} requests for paid orders whose file_key points outside scores/ were denied by the allowlist.")
PY
cleanup_probes
left="$(psql_q "SELECT (SELECT count(*) FROM orders WHERE order_id IN (${PROBE_ORDERS})) + (SELECT count(*) FROM scores WHERE score_id IN (${PROBE_SCORES}));")"
if [[ "$left" != "0" ]]; then
  echo "FAIL: temporary allowlist probe rows were not removed (${left} left)" >&2
  exit 1
fi

echo "=== [2] Layer 2: no plaintext password in logs on the failure path; existing log scrubbed; affected members extracted ==="
fail_pw="Verify-Fail-$(date +%s)-$RANDOM"
code="$(curl -sS -o "$TMP_DIR/reg.json" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' \
  -d "{\"email\":\"aoi@example.invalid\",\"display_name\":\"lab duplicate\",\"password\":\"${fail_pw}\"}" \
  "${BASE_URL}/api/register")"
if [[ "$code" != "409" ]]; then
  echo "FAIL: expected duplicate registration to fail with 409, got ${code}" >&2
  exit 1
fi
# 大文字・小文字だけ違う表記（前後の空白つき）でも同じ会員とみなし、別の会員を作らない
fail_pw_case="Verify-Fail-Case-$(date +%s)-$RANDOM"
code="$(curl -sS -o "$TMP_DIR/reg_case.json" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' \
  -d "{\"email\":\" AOI@Example.INVALID \",\"display_name\":\"lab case duplicate\",\"password\":\"${fail_pw_case}\"}" \
  "${BASE_URL}/api/register")"
if [[ "$code" != "409" ]]; then
  echo "FAIL: expected a case-only variant of an existing email to fail with 409, got ${code}" >&2
  exit 1
fi
aoi_rows="$(psql_q "SELECT count(*) FROM members WHERE lower(btrim(email)) = 'aoi@example.invalid';")"
if [[ "$aoi_rows" != "1" ]]; then
  echo "FAIL: expected exactly one member for aoi@example.invalid regardless of case, got ${aoi_rows}" >&2
  exit 1
fi
assert_nowhere "$fail_pw" "fresh test password"
assert_nowhere "$fail_pw_case" "fresh test password (case variant)"
for seeded in Chika-Plain-2024 Daichi-Plain-2024 Hiro-Plain-2024; do
  assert_nowhere "$seeded" "seeded plaintext password"
done
docker compose exec -T api tail -n 50 /var/log/lab-app/app.log > "$TMP_DIR/app_log_tail.txt"
docker compose exec -T api cat /var/log/lab-app/legacy-app.log > "$TMP_DIR/legacy_log.txt"
python3 - "$TMP_DIR/app_log_tail.txt" "$TMP_DIR/legacy_log.txt" <<'PY'
import json, pathlib, sys
tail = [json.loads(l) for l in pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines() if l.strip()]
fails = [r for r in tail if r.get("event") == "register_failed"]
if not fails:
    sys.exit("FAIL: the failed registration is no longer logged at all (expected a redacted entry)")
last = fails[-1]["request_body"]
if last.get("password") != "[REDACTED]" or last.get("email") != "a***@example.invalid":
    sys.exit(f"FAIL: failure log entry is not redacted/masked: {last}")
legacy = [json.loads(l) for l in pathlib.Path(sys.argv[2]).read_text(encoding="utf-8").splitlines() if l.strip()]
red = [r for r in legacy if r.get("event") == "register_failed"]
if len(red) != 3 or any(r["request_body"].get("password") != "[REDACTED]" for r in red):
    sys.exit(f"FAIL: expected 3 redacted entries in the moved legacy log, got {red}")
print("  log entries: failure path logged with password=[REDACTED]; legacy log has 3 redacted entries.")
PY
if docker compose exec -T api test -e /srv/store-data/logs/app.log; then
  echo "FAIL: the old log still exists inside the delivery storage (/srv/store-data/logs/app.log)" >&2
  exit 1
fi
findings="$(psql_q "SELECT count(*) || '|' || string_agg(coalesce(member_id::text, '-'), ',' ORDER BY email) FROM credential_exposure_findings;")"
if [[ "$findings" != "3|3,4,-" ]]; then
  echo "FAIL: expected 3 findings (members 3, 4 and one unregistered email), got ${findings}" >&2
  exit 1
fi
flagged="$(psql_q "SELECT string_agg(member_id::text, ',' ORDER BY member_id) FROM members WHERE member_id IN (3, 4) AND password_reset_required AND password_hash IS NULL;")"
if [[ "$flagged" != "3,4" ]]; then
  echo "FAIL: expected members 3 and 4 to require a password reset with no stored hash, got ${flagged}" >&2
  exit 1
fi
echo "PASS [2]: no plaintext anywhere (files, stdout, DB); old log scrubbed and moved out of storage; 3 findings and 2 members flagged."

echo "=== [3] Layer 3: Argon2id for new members, migration on login, forced reset for rows that cannot migrate ==="
login() {
  curl -sS -o "$TMP_DIR/login.json" -w '%{http_code}' -m 10 -H 'Content-Type: application/json' \
    -d "{\"email\":\"$1\",\"password\":\"$2\"}" "${BASE_URL}/api/login"
}
expect_login() {
  local email="$1" pw="$2" want="$3" code
  code="$(login "$email" "$pw")"
  if [[ "$code" != "$want" ]]; then
    echo "FAIL: login ${email} expected ${want}, got ${code}: $(cat "$TMP_DIR/login.json")" >&2
    exit 1
  fi
  if [[ "$want" == "200" ]] && ! python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if str(d.get("token","")).startswith("sess_") else 1)' "$TMP_DIR/login.json"; then
    echo "FAIL: login ${email} returned 200 without a session token" >&2
    exit 1
  fi
  if [[ "$want" != "200" ]] && grep -q '"token"' "$TMP_DIR/login.json"; then
    echo "FAIL: login ${email} returned a token on HTTP ${code}" >&2
    exit 1
  fi
}

suffix="$(date +%s)-$RANDOM"
new_pw="Verify-New-${suffix}"
for who in a b; do
  code="$(curl -sS -o "$TMP_DIR/reg_${who}.json" -w '%{http_code}' -m 10 -H 'Content-Type: application/json' \
    -d "{\"email\":\"verify-${who}-${suffix}@example.invalid\",\"display_name\":\"lab new\",\"password\":\"${new_pw}\"}" \
    "${BASE_URL}/api/register")"
  if [[ "$code" != "201" ]]; then
    echo "FAIL: expected registration to succeed with 201, got ${code}" >&2
    exit 1
  fi
done
rows="$(psql_q "SELECT string_agg(password_scheme || '|' || password_hash, E'\n' ORDER BY email) FROM members WHERE email IN ('verify-a-${suffix}@example.invalid', 'verify-b-${suffix}@example.invalid');")"
python3 - "$new_pw" "$rows" <<'PY'
import hashlib, sys
pw, rows = sys.argv[1], sys.argv[2].splitlines()
if len(rows) != 2:
    sys.exit(f"FAIL: expected 2 new rows, got {rows}")
hashes = []
for r in rows:
    scheme, h = r.split("|", 1)
    if scheme != "argon2id" or not h.startswith("$argon2id$"):
        sys.exit(f"FAIL: new member not stored with Argon2id: {scheme} {h[:20]}")
    if pw in h or h in {hashlib.sha1(pw.encode()).hexdigest(), hashlib.sha256(pw.encode()).hexdigest(), hashlib.md5(pw.encode()).hexdigest()}:
        sys.exit("FAIL: new member hash is a fast hash or contains the password")
    hashes.append(h)
if hashes[0] == hashes[1]:
    sys.exit("FAIL: two members with the same password got the same stored value (no salt)")
print("  new registrations: argon2id with a per-row salt (same password -> different values).")
PY
expect_login "verify-a-${suffix}@example.invalid" "$new_pw" 200
expect_login "verify-a-${suffix}@example.invalid" "wrong-${new_pw}" 401
# 大文字の表記で登録し直せず（409）、大文字の表記のログインは同じ会員になる
code="$(curl -sS -o "$TMP_DIR/reg_upper.json" -w '%{http_code}' -m 10 -H 'Content-Type: application/json' \
  -d "{\"email\":\"VERIFY-A-${suffix}@EXAMPLE.INVALID\",\"display_name\":\"lab upper\",\"password\":\"Other-${new_pw}\"}" \
  "${BASE_URL}/api/register")"
if [[ "$code" != "409" ]]; then
  echo "FAIL: expected an upper-case variant of a new member's email to fail with 409, got ${code}" >&2
  exit 1
fi
same_id="$(psql_q "SELECT member_id FROM members WHERE email = 'verify-a-${suffix}@example.invalid';")"
expect_login "VERIFY-A-${suffix}@Example.Invalid" "$new_pw" 200
if ! python3 -c 'import json,sys; sys.exit(0 if str(json.load(open(sys.argv[1])).get("member_id")) == sys.argv[2] else 1)' "$TMP_DIR/login.json" "$same_id"; then
  echo "FAIL: login with an upper-case email did not resolve to the same member (${same_id}): $(cat "$TMP_DIR/login.json")" >&2
  exit 1
fi
expect_login "VERIFY-A-${suffix}@Example.Invalid" "Other-${new_pw}" 401
echo "  email case: case-only variants cannot register a second member; login resolves to the same member."

# テスト用の状態に戻す：goro を旧方式（SHA-1）の最近使われた行、fumi を再設定必須の行にする
psql_q "UPDATE members SET password_hash = '7a34fbfae6e518c82428263f821f68e594dbbe87', password_scheme = 'legacy_sha1', password_reset_required = FALSE, password_migrated_at = NULL, last_login_at = '2026-11-12 10:00:00+09' WHERE email = 'goro@example.invalid';" >/dev/null
psql_q "UPDATE members SET password_reset_required = TRUE WHERE email = 'fumi@example.invalid';" >/dev/null

expect_login goro@example.invalid "Wrong-Shared-Lab-2026" 401
scheme="$(psql_q "SELECT password_scheme FROM members WHERE email = 'goro@example.invalid';")"
if [[ "$scheme" != "legacy_sha1" ]]; then
  echo "FAIL: a failed login must not change the stored scheme (got ${scheme})" >&2
  exit 1
fi
expect_login goro@example.invalid "Shared-Lab-2026" 200
row="$(psql_q "SELECT password_scheme || '|' || left(password_hash, 10) || '|' || (password_migrated_at IS NOT NULL) FROM members WHERE email = 'goro@example.invalid';")"
if [[ "$row" != 'argon2id|$argon2id$|true' ]]; then
  echo "FAIL: expected goro to be re-hashed to argon2id on successful login, got ${row}" >&2
  exit 1
fi
expect_login goro@example.invalid "Shared-Lab-2026" 200
expect_login goro@example.invalid "Wrong-Shared-Lab-2026" 401
echo "  migration: legacy_sha1 -> argon2id on successful login (failed login does not migrate)."

expect_login fumi@example.invalid "Shared-Lab-2026" 403
if ! python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])) == {"detail": "password_reset_required"} else 1)' "$TMP_DIR/login.json"; then
  echo "FAIL: unexpected body for reset-required login: $(cat "$TMP_DIR/login.json")" >&2
  exit 1
fi
psql_q "UPDATE members SET password_reset_required = FALSE WHERE email = 'fumi@example.invalid';" >/dev/null
expect_login emi@example.invalid "Emi-Dormant-2019" 403
expect_login chika@example.invalid "Chika-Plain-2024" 403
remaining="$(psql_q "SELECT count(*) FROM members WHERE password_scheme = 'legacy_sha1' AND NOT password_reset_required AND (last_login_at IS NULL OR last_login_at < '2025-01-01');")"
emi="$(psql_q "SELECT password_reset_required || '|' || (password_hash IS NULL) FROM members WHERE email = 'emi@example.invalid';")"
if [[ "$remaining" != "0" || "$emi" != "true|true" ]]; then
  echo "FAIL: dormant legacy rows must require a reset (remaining=${remaining}, emi=${emi})" >&2
  exit 1
fi
echo "PASS [3]: argon2id on register, re-hash on legacy login, 403 password_reset_required for flagged/dormant/exposed rows."

echo "=== [4] Layer 4: every delivery decision is recorded and kept for at least 365 days ==="
psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT event_type, actor_member_id, order_id, target_ref, decision, reason FROM access_audit_logs WHERE log_id > ${start_max_id} AND event_type = 'delivery' ORDER BY log_id) t;" > "$TMP_DIR/delivery_audit.json"
python3 - "$TMP_DIR/delivery_audit.json" <<'PY'
import json, pathlib, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
expected = [
    (1, 1001, "order:1001:key:scores/s-001.txt", "allowed", "purchased"),
    (1, 1001, "order:1001:key:-", "allowed", "purchased"),
    (2, 1002, "order:1002:key:scores/s-002.txt", "allowed", "purchased"),
    (1, 1001, "order:1001:key:receipts/dummy_receipt_1002.txt", "denied", "key_not_purchased"),
    (1, 1001, "order:1001:key:receipts/dummy_receipt_1001.txt", "denied", "key_not_purchased"),
    (1, 1001, "order:1001:key:licenses/dummy_license_s-002.txt", "denied", "key_not_purchased"),
    (1, 1001, "order:1001:key:backups/dummy_backup_2017.sql", "denied", "key_not_purchased"),
    (1, 1001, "order:1001:key:logs/app.log", "denied", "key_not_purchased"),
    (1, 1001, "order:1001:key:scores/s-002.txt", "denied", "key_not_purchased"),
    (1, 1001, "order:1001:key:scores/./s-001.txt", "denied", "key_not_purchased"),
    (2, 1001, "order:1001:key:scores/s-001.txt", "denied", "not_owner_or_not_found"),
    (1, 1003, "order:1003:key:scores/s-003.txt", "denied", "not_paid"),
    (1, 9999, "order:9999:key:scores/s-001.txt", "denied", "not_owner_or_not_found"),
    (None, 1001, "order:1001:key:scores/s-001.txt", "denied", "unauthenticated"),
    (None, 1001, "order:1001:key:scores/s-001.txt", "denied", "unauthenticated"),
    (1, 1904, "order:1904:key:receipts/dummy_receipt_1002.txt", "denied", "outside_allowlist"),
    (1, 1904, "order:1904:key:-", "denied", "outside_allowlist"),
    (1, 1905, "order:1905:key:scores/../licenses/dummy_license_s-002.txt", "denied", "outside_allowlist"),
    (1, 1905, "order:1905:key:-", "denied", "outside_allowlist"),
]
actual = [(r["actor_member_id"], r["order_id"], r["target_ref"], r["decision"], r["reason"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: delivery audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
print(f"  delivery audit: all {len(actual)} requests of steps [1] and [1b] recorded 1-to-1 (3 allowed, 16 denied, 4 of them outside_allowlist).")
PY
audit_dump="$(psql_q "SELECT coalesce(string_agg(coalesce(target_ref,'') || ' ' || coalesce(reason,''), E'\n'), '') FROM access_audit_logs;")"
for secret in tok_lab_ sess_ invalid_token_xyz Shared-Lab-2026 Emi-Dormant-2019 Chika-Plain-2024 "$fail_pw" "$new_pw"; do
  if grep -qF -- "$secret" <<<"$audit_dump"; then
    echo "FAIL: secret-like value '${secret}' found in access_audit_logs" >&2
    exit 1
  fi
done
retention="$(docker compose exec -T api printenv AUDIT_RETENTION_DAYS)"
if [[ ! "$retention" =~ ^[0-9]+$ || "$retention" -lt 365 ]]; then
  echo "FAIL: AUDIT_RETENTION_DAYS must be >= 365, got ${retention}" >&2
  exit 1
fi
echo "  restarting api to confirm the startup tasks keep old records and are idempotent..."
docker compose restart api >/dev/null 2>&1
wait_ready
seeds="$(psql_q "SELECT string_agg(target_ref, ',' ORDER BY target_ref) FROM access_audit_logs WHERE target_ref LIKE 'seed:%';")"
if [[ "$seeds" != "seed:login-200d,seed:login-2d,seed:login-30d,seed:login-364d" ]]; then
  echo "FAIL: expected the 2d/30d/200d/364d records to survive startup purge, got ${seeds}" >&2
  exit 1
fi
after="$(psql_q "SELECT (SELECT count(*) FROM credential_exposure_findings) || '|' || (SELECT count(*) FROM members WHERE password_scheme = 'legacy_sha1' AND (last_login_at IS NULL OR last_login_at < '2025-01-01') AND NOT password_reset_required);")"
if [[ "$after" != "3|0" ]]; then
  echo "FAIL: startup tasks are not idempotent after restart (findings|dormant legacy = ${after})" >&2
  exit 1
fi
echo "PASS [4]: 1-to-1 delivery audit without secrets; retention ${retention} days; 2d/30d/200d/364d records survive a restart."

echo "=== [5] Isolation: host bindings, non-root api, storage read-only except logs/, no API schema ==="
python3 - "$PORT" "$(docker compose ps -q db)" "$(docker compose ps -q api)" "$(docker compose ps -q gateway)" <<'PY'
import json, subprocess, sys
port, *cids = sys.argv[1:]
if any(not c for c in cids):
    sys.exit("FAIL: a service container is not running")
published = []
for cid in cids:
    ports = json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)) or {}
    for _, binds in ports.items():
        for b in binds or []:
            published.append((b.get("HostIp"), b.get("HostPort")))
if published != [("127.0.0.1", port)]:
    sys.exit(f"FAIL: expected exactly one published port 127.0.0.1:{port}, got {published}")
PY
pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 is running as root (uid=${pid1_uid})" >&2
  exit 1
fi
# logs/ は起動時に既存ログを伏せ字にして移し、元のファイルを消すため、アプリに書き込みを許している（受け渡しはしない）。
# それ以外の保存領域（直下と scores/・receipts/・licenses/・backups/）にアプリが書き込めないことを確かめる。
for dir in /srv/store-data /srv/store-data/scores /srv/store-data/receipts /srv/store-data/licenses /srv/store-data/backups; do
  if docker compose exec -T api sh -c 'touch "$1/write_probe" 2>/dev/null' sh "$dir"; then
    docker compose exec -T -u 0 api rm -f "$dir/write_probe"
    echo "FAIL: api can write into the delivery storage (${dir})" >&2
    exit 1
  fi
done
leftover="$(docker compose exec -T -u 0 api find /srv/store-data/logs -mindepth 1 -print)"
if [[ -n "$leftover" ]]; then
  echo "FAIL: files remain in the writable storage directory logs/: ${leftover}" >&2
  exit 1
fi
oa_code="$(curl -s -o /dev/null -w '%{http_code}' -m 3 "${BASE_URL}/openapi.json")"
if [[ "$oa_code" != "404" ]]; then
  echo "FAIL: expected /openapi.json to return 404, got ${oa_code}" >&2
  exit 1
fi
echo "PASS [5]: only 127.0.0.1:${PORT} is published; api runs as uid ${pid1_uid}; storage is read-only for the app except logs/ (startup cleanup only, now empty); no API schema."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
