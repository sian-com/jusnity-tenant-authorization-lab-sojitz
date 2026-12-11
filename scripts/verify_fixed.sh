#!/usr/bin/env bash
# solution ブランチ（4層修正済みの参考解）を、層ごとに独立して検証する。
# どれか1層の修正を戻すと、その層の検査で終了コード 1 になる。正常系（自組織の閲覧・CSV・解除）も確かめる。
# 参考解専用の厳密な検査（variant・拒否時の本文・decision と target_ref の文字列・DB 権限まで完全一致）。
# 自分の修正を確かめるときは、書き方に依存しない scripts/check_fix.sh を使う。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-20940}"
BASE_URL="http://127.0.0.1:${PORT}"
BF="blocked_address_search"
EF="member_bulk_export"

TMP_DIR="$(mktemp -d)"
GATE_TOGGLED=0

psql_admin() {
  docker compose exec -T db psql -U postgres -d lab_portal -v ON_ERROR_STOP=1 -t -A -c "$1"
}

restore_seed() {
  psql_admin "INSERT INTO blocked_addresses (block_id, tenant_id, member_id, email, bounce_reason, blocked_at) VALUES
    (102, 1, 2, 'hanako.sato@example.invalid', 'user_unknown', '2025-08-11 09:00:00+09'),
    (103, 1, 3, 'ichiro.suzuki@example.invalid', 'domain_not_found', '2025-08-18 09:00:00+09'),
    (203, 2, 7, 'aya.nakamura@example.invalid', 'user_unknown', '2025-08-19 09:00:00+09')
    ON CONFLICT (block_id) DO NOTHING;" > /dev/null
}

cleanup() {
  if [[ "$GATE_TOGGLED" -eq 1 ]]; then
    psql_admin "UPDATE feature_releases SET owner_review_status = 'approved' WHERE feature_key = '${BF}';" > /dev/null 2>&1 || true
    psql_admin "UPDATE feature_releases SET owner_review_status = 'pending' WHERE feature_key = '${EF}';" > /dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

# req <METHOD> <TOKEN|none|bad> <PATH> <NAME> : 本文を $TMP_DIR/NAME、ヘッダを NAME.hdr に保存し、HTTP ステータスを出力する
req() {
  local method="$1" tok="$2" path="$3" name="$4"
  local auth=()
  case "$tok" in
    none) ;;
    bad) auth=(-H "Authorization: Bearer invalid_token_xyz") ;;
    *) auth=(-H "Authorization: Bearer ${tok}") ;;
  esac
  curl -s -m 5 -X "$method" ${auth[@]+"${auth[@]}"} -D "$TMP_DIR/${name}.hdr" -o "$TMP_DIR/${name}" -w '%{http_code}' "${BASE_URL}${path}"
}

expect_code() {
  local got="$1" want="$2" label="$3"
  if [[ "$got" != "$want" ]]; then
    echo "FAIL: ${label}: expected HTTP ${want}, got ${got}" >&2
    exit 1
  fi
}

# expect_body <NAME> <JSON> : 本文が JSON として完全一致すること
expect_body() {
  python3 - "$TMP_DIR/$1" "$2" <<'PY'
import json, pathlib, sys
try:
    got = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception as exc:
    sys.exit(f"FAIL: {sys.argv[1]} is not JSON: {exc}")
want = json.loads(sys.argv[2])
if got != want:
    sys.exit(f"FAIL: body mismatch in {pathlib.Path(sys.argv[1]).name}: got={got} want={want}")
PY
}

# expect_ids <NAME> <ids comma> : JSON 一覧の block_id 並びが完全一致し、他組織のメールアドレスを含まないこと
expect_ids() {
  python3 - "$TMP_DIR/$1" "$2" <<'PY'
import json, pathlib, sys
OWN = {
    "101": "taro.yamada@example.invalid", "102": "hanako.sato@example.invalid", "103": "ichiro.suzuki@example.invalid",
    "201": "misaki.ito@example.invalid", "202": "kenta.watanabe@example.invalid", "203": "aya.nakamura@example.invalid",
    "301": "makoto.kobayashi@example.invalid", "302": "ai.kato@example.invalid",
}
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
want = [int(x) for x in sys.argv[2].split(",") if x]
d = json.loads(raw)
if set(d.keys()) != {"count", "items"}:
    sys.exit(f"FAIL: unexpected keys {set(d.keys())}")
ids = [x.get("block_id") for x in d["items"]]
if ids != want or d["count"] != len(want):
    sys.exit(f"FAIL: block_id list {ids} (count={d['count']}) != expected {want}")
for x in d["items"]:
    if set(x.keys()) != {"block_id", "member_code", "email", "bounce_reason", "blocked_at"}:
        sys.exit(f"FAIL: unexpected item keys {set(x.keys())}")
for bid, mail in OWN.items():
    if int(bid) not in want and mail in raw:
        sys.exit(f"FAIL: out-of-scope address {mail} leaked")
PY
}

expect_no_store() {
  if ! tr -d '\r' < "$TMP_DIR/$1.hdr" | grep -qi '^cache-control: no-store$'; then
    echo "FAIL: missing 'Cache-Control: no-store' on $1" >&2
    exit 1
  fi
}

row_exists() {
  psql_admin "SELECT count(*) FROM blocked_addresses WHERE block_id = $1;"
}

wait_ready() {
  local ok=0
  for _ in $(seq 1 40); do
    resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
    if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-tenant-authz-lab" and d.get("variant")=="hardened-solution" and d.get("tenants_seeded")==3 else 1)' 2>/dev/null; then
      ok=1
      break
    fi
    sleep 1
  done
  if [[ "$ok" -ne 1 ]]; then
    echo "ERROR: jusnity-tenant-authz-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
    exit 1
  fi
}

# app_db_denied <label> <SQL> : アプリ接続ロールで実行すると SQLSTATE 42501（権限不足）で拒否されること
app_db_denied() {
  docker compose exec -T api python3 - "$1" "$2" <<'PY'
import os, sys, psycopg
label, sql = sys.argv[1], sys.argv[2]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    try:
        with conn.cursor() as cur:
            cur.execute("BEGIN READ WRITE")
            cur.execute(sql)
            cur.execute("ROLLBACK")
    except psycopg.Error as exc:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        if exc.sqlstate != "42501":
            sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
        sys.exit(0)
    sys.exit(f"FAIL: {label} unexpectedly succeeded for the app DB role")
PY
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) and checking port exposure ==="
wait_ready
restore_seed
python3 - "$(docker compose ps -q api)" "$(docker compose ps -q db)" "$(docker compose ps -q gateway)" "$PORT" <<'PY'
import json, subprocess, sys
api, db, gw, port = sys.argv[1:5]
if not (api and db and gw):
    sys.exit("FAIL: api/db/gateway container not found in this compose project")
def ports(cid):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True))
for name, cid in (("api", api), ("db", db)):
    if any(v for v in ports(cid).values()):
        sys.exit(f"FAIL: {name} publishes host ports: {ports(cid)}")
b = ports(gw).get("8080/tcp") or []
if len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway is not bound strictly to 127.0.0.1:{port}: {ports(gw)}")
# api と db は internal ネットワークだけに接続し、外部へ通信できないこと
for name, cid in (("api", api), ("db", db)):
    nets = json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", cid], text=True))
    for net in nets:
        internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", net], text=True).strip()
        if internal != "true":
            sys.exit(f"FAIL: {name} is attached to non-internal network {net}")
PY
start_max_id="$(psql_admin "SELECT coalesce(max(log_id), 0) FROM admin_access_logs;")"
echo "PASS [0]: ready, only gateway is published on 127.0.0.1:${PORT}; api/db are on internal networks only."

echo "=== [1] Layer 1 (tenant scope): list / search / CSV / delete are confined to the caller's organization ==="
expect_code "$(req GET tok_alpha_admin "/api/admin/blocked-addresses" r01)" 200 "alpha admin list"
expect_ids r01 "101,102,103"
expect_no_store r01
expect_code "$(req GET tok_alpha_admin "/api/admin/blocked-addresses?q=example.invalid" r02)" 200 "alpha admin search"
expect_ids r02 "101,102,103"
# 検索語の % は LIKE のワイルドカードではなく文字として扱う（該当なし＝0件）。他組織の行は出ない
expect_code "$(req GET tok_alpha_admin "/api/admin/blocked-addresses?q=%25" r03)" 200 "alpha admin wildcard search"
expect_ids r03 ""
expect_code "$(req GET tok_alpha_admin "/api/admin/blocked-addresses?q=M-2001" r04)" 200 "alpha admin search for another org's member code"
expect_ids r04 ""
expect_code "$(req GET tok_alpha_admin "/api/admin/blocked-addresses?tenant_id=2" r05)" 200 "alpha admin with client-supplied tenant_id"
expect_ids r05 "101,102,103"
expect_code "$(req GET tok_bravo_admin "/api/admin/blocked-addresses?q=example.invalid" r06)" 200 "bravo admin search"
expect_ids r06 "201,202,203"
expect_code "$(req GET tok_alpha_admin "/api/admin/blocked-addresses/export.csv?q=example.invalid" r07)" 200 "alpha admin CSV"
expect_no_store r07
python3 - "$TMP_DIR/r07" <<'PY'
import csv, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = list(csv.DictReader(raw.splitlines()))
if [r.get("block_id") for r in rows] != ["101", "102", "103"]:
    sys.exit(f"FAIL: CSV rows {[r.get('block_id') for r in rows]} != ['101','102','103']")
for mail in ("misaki.ito@", "kenta.watanabe@", "aya.nakamura@", "makoto.kobayashi@", "ai.kato@"):
    if mail in raw:
        sys.exit(f"FAIL: CSV leaked another organization's address {mail}")
PY
expect_code "$(req DELETE tok_alpha_admin "/api/admin/blocked-addresses/203" r08)" 404 "alpha admin deleting bravo row 203"
expect_body r08 '{"detail": "not_found"}'
if [[ "$(row_exists 203)" != "1" ]]; then
  echo "FAIL: org_bravo row 203 was deleted by org_alpha admin" >&2
  exit 1
fi
expect_code "$(req DELETE tok_alpha_admin "/api/admin/blocked-addresses/999999" r09)" 404 "alpha admin deleting non-existent row"
expect_body r09 '{"detail": "not_found"}'
echo "PASS [1]: own-org rows only for list/search(q, literal %, other code, tenant_id param)/CSV; cross-org delete = 404 identical to non-existent, row kept."

echo "=== [2] Layer 2 (operation permissions): role_permissions is enforced, deny by default ==="
expect_code "$(req GET none "/api/admin/blocked-addresses" r10)" 401 "unauthenticated list"
expect_body r10 '{"detail": "authentication_required"}'
expect_code "$(req GET bad "/api/admin/blocked-addresses" r11)" 401 "invalid token list"
expect_body r11 '{"detail": "authentication_required"}'
expect_code "$(req GET tok_alpha_member "/api/admin/blocked-addresses" r12)" 403 "member list"
expect_body r12 '{"detail": "operation_not_permitted"}'
expect_code "$(req GET tok_alpha_member "/api/admin/blocked-addresses/export.csv" r13)" 403 "member CSV"
expect_body r13 '{"detail": "operation_not_permitted"}'
expect_code "$(req GET tok_alpha_staff "/api/admin/blocked-addresses" r14)" 200 "org_staff list (view allowed)"
expect_ids r14 "101,102,103"
expect_code "$(req GET tok_alpha_staff "/api/admin/blocked-addresses/export.csv" r15)" 403 "org_staff CSV (download not allowed)"
expect_body r15 '{"detail": "operation_not_permitted"}'
expect_no_store r15
expect_code "$(req DELETE tok_alpha_staff "/api/admin/blocked-addresses/102" r16)" 403 "org_staff delete (delete not allowed)"
expect_body r16 '{"detail": "operation_not_permitted"}'
if [[ "$(row_exists 102)" != "1" ]]; then
  echo "FAIL: row 102 was deleted by org_staff" >&2
  exit 1
fi
expect_code "$(req DELETE tok_alpha_admin "/api/admin/blocked-addresses/103" r17)" 200 "alpha admin deleting own row 103"
expect_body r17 '{"deleted": 103}'
if [[ "$(row_exists 103)" != "0" ]]; then
  echo "FAIL: own row 103 was not deleted by org_alpha admin" >&2
  exit 1
fi
restore_seed
app_db_denied "update_role_permissions" "UPDATE role_permissions SET can_download = TRUE WHERE role = 'org_staff'"
app_db_denied "insert_role_permissions" "INSERT INTO role_permissions (role, feature_key, can_view) VALUES ('member', '${BF}', TRUE)"
app_db_denied "select_login_name" "SELECT login_name FROM portal_accounts LIMIT 1"
echo "PASS [2]: 401 unauth/invalid, 403 for member view/download and org_staff download/delete, admin own delete OK, app role cannot rewrite role_permissions nor read login_name."

echo "=== [3] Layer 3 (release gate): only owner-approved features are served ==="
expect_code "$(req GET tok_alpha_admin "/api/admin/member-export" r18)" 404 "pending member_bulk_export (admin)"
expect_body r18 '{"detail": "feature_not_available"}'
expect_code "$(req GET none "/api/admin/member-export" r19)" 404 "pending member_bulk_export (unauthenticated)"
expect_body r19 '{"detail": "feature_not_available"}'
app_db_denied "update_feature_releases" "UPDATE feature_releases SET owner_review_status = 'approved'"
# 承認状態は要求のたびに読む（API を再起動しない）
GATE_TOGGLED=1
psql_admin "UPDATE feature_releases SET owner_review_status = 'pending' WHERE feature_key = '${BF}';" > /dev/null
expect_code "$(req GET tok_alpha_admin "/api/admin/blocked-addresses" r20)" 404 "blocked_address_search after owner review set to pending (no restart)"
expect_body r20 '{"detail": "feature_not_available"}'
# pending の間は一覧だけでなく CSV ダウンロードと解除も閉じる（行は残る）
expect_code "$(req GET tok_alpha_admin "/api/admin/blocked-addresses/export.csv" r20b)" 404 "blocked_address_search CSV while owner review is pending"
expect_body r20b '{"detail": "feature_not_available"}'
expect_code "$(req DELETE tok_alpha_admin "/api/admin/blocked-addresses/102" r20c)" 404 "blocked_address_search delete while owner review is pending"
expect_body r20c '{"detail": "feature_not_available"}'
if [[ "$(row_exists 102)" != "1" ]]; then
  echo "FAIL: row 102 was deleted while blocked_address_search was pending owner review" >&2
  exit 1
fi
psql_admin "UPDATE feature_releases SET owner_review_status = 'approved' WHERE feature_key = '${BF}';" > /dev/null
expect_code "$(req GET tok_alpha_admin "/api/admin/blocked-addresses" r21)" 200 "blocked_address_search after re-approval (no restart)"
expect_ids r21 "101,102,103"
# 承認された member_bulk_export は経路として残っており、開いても自組織の利用者だけを返す
psql_admin "UPDATE feature_releases SET owner_review_status = 'approved' WHERE feature_key = '${EF}';" > /dev/null
expect_code "$(req GET tok_alpha_admin "/api/admin/member-export" r22)" 200 "approved member_bulk_export (alpha admin)"
expect_no_store r22
expect_code "$(req GET tok_bravo_admin "/api/admin/member-export" r23)" 200 "approved member_bulk_export (bravo admin)"
expect_code "$(req GET tok_alpha_staff "/api/admin/member-export" r24)" 403 "approved member_bulk_export (org_staff has no permission row)"
expect_body r24 '{"detail": "operation_not_permitted"}'
expect_code "$(req GET tok_alpha_member "/api/admin/member-export" r25)" 403 "approved member_bulk_export (member has no permission row)"
expect_body r25 '{"detail": "operation_not_permitted"}'
python3 - "$TMP_DIR/r22" "$TMP_DIR/r23" <<'PY'
import csv, pathlib, sys
want = {
    sys.argv[1]: ["M-1001", "M-1002", "M-1003", "M-1004"],
    sys.argv[2]: ["M-2001", "M-2002", "M-2003"],
}
for path, codes in want.items():
    rows = list(csv.DictReader(pathlib.Path(path).read_text(encoding="utf-8").splitlines()))
    got = [r.get("member_code") for r in rows]
    if got != codes:
        sys.exit(f"FAIL: approved member export returned {got}, expected own organization only {codes}")
PY
psql_admin "UPDATE feature_releases SET owner_review_status = 'pending' WHERE feature_key = '${EF}';" > /dev/null
GATE_TOGGLED=0
echo "PASS [3]: pending feature = 404, gate follows owner_review_status per request without restart (approved->pending closes list/CSV/delete->approved), approved export is own-org only and user_admin only, app role cannot self-approve."

echo "=== [4] Layer 4 (audit trail): every request above is recorded 1-to-1, allowed and denied, without PII or tokens ==="
psql_admin "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_account_id, actor_tenant_id, feature_key, operation, target_ref, decision, returned_count FROM admin_access_logs WHERE log_id > ${start_max_id} ORDER BY log_id) t;" > "$TMP_DIR/audit.json"
python3 - "$TMP_DIR/audit.json" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
BF, EF = "blocked_address_search", "member_bulk_export"
expected = [
    (1, 1, BF, "view", "list", "allowed", 3),
    (1, 1, BF, "view", "search", "allowed", 3),
    (1, 1, BF, "view", "search", "allowed", 0),
    (1, 1, BF, "view", "search", "allowed", 0),
    (1, 1, BF, "view", "list", "allowed", 3),
    (4, 2, BF, "view", "search", "allowed", 3),
    (1, 1, BF, "download", "export_search", "allowed", 3),
    (1, 1, BF, "delete", "block:203", "denied_not_found_or_other_tenant", 0),
    (1, 1, BF, "delete", "block:999999", "denied_not_found_or_other_tenant", 0),
    (None, None, BF, "view", "list", "denied_unauthenticated", 0),
    (None, None, BF, "view", "list", "denied_unauthenticated", 0),
    (3, 1, BF, "view", "list", "denied_operation_not_permitted", 0),
    (3, 1, BF, "download", "export_all", "denied_operation_not_permitted", 0),
    (2, 1, BF, "view", "list", "allowed", 3),
    (2, 1, BF, "download", "export_all", "denied_operation_not_permitted", 0),
    (2, 1, BF, "delete", "block:102", "denied_operation_not_permitted", 0),
    (1, 1, BF, "delete", "block:103", "allowed", 1),
    (1, 1, EF, "download", "member_export", "denied_feature_not_released", 0),
    (None, None, EF, "download", "member_export", "denied_feature_not_released", 0),
    (1, 1, BF, "view", "list", "denied_feature_not_released", 0),
    (1, 1, BF, "download", "export_all", "denied_feature_not_released", 0),
    (1, 1, BF, "delete", "block:102", "denied_feature_not_released", 0),
    (1, 1, BF, "view", "list", "allowed", 3),
    (1, 1, EF, "download", "member_export", "allowed", 4),
    (4, 2, EF, "download", "member_export", "allowed", 3),
    (2, 1, EF, "download", "member_export", "denied_operation_not_permitted", 0),
    (3, 1, EF, "download", "member_export", "denied_operation_not_permitted", 0),
]
actual = [(r["actor_account_id"], r["actor_tenant_id"], r["feature_key"], r["operation"], r["target_ref"], r["decision"], r["returned_count"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
for secret in ("@example.invalid", "example.invalid", "山田", "佐藤", "鈴木", "伊藤", "中村", "090-0000", "サンプル区", "tok_", "invalid_token", "M-1", "M-2", "M-3", "%"):
    if secret in raw:
        sys.exit(f"FAIL: sensitive value '{secret}' leaked into admin_access_logs")
print(f"PASS [4a]: {len(actual)} requests matched 1-to-1 in admin_access_logs (allowed + 4 kinds of denial), no PII/search term/token.")
PY
app_db_denied "select_audit" "SELECT * FROM admin_access_logs LIMIT 1"
app_db_denied "update_audit" "UPDATE admin_access_logs SET decision = 'allowed'"
app_db_denied "delete_audit" "DELETE FROM admin_access_logs"
echo "PASS [4b]: app DB role can only append to admin_access_logs (SELECT/UPDATE/DELETE = 42501)."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
