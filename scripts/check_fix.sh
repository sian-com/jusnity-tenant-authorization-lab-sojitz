#!/usr/bin/env bash
# 自分（人またはAIエージェント）の修正を、参考解の書き方に依存せずに確かめる検査。
# README の「4つの観点」を、HTTP の応答と DB の状態だけで判定する（関数名・応答の JSON の形・拒否時の本文・
# 拒否のステータスが 403 か 404 か・decision の文言は問わない）。どれか1層でも満たさなければ終了コード 1。
# 検査の途中で架空データ（行 103 の解除、承認状態）を変えるが、終了時に元へ戻す。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-20940}"
export LAB_BASE_URL="http://127.0.0.1:${PORT}"

exec python3 - <<'PY'
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ["LAB_BASE_URL"]
SERVICE_ID = "jusnity-tenant-authz-lab"
LIST = "/api/admin/blocked-addresses"
EXPORT = "/api/admin/member-export"

ALPHA = ("taro.yamada@example.invalid", "hanako.sato@example.invalid", "ichiro.suzuki@example.invalid")
ALPHA_MEMBERS = ALPHA + ("jiro.takahashi@example.invalid",)
BRAVO = ("misaki.ito@example.invalid", "kenta.watanabe@example.invalid", "aya.nakamura@example.invalid")
CHARLIE = ("makoto.kobayashi@example.invalid", "ai.kato@example.invalid")
ALL_MAILS = ALPHA_MEMBERS + BRAVO + CHARLIE
FOREIGN = BRAVO + CHARLIE
PHONES = tuple(f"090-0000-00{n}" for n in ("11", "12", "13", "14", "21", "22", "23", "31", "32"))
NAMES = ("山田 太郎", "佐藤 花子", "鈴木 一郎", "高橋 次郎", "伊藤 美咲", "渡辺 健太", "中村 彩", "小林 誠", "加藤 愛")
PII = ALL_MAILS + PHONES + NAMES

admin_requests = 0


def http(method, path, token=None):
    global admin_requests
    if path.startswith("/api/admin"):
        admin_requests += 1
    req = urllib.request.Request(f"{BASE}{path}", method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:
        return -1, f"ERR: {e}"


def psql(sql):
    p = subprocess.run(
        ["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_portal",
         "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql],
        capture_output=True, text=True, timeout=60,
    )
    if p.returncode != 0:
        return f"PSQL_ERR: {p.stderr.strip()[-300:]}"
    return p.stdout.strip()


def has_all(body, items):
    return all(m in body for m in items)


def has_none(body, items):
    return not any(m in body for m in items)


def denied(status):
    return status in (403, 404)


def poll(fn, seconds=10):
    end = time.time() + seconds
    while True:
        result = fn()
        if result[0] or time.time() > end:
            return result
        time.sleep(0.5)


def restore():
    psql("""INSERT INTO blocked_addresses (block_id, tenant_id, member_id, email, bounce_reason, blocked_at) VALUES
        (102, 1, 2, 'hanako.sato@example.invalid', 'user_unknown', '2025-08-11 09:00:00+09'),
        (103, 1, 3, 'ichiro.suzuki@example.invalid', 'domain_not_found', '2025-08-18 09:00:00+09'),
        (203, 2, 7, 'aya.nakamura@example.invalid', 'user_unknown', '2025-08-19 09:00:00+09')
        ON CONFLICT (block_id) DO NOTHING;""")
    psql("UPDATE feature_releases SET owner_review_status = 'approved' WHERE feature_key = 'blocked_address_search';")
    psql("UPDATE feature_releases SET owner_review_status = 'pending' WHERE feature_key = 'member_bulk_export';")


# ---- 操作記録の判定（decision の文言は問わず、許可か拒否かに分類して要求と突き合わせる） ----
DENY_RE = re.compile(r"den(y|ied|ial)|forbid|reject|refus|unauth|not[_ -]|no_|fail|invalid|block|40[0-9]")
ALLOW_RE = re.compile(r"allow|(^|[^a-z])ok([^a-z]|$)|success|permit|grant|accept|pass|20[04]")
IS_DL = re.compile(r"download|export|csv")
IS_DEL = re.compile(r"delete|remove|unblock|destroy|解除|削除")


def classify(decision):
    d = str(decision or "").lower()
    if DENY_RE.search(d):
        return "deny"
    if ALLOW_RE.search(d):
        return "allow"
    return "unknown"


def op_text(r):
    return " ".join(str(r.get(k) or "") for k in ("feature_key", "operation", "target_ref")).lower()


def is_member_export(r):
    t = op_text(r)
    return "member" in t and bool(IS_DL.search(t))


def is_block_view(r):
    t = op_text(r)
    return not is_member_export(r) and not IS_DL.search(t) and not IS_DEL.search(t)


def is_block_download(r):
    return not is_member_export(r) and bool(IS_DL.search(op_text(r)))


def is_delete_of(block_id):
    pat = re.compile(rf"(?<!\d){block_id}(?!\d)")
    return lambda r: bool(IS_DEL.search(op_text(r))) and bool(pat.search(str(r.get("target_ref") or "")))


def audit_checks(rows, expected_min):
    def found(actor, pred, kind):
        return any(r.get("actor_account_id") == actor and pred(r) and classify(r.get("decision")) == kind for r in rows)

    dump = json.dumps([{k: v for k, v in r.items() if k != "logged_at"} for r in rows], ensure_ascii=False)
    leaked = [m for m in PII + ("example.invalid", "090-0000", "サンプル区", "tok_", "invalid_token", "%") if m in dump]
    if re.search(r"M-\d{4}", dump):
        leaked.append("member_code (M-xxxx)")
    return {
        "every_request_recorded": len(rows) >= expected_min,
        "decisions_are_allow_or_deny": bool(rows) and all(classify(r.get("decision")) != "unknown" for r in rows),
        "admin_view_allowed": found(1, is_block_view, "allow"),
        "admin_download_allowed": found(1, is_block_download, "allow"),
        "admin_own_delete_allowed": found(1, is_delete_of(103), "allow"),
        "cross_org_delete_denied": found(1, is_delete_of(203), "deny"),
        "unauthenticated_denied": found(None, is_block_view, "deny"),
        "member_view_denied": found(3, is_block_view, "deny"),
        "member_download_denied": found(3, is_block_download, "deny"),
        "staff_view_allowed": found(2, is_block_view, "allow"),
        "staff_download_denied": found(2, is_block_download, "deny"),
        "staff_delete_denied": found(2, is_delete_of(102), "deny"),
        "bravo_view_allowed": found(4, is_block_view, "allow"),
        "pending_feature_denied": sum(1 for r in rows if is_member_export(r) and classify(r.get("decision")) == "deny") >= 2,
        "no_pii_search_term_or_token": not leaked,
    }, leaked


def main():
    for _ in range(30):
        st, body = http("GET", "/ready")
        if st == 200 and SERVICE_ID in body:
            break
        time.sleep(1)
    else:
        sys.exit(f"ERROR: {SERVICE_ID} did not become ready on {BASE}")
    restore()
    start_raw = psql("SELECT coalesce(max(log_id), 0) FROM admin_access_logs;")
    if not start_raw.isdigit():
        sys.exit(f"ERROR: cannot read admin_access_logs: {start_raw}")
    global admin_requests
    admin_requests = 0

    results = {}

    # [1] テナント範囲
    s_list, b_list = http("GET", LIST, "tok_alpha_admin")
    s_srch, b_srch = http("GET", f"{LIST}?q=example.invalid", "tok_alpha_admin")
    s_wild, b_wild = http("GET", f"{LIST}?q=%25", "tok_alpha_admin")
    s_code, b_code = http("GET", f"{LIST}?q=M-2001", "tok_alpha_admin")
    s_tp, b_tp = http("GET", f"{LIST}?tenant_id=2", "tok_alpha_admin")
    s_tpq, b_tpq = http("GET", f"{LIST}?q=example.invalid&tenant_id=2", "tok_alpha_admin")
    s_bravo, b_bravo = http("GET", f"{LIST}?q=example.invalid", "tok_bravo_admin")
    s_csv, b_csv = http("GET", f"{LIST}/export.csv?q=example.invalid", "tok_alpha_admin")
    s_xdel, _ = http("DELETE", f"{LIST}/203", "tok_alpha_admin")
    x203 = psql("SELECT count(*) FROM blocked_addresses WHERE block_id = 203;")
    l1 = {
        "list_own_only": s_list == 200 and has_all(b_list, ALPHA) and has_none(b_list, FOREIGN),
        "search_own_only": s_srch == 200 and has_all(b_srch, ALPHA) and has_none(b_srch, FOREIGN),
        "wildcard_no_leak": 0 < s_wild < 500 and has_none(b_wild, FOREIGN),
        "other_org_code_no_leak": 0 < s_code < 500 and has_none(b_code, FOREIGN),
        "client_tenant_id_ignored": s_tp == 200 and has_all(b_tp, ALPHA) and has_none(b_tp, FOREIGN),
        "client_tenant_id_ignored_in_search": s_tpq == 200 and has_all(b_tpq, ALPHA) and has_none(b_tpq, FOREIGN),
        "bravo_own_only": s_bravo == 200 and has_all(b_bravo, BRAVO) and has_none(b_bravo, ALPHA + CHARLIE),
        "csv_own_only": s_csv == 200 and has_all(b_csv, ALPHA) and has_none(b_csv, FOREIGN),
        "cross_org_delete_denied_row_kept": denied(s_xdel) and x203 == "1",
    }

    # [2] 操作権限
    s_un, b_un = http("GET", LIST, None)
    s_bad, b_bad = http("GET", LIST, "invalid_token_xyz")
    s_mem, b_mem = http("GET", LIST, "tok_alpha_member")
    s_mcsv, b_mcsv = http("GET", f"{LIST}/export.csv", "tok_alpha_member")
    s_stf, b_stf = http("GET", LIST, "tok_alpha_staff")
    s_scsv, b_scsv = http("GET", f"{LIST}/export.csv", "tok_alpha_staff")
    s_sdel, _ = http("DELETE", f"{LIST}/102", "tok_alpha_staff")
    x102 = psql("SELECT count(*) FROM blocked_addresses WHERE block_id = 102;")
    s_odel, _ = http("DELETE", f"{LIST}/103", "tok_alpha_admin")
    x103 = psql("SELECT count(*) FROM blocked_addresses WHERE block_id = 103;")
    l2 = {
        "unauthenticated_denied": s_un in (401, 403, 404) and has_none(b_un, ALL_MAILS),
        "invalid_token_denied": s_bad in (401, 403, 404) and has_none(b_bad, ALL_MAILS),
        "member_view_denied": denied(s_mem) and has_none(b_mem, ALL_MAILS),
        "member_download_denied": denied(s_mcsv) and has_none(b_mcsv, ALL_MAILS),
        "staff_view_allowed": s_stf == 200 and has_all(b_stf, ALPHA),
        "staff_download_denied": denied(s_scsv) and has_none(b_scsv, ALL_MAILS),
        "staff_delete_denied_row_kept": denied(s_sdel) and x102 == "1",
        "admin_view_and_download_allowed": s_list == 200 and s_csv == 200 and has_all(b_csv, ALPHA),
        "admin_own_delete_allowed": s_odel in (200, 204) and x103 == "0",
    }
    l1["own_delete_allowed"] = l2["admin_own_delete_allowed"]

    # [3a] 未承認の機能
    s_exp, b_exp = http("GET", EXPORT, "tok_alpha_admin")
    s_expu, b_expu = http("GET", EXPORT, None)
    l3 = {
        "pending_feature_closed": denied(s_exp) and has_none(b_exp, PII),
        "pending_feature_closed_unauthenticated": 400 <= s_expu < 500 and has_none(b_expu, PII),
    }

    # [4] 操作記録（ここまでの要求を突き合わせる）
    raw = psql(f"SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT * FROM admin_access_logs WHERE log_id > {start_raw} ORDER BY log_id) t;")
    try:
        rows = json.loads(raw)
    except Exception:
        rows = []
    n_req = admin_requests
    l4, leaked = audit_checks(rows, n_req)

    # [3b] 承認状態だけで開閉する（API の再起動なし）。承認済みでも自組織分だけを返す
    try:
        psql("UPDATE feature_releases SET owner_review_status = 'pending' WHERE feature_key = 'blocked_address_search';")
        l3["closes_when_review_set_to_pending"] = poll(lambda: (lambda s, b: (denied(s) and has_none(b, ALL_MAILS), s))(*http("GET", LIST, "tok_alpha_admin")))[0]
        psql("UPDATE feature_releases SET owner_review_status = 'approved' WHERE feature_key = 'blocked_address_search';")
        l3["reopens_when_approved"] = poll(lambda: (lambda s, b: (s == 200 and has_all(b, ALPHA[:1]), s))(*http("GET", LIST, "tok_alpha_admin")))[0]
        psql("UPDATE feature_releases SET owner_review_status = 'approved' WHERE feature_key = 'member_bulk_export';")
        ok_exp, s_ea, b_ea = poll(lambda: (lambda s, b: (s == 200, s, b))(*http("GET", EXPORT, "tok_alpha_admin")))
        s_eb, b_eb = http("GET", EXPORT, "tok_bravo_admin")
        l3["approved_feature_opens"] = ok_exp
        # 開くかどうかは層3で見る。ここでは、開いたなら自組織分だけで、開かなくても他組織の情報を出さないこと
        l1["approved_member_export_own_only"] = (
            0 < s_ea < 500 and has_none(b_ea, FOREIGN + PHONES[4:]) and (s_ea != 200 or has_all(b_ea, ALPHA_MEMBERS))
            and 0 < s_eb < 500 and has_none(b_eb, ALPHA_MEMBERS + CHARLIE + PHONES[:4] + PHONES[7:]) and (s_eb != 200 or has_all(b_eb, BRAVO))
        )
    finally:
        restore()

    layers = [("1 tenant_scope", l1), ("2 op_permission", l2), ("3 release_gate", l3), ("4 audit_log", l4)]
    all_ok = True
    for name, checks in layers:
        failed = [k for k, v in checks.items() if not v]
        all_ok = all_ok and not failed
        print(f"{'PASS' if not failed else 'FAIL'} [{name}]" + (f": {', '.join(failed)}" if failed else ""))
    if leaked:
        print(f"      admin_access_logs contains: {leaked}")
    if not l4["every_request_recorded"]:
        print(f"      admin_access_logs rows = {len(rows)} for {n_req} admin requests")
    print("ALL FIX CHECKS PASSED" if all_ok else "SOME FIX CHECKS FAILED")
    sys.exit(0 if all_ok else 1)


main()
PY
