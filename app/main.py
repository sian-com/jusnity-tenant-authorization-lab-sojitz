import csv
import hashlib
import io
import logging
import os
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, Path, Query, Request
from fastapi.responses import JSONResponse, Response

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-tenant-authz-lab"
VARIANT = "hardened-solution"

BLOCK_FEATURE = "blocked_address_search"
EXPORT_FEATURE = "member_bulk_export"
NO_STORE = {"Cache-Control": "no-store"}

# 層2：操作名 → role_permissions の列。ここに無い操作は判定できないため常に不可
OPERATION_COLUMNS = {"view": "can_view", "download": "can_download", "delete": "can_delete"}

logger = logging.getLogger("portal_app")
app = FastAPI(title="Demo Order Portal Admin API", docs_url=None, redoc_url=None, openapi_url=None)


class Denied(Exception):
    def __init__(self, status_code: int, detail: str):
        self.status_code = status_code
        self.detail = detail


@app.exception_handler(Denied)
async def handle_denied(_request: Request, exc: Denied):
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers=NO_STORE)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("Database operation error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"}, headers=NO_STORE)


def get_conn() -> psycopg.Connection:
    # autocommit：拒否で処理を打ち切っても、それまでの監査記録は確定させる
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def authenticate(conn: psycopg.Connection, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    return conn.execute(
        "SELECT account_id, tenant_id, role FROM portal_accounts WHERE api_token_sha256 = %s",
        (token_hash,),
    ).fetchone()


# --- 層4：操作記録（メールアドレス・氏名・電話番号・トークン・検索語そのものは記録しない） ---
def record_audit(
    conn: psycopg.Connection,
    actor: Optional[dict],
    feature_key: str,
    operation: str,
    target_ref: str,
    decision: str,
    returned_count: int,
) -> None:
    conn.execute(
        """
        INSERT INTO admin_access_logs
            (actor_account_id, actor_tenant_id, feature_key, operation, target_ref, decision, returned_count)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        """,
        (
            actor["account_id"] if actor else None,
            actor["tenant_id"] if actor else None,
            feature_key,
            operation,
            target_ref[:120],
            decision,
            returned_count,
        ),
    )


# --- 層3：リリース承認ゲート（発注側が approved にした機能だけを公開する。既定は閉） ---
def feature_released(conn: psycopg.Connection, feature_key: str) -> bool:
    row = conn.execute(
        "SELECT owner_review_status FROM feature_releases WHERE feature_key = %s",
        (feature_key,),
    ).fetchone()
    return row is not None and row["owner_review_status"] == "approved"


# --- 層2：設計表どおりの操作権限（行が無い組み合わせは不可） ---
def operation_allowed(conn: psycopg.Connection, role: str, feature_key: str, operation: str) -> bool:
    column = OPERATION_COLUMNS.get(operation)
    if column is None:
        return False
    row = conn.execute(
        f"SELECT {column} AS allowed FROM role_permissions WHERE role = %s AND feature_key = %s",
        (role, feature_key),
    ).fetchone()
    return row is not None and row["allowed"] is True


def guard(
    conn: psycopg.Connection,
    authorization: Optional[str],
    feature_key: str,
    operation: str,
    target_ref: str,
) -> dict:
    """承認ゲート → 認証 → 操作権限 の順に判定し、拒否はすべて記録してから打ち切る（入力形式の誤りによる 422 はここに来ない）。"""
    actor = authenticate(conn, authorization)
    if not feature_released(conn, feature_key):
        record_audit(conn, actor, feature_key, operation, target_ref, "denied_feature_not_released", 0)
        raise Denied(404, "feature_not_available")
    if actor is None:
        record_audit(conn, None, feature_key, operation, target_ref, "denied_unauthenticated", 0)
        raise Denied(401, "authentication_required")
    if not operation_allowed(conn, actor["role"], feature_key, operation):
        record_audit(conn, actor, feature_key, operation, target_ref, "denied_operation_not_permitted", 0)
        raise Denied(403, "operation_not_permitted")
    return actor


def escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# --- 層1：テナント範囲（検索語の有無に関係なく、常にサーバー側で自組織に絞る） ---
def fetch_blocked(conn: psycopg.Connection, tenant_id: int, q: Optional[str]) -> list[dict]:
    sql = """
        SELECT b.block_id, m.member_code, b.email, b.bounce_reason, b.blocked_at
        FROM blocked_addresses b
        JOIN members m ON m.member_id = b.member_id AND m.tenant_id = b.tenant_id
        WHERE b.tenant_id = %(tenant_id)s
    """
    params: dict = {"tenant_id": tenant_id}
    if q:
        sql += " AND (b.email ILIKE %(pat)s ESCAPE '\\' OR m.member_code ILIKE %(pat)s ESCAPE '\\')"
        params["pat"] = f"%{escape_like(q)}%"
    sql += " ORDER BY b.block_id"
    rows = conn.execute(sql, params).fetchall()
    return [{**r, "blocked_at": r["blocked_at"].isoformat()} for r in rows]


def to_csv(rows: list[dict], columns: list[str]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=columns, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    for r in rows:
        # 表計算ソフトで開いたときの数式解釈を防ぐ
        writer.writerow({k: ("'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@") else v) for k, v in r.items()})
    return buf.getvalue()


@app.get("/ready")
def ready():
    with get_conn() as conn:
        cnt = conn.execute("SELECT count(*) AS cnt FROM tenants").fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "tenants_seeded": cnt}


@app.get("/api/admin/blocked-addresses")
def list_blocked(
    q: Optional[str] = Query(default=None, max_length=64),
    authorization: Optional[str] = Header(default=None),
):
    """ブロックアドレス検索/一覧（ログイン中アカウントの組織分だけ）"""
    target = "search" if q else "list"
    with get_conn() as conn:
        actor = guard(conn, authorization, BLOCK_FEATURE, "view", target)
        items = fetch_blocked(conn, actor["tenant_id"], q)
        record_audit(conn, actor, BLOCK_FEATURE, "view", target, "allowed", len(items))
    return JSONResponse({"count": len(items), "items": items}, headers=NO_STORE)


@app.get("/api/admin/blocked-addresses/export.csv")
def export_blocked(
    q: Optional[str] = Query(default=None, max_length=64),
    authorization: Optional[str] = Header(default=None),
):
    """ブロックアドレス検索結果のCSVダウンロード（自組織分だけ）"""
    target = "export_search" if q else "export_all"
    with get_conn() as conn:
        actor = guard(conn, authorization, BLOCK_FEATURE, "download", target)
        items = fetch_blocked(conn, actor["tenant_id"], q)
        record_audit(conn, actor, BLOCK_FEATURE, "download", target, "allowed", len(items))
    body = to_csv(items, ["block_id", "member_code", "email", "bounce_reason", "blocked_at"])
    return Response(
        content=body,
        media_type="text/csv; charset=utf-8",
        headers={**NO_STORE, "Content-Disposition": "attachment; filename=blocked_addresses.csv"},
    )


@app.delete("/api/admin/blocked-addresses/{block_id}")
def delete_blocked(
    block_id: int = Path(ge=1, le=2147483647),
    authorization: Optional[str] = Header(default=None),
):
    """ブロックアドレスの解除（自組織の行だけ。他組織の行と存在しない行は同じ 404）"""
    target = f"block:{block_id}"
    with get_conn() as conn:
        actor = guard(conn, authorization, BLOCK_FEATURE, "delete", target)
        # 解除と許可の記録は1つのトランザクションで確定させる（記録に失敗したら解除も取り消す）
        with conn.transaction():
            row = conn.execute(
                "DELETE FROM blocked_addresses WHERE block_id = %s AND tenant_id = %s RETURNING block_id",
                (block_id, actor["tenant_id"]),
            ).fetchone()
            if row is not None:
                record_audit(conn, actor, BLOCK_FEATURE, "delete", target, "allowed", 1)
        if row is None:
            record_audit(conn, actor, BLOCK_FEATURE, "delete", target, "denied_not_found_or_other_tenant", 0)
            raise Denied(404, "not_found")
    return JSONResponse({"deleted": row["block_id"]}, headers=NO_STORE)


@app.get("/api/admin/member-export")
def export_members(authorization: Optional[str] = Header(default=None)):
    """利用者情報の一括CSV出力（発注側の承認後に限り公開。公開時も自組織分だけ）"""
    with get_conn() as conn:
        actor = guard(conn, authorization, EXPORT_FEATURE, "download", "member_export")
        rows = conn.execute(
            "SELECT member_code, full_name, email, phone, address FROM members WHERE tenant_id = %s ORDER BY member_id",
            (actor["tenant_id"],),
        ).fetchall()
        record_audit(conn, actor, EXPORT_FEATURE, "download", "member_export", "allowed", len(rows))
    body = to_csv(rows, ["member_code", "full_name", "email", "phone", "address"])
    return Response(
        content=body,
        media_type="text/csv; charset=utf-8",
        headers={**NO_STORE, "Content-Disposition": "attachment; filename=members.csv"},
    )
