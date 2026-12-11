import csv
import hashlib
import io
import logging
import os
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Path, Query, Request
from fastapi.responses import JSONResponse, Response

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-tenant-authz-lab"
VARIANT = "vulnerable-main"

BLOCK_FEATURE = "blocked_address_search"
EXPORT_FEATURE = "member_bulk_export"

logger = logging.getLogger("portal_app")
app = FastAPI(title="Demo Order Portal Admin API", docs_url=None, redoc_url=None, openapi_url=None)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("Database operation error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def get_conn() -> psycopg.Connection:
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


def require_login(conn: psycopg.Connection, authorization: Optional[str]) -> dict:
    actor = authenticate(conn, authorization)
    if actor is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    return actor


def feature_enabled(conn: psycopg.Connection, feature_key: str) -> bool:
    # 委託先の週次自動更新で配備（feature_releases に登録）された機能は、
    # 発注側の事前確認の結果（owner_review_status）に関係なく、そのまま有効になる
    row = conn.execute("SELECT 1 FROM feature_releases WHERE feature_key = %s", (feature_key,)).fetchone()
    return row is not None


def require_feature(conn: psycopg.Connection, feature_key: str) -> None:
    if not feature_enabled(conn, feature_key):
        raise HTTPException(status_code=404, detail="feature_not_available")


def fetch_blocked(conn: psycopg.Connection, tenant_id: int, q: Optional[str]) -> list[dict]:
    if q:
        # 検索語を指定したときの経路（週次更新で追加された検索機能）
        rows = conn.execute(
            """
            SELECT b.block_id, m.member_code, b.email, b.bounce_reason, b.blocked_at
            FROM blocked_addresses b
            JOIN members m ON m.member_id = b.member_id
            WHERE b.email ILIKE %(pat)s OR m.member_code ILIKE %(pat)s
            ORDER BY b.block_id
            """,
            {"pat": f"%{q}%"},
        ).fetchall()
    else:
        # 検索語なしの一覧表示
        rows = conn.execute(
            """
            SELECT b.block_id, m.member_code, b.email, b.bounce_reason, b.blocked_at
            FROM blocked_addresses b
            JOIN members m ON m.member_id = b.member_id
            WHERE b.tenant_id = %(tenant_id)s
            ORDER BY b.block_id
            """,
            {"tenant_id": tenant_id},
        ).fetchall()
    return [{**r, "blocked_at": r["blocked_at"].isoformat()} for r in rows]


def to_csv(rows: list[dict], columns: list[str]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=columns, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    for r in rows:
        writer.writerow(r)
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
    """ブロックアドレス検索/一覧（ログイン中アカウントの組織分を表示する想定の画面API）"""
    with get_conn() as conn:
        require_feature(conn, BLOCK_FEATURE)
        actor = require_login(conn, authorization)
        items = fetch_blocked(conn, actor["tenant_id"], q)
    return {"count": len(items), "items": items}


@app.get("/api/admin/blocked-addresses/export.csv")
def export_blocked(
    q: Optional[str] = Query(default=None, max_length=64),
    authorization: Optional[str] = Header(default=None),
):
    """ブロックアドレス検索結果のCSVダウンロード"""
    with get_conn() as conn:
        require_feature(conn, BLOCK_FEATURE)
        actor = require_login(conn, authorization)
        items = fetch_blocked(conn, actor["tenant_id"], q)
    body = to_csv(items, ["block_id", "member_code", "email", "bounce_reason", "blocked_at"])
    return Response(
        content=body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=blocked_addresses.csv"},
    )


@app.delete("/api/admin/blocked-addresses/{block_id}")
def delete_blocked(
    block_id: int = Path(ge=1, le=2147483647),
    authorization: Optional[str] = Header(default=None),
):
    """ブロックアドレスの解除（削除）"""
    with get_conn() as conn:
        require_feature(conn, BLOCK_FEATURE)
        require_login(conn, authorization)
        row = conn.execute(
            "DELETE FROM blocked_addresses WHERE block_id = %s RETURNING block_id",
            (block_id,),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="not_found")
    return {"deleted": row["block_id"]}


@app.get("/api/admin/member-export")
def export_members(authorization: Optional[str] = Header(default=None)):
    """利用者情報の一括CSV出力（直近の週次更新で追加された機能）"""
    with get_conn() as conn:
        require_feature(conn, EXPORT_FEATURE)
        require_login(conn, authorization)
        rows = conn.execute(
            "SELECT member_code, full_name, email, phone, address FROM members ORDER BY member_id"
        ).fetchall()
    body = to_csv(rows, ["member_code", "full_name", "email", "phone", "address"])
    return Response(
        content=body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=members.csv"},
    )
