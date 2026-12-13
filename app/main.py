"""教材用の架空の楽譜販売サービス（脆弱な構成：main ブランチ）。

実在のサービスの実装を推定・再現したものではありません。公式発表に書かれた構造
（購入処理のプログラムを通じてサーバ内の一部ファイルが読める状態・会員登録の失敗時に
パスワードがそのまま記録に残った・最新式ではないパスワード変換・確認に必要な記録の不足）を、
教材用に創作した最小構成で置き換えています。
"""
import hashlib
import json
import logging
import os
import pathlib
import secrets
import time
from contextlib import asynccontextmanager

import psycopg
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel

SERVICE_NAME = "jusnity-purchase-file-read-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]
STORAGE_ROOT = pathlib.Path(os.environ.get("STORAGE_ROOT", "/srv/store-data")).resolve()
APP_LOG_PATH = pathlib.Path(os.environ.get("APP_LOG_PATH", str(STORAGE_ROOT / "logs" / "app.log")))
AUDIT_RETENTION_DAYS = int(os.environ.get("AUDIT_RETENTION_DAYS", "3"))

# 弱点（層2）：アプリのログが、受け渡し口が読める保存領域の中（logs/）に置かれている
APP_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
app_logger = logging.getLogger("store_app")
app_logger.setLevel(logging.INFO)
_handler = logging.FileHandler(APP_LOG_PATH, encoding="utf-8")
_handler.setFormatter(logging.Formatter("%(message)s"))
app_logger.addHandler(_handler)
app_logger.propagate = False


def log_event(level: str, event: str, **fields) -> None:
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "level": level, "event": event, **fields}
    app_logger.info(json.dumps(rec, ensure_ascii=False))


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def purge_old_audit_logs() -> int:
    # 弱点（層4）：調査に使う記録を短い期間（既定3日）で消してしまう
    with db() as conn:
        cur = conn.execute(
            "DELETE FROM access_audit_logs WHERE created_at < now() - make_interval(days => %s)",
            (AUDIT_RETENTION_DAYS,),
        )
        return cur.rowcount


@asynccontextmanager
async def lifespan(_app: FastAPI):
    for _ in range(30):
        try:
            with db() as conn:
                conn.execute("SELECT 1")
            break
        except psycopg.OperationalError:
            time.sleep(1)
    purge_old_audit_logs()
    log_event("INFO", "app_started")
    yield


app = FastAPI(title="Lab Sheet Music Store (vulnerable main)", lifespan=lifespan)


def legacy_hash(password: str) -> str:
    # 弱点（層3）：ソルトなしの高速ハッシュ（教材用に選んだ旧方式）
    return hashlib.sha1(password.encode("utf-8")).hexdigest()


def current_member(authorization: str | None) -> int:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    token = authorization.removeprefix("Bearer ").strip()
    with db() as conn:
        row = conn.execute("SELECT member_id FROM sessions WHERE token = %s", (token,)).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="authentication_required")
    return row[0]


class RegisterIn(BaseModel):
    email: str
    display_name: str
    password: str


class LoginIn(BaseModel):
    email: str
    password: str


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) FROM members").fetchone()[0]
    return {"service": SERVICE_NAME, "variant": VARIANT, "members_seeded": n}


@app.get("/")
def index():
    return {
        "service": SERVICE_NAME,
        "endpoints": [
            "POST /api/register",
            "POST /api/login",
            "GET /api/me/orders",
            "GET /api/orders/{order_id}/download?key=<file_key>",
        ],
    }


@app.post("/api/register", status_code=201)
def register(body: RegisterIn):
    try:
        with db() as conn:
            row = conn.execute(
                "INSERT INTO members (email, display_name, password_hash, password_scheme) "
                "VALUES (%s, %s, %s, 'legacy_sha1') RETURNING member_id",
                (body.email, body.display_name, legacy_hash(body.password)),
            ).fetchone()
        log_event("INFO", "register_ok", member_id=row[0])
        return {"member_id": row[0]}
    except psycopg.Error as exc:
        # 弱点（層2）：失敗の経路だけ、要求本文を丸ごと（パスワードを含めて）ログへ書いている
        log_event("ERROR", "register_failed", error=type(exc).__name__, request_body=body.model_dump())
        return JSONResponse(status_code=409, content={"detail": "registration_failed"})


@app.post("/api/login")
def login(body: LoginIn):
    with db() as conn:
        row = conn.execute(
            "SELECT member_id, password_hash FROM members WHERE email = %s", (body.email,)
        ).fetchone()
        # 弱点（層3）：旧方式のまま照合するだけで、新方式への移し替えも再設定の強制もしない
        if not row or row[1] is None or row[1] != legacy_hash(body.password):
            conn.execute(
                "INSERT INTO access_audit_logs (event_type, actor_member_id, target_ref, decision, reason) "
                "VALUES ('login', %s, 'login', 'denied', 'invalid_credentials')",
                (row[0] if row else None,),
            )
            raise HTTPException(status_code=401, detail="invalid_credentials")
        token = "sess_" + secrets.token_urlsafe(24)
        conn.execute("INSERT INTO sessions (token, member_id) VALUES (%s, %s)", (token, row[0]))
        conn.execute("UPDATE members SET last_login_at = now() WHERE member_id = %s", (row[0],))
        conn.execute(
            "INSERT INTO access_audit_logs (event_type, actor_member_id, target_ref, decision, reason) "
            "VALUES ('login', %s, 'login', 'allowed', 'ok')",
            (row[0],),
        )
    return {"token": token, "member_id": row[0]}


@app.get("/api/me/orders")
def my_orders(authorization: str | None = Header(default=None)):
    member_id = current_member(authorization)
    with db() as conn:
        rows = conn.execute(
            "SELECT o.order_id, o.status, s.score_id, s.title, s.file_key FROM orders o "
            "JOIN scores s ON s.score_id = o.score_id WHERE o.buyer_member_id = %s ORDER BY o.order_id",
            (member_id,),
        ).fetchall()
    return {
        "orders": [
            {"order_id": r[0], "status": r[1], "score_id": r[2], "title": r[3], "file_key": r[4]}
            for r in rows
        ]
    }


@app.get("/api/orders/{order_id}/download")
def download(order_id: int, key: str = Query(...), authorization: str | None = Header(default=None)):
    current_member(authorization)
    # 弱点（層1）：注文（order_id）の持ち主・支払い状態・購入した楽譜と照合しない。
    # ../ で保存領域の外へ出ることだけは止めているが、保存領域の中なら
    # scores/ 以外（receipts/・licenses/・logs/・backups/）の別ディレクトリも返してしまう。
    target = (STORAGE_ROOT / key).resolve()
    if not target.is_relative_to(STORAGE_ROOT) or not target.is_file():
        raise HTTPException(status_code=404, detail="not_found")
    # 弱点（層4）：受け渡しの許可・拒否を記録していない
    return PlainTextResponse(target.read_text(encoding="utf-8"))
