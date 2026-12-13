"""教材用の架空の楽譜販売サービス（多層修正済み：solution ブランチ）。

実在のサービスの実装を推定・再現したものではありません。main ブランチの4つの欠陥を次のように直しています。

- 層1：受け渡し口は「ログイン会員の支払い済み注文 → 購入した楽譜の file_key → scores/ の許可リスト」の順に
  引いたファイルだけを返し、それ以外は同じ 404 で拒否する。
- 層2：登録失敗の経路でも認証情報の項目を伏せ字にし、ログは受け渡し用の保存領域の外に置く。
  起動時に既存ログの平文を伏せ字にして移し、平文が残っていた会員を抽出して再設定を必須にする。
- 層3：新規登録は Argon2id。旧方式（legacy_sha1）の行はログイン成功時に再ハッシュし、
  長く使われていない旧方式の行と平文が残っていた会員は再設定を必須にする。
- 層4：受け渡しの許可・拒否を access_audit_logs に記録し、記録を400日残す。
"""
import hashlib
import hmac
import json
import logging
import os
import pathlib
import re
import secrets
import time
from contextlib import asynccontextmanager

import psycopg
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel

SERVICE_NAME = "jusnity-purchase-file-read-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
STORAGE_ROOT = pathlib.Path(os.environ.get("STORAGE_ROOT", "/srv/store-data")).resolve()
# 層1：受け渡してよいのは scores/ の中だけ（許可リスト）
DELIVERY_ALLOWED_DIRS = (STORAGE_ROOT / "scores",)
FILE_KEY_PATTERN = re.compile(r"^scores/[a-z0-9][a-z0-9-]{0,40}\.txt$")
# 層2：アプリのログは受け渡し用の保存領域の外に置く
APP_LOG_PATH = pathlib.Path(os.environ.get("APP_LOG_PATH", "/var/log/lab-app/app.log"))
LEGACY_LOG_PATHS = (STORAGE_ROOT / "logs" / "app.log",)
# 層3：この日より前から使われていない旧方式の行は、移行しきれないものとして再設定を必須にする
LEGACY_HASH_CUTOFF = os.environ.get("LEGACY_HASH_CUTOFF", "2025-01-01")
# 層4：調査に使う記録の保存期間（教材では400日）
AUDIT_RETENTION_DAYS = int(os.environ.get("AUDIT_RETENTION_DAYS", "400"))

SENSITIVE_KEY_PATTERN = re.compile(r"pass|pwd|secret|token|authorization|credential", re.I)
REDACTED = "[REDACTED]"

if APP_LOG_PATH.resolve().is_relative_to(STORAGE_ROOT):
    raise RuntimeError("APP_LOG_PATH must be outside the delivery storage root")
APP_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
app_logger = logging.getLogger("store_app")
app_logger.setLevel(logging.INFO)
_handler = logging.FileHandler(APP_LOG_PATH, encoding="utf-8")
_handler.setFormatter(logging.Formatter("%(message)s"))
app_logger.addHandler(_handler)
app_logger.propagate = False

password_hasher = PasswordHasher()  # Argon2id（argon2-cffi の既定値）
_DUMMY_HASH = password_hasher.hash("lab-dummy-password-for-timing")


def redact(value):
    """認証情報らしい項目を伏せ字にする（入れ子の dict / list にも効かせる）。"""
    if isinstance(value, dict):
        return {k: (REDACTED if SENSITIVE_KEY_PATTERN.search(str(k)) else redact(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


def mask_email(email: str) -> str:
    local, _, domain = str(email).partition("@")
    return (local[:1] + "***@" + domain) if domain else "***"


def normalize_email(email: str) -> str:
    """メールアドレスの表記をそろえる（前後の空白を除き小文字にする）。

    登録・ログイン・既存ログの後始末のすべてでこの形を使い、DB の一意索引 lower(email) と合わせて、
    大文字・小文字だけ違う別の会員が作られないようにする。
    """
    return str(email).strip().lower()


def log_event(level: str, event: str, **fields) -> None:
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "level": level, "event": event, **redact(fields)}
    app_logger.info(json.dumps(rec, ensure_ascii=False))


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def audit(conn, event_type, actor, order_id, target_ref, decision, reason) -> None:
    conn.execute(
        "INSERT INTO access_audit_logs (event_type, actor_member_id, order_id, target_ref, decision, reason) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        (event_type, actor, order_id, (target_ref or "")[:200], decision, reason),
    )


PLAINTEXT_FIELD_RE = re.compile(r'("[^"]*(?:pass|pwd|secret|token)[^"]*"\s*:\s*)"(?:[^"\\]|\\.)*"', re.I)


def scrub_existing_logs() -> dict:
    """既存ログの平文を伏せ字にして保存領域の外へ移し、平文が残っていた会員を抽出する（何度流しても同じ結果）。"""
    exposed_emails: set[str] = set()
    scrubbed_entries = 0
    for path in LEGACY_LOG_PATHS:
        if not path.is_file():
            continue
        out_lines = []
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                new_line = PLAINTEXT_FIELD_RE.sub(r'\1"' + REDACTED + '"', line)
                scrubbed_entries += int(new_line != line)
                out_lines.append(new_line)
                continue
            body = rec.get("request_body") if isinstance(rec, dict) else None
            if isinstance(body, dict) and any(
                SENSITIVE_KEY_PATTERN.search(str(k)) and v not in (None, "", REDACTED) for k, v in body.items()
            ):
                scrubbed_entries += 1
                if body.get("email"):
                    exposed_emails.add(normalize_email(body["email"]))
                body["email"] = mask_email(body.get("email", ""))
            out_lines.append(json.dumps(redact(rec), ensure_ascii=False))
        archived = APP_LOG_PATH.parent / f"legacy-{path.name}"
        with archived.open("a", encoding="utf-8") as f:
            for ln in out_lines:
                f.write(ln + "\n")
        path.unlink()

    affected_members = 0
    with db() as conn:
        for email in sorted(exposed_emails):
            row = conn.execute("SELECT member_id FROM members WHERE lower(email) = %s", (email,)).fetchone()
            conn.execute(
                "INSERT INTO credential_exposure_findings (email, member_id, source) VALUES (%s, %s, 'app_log_register_failed') "
                "ON CONFLICT (email, source) DO NOTHING",
                (email, row[0] if row else None),
            )
        cur = conn.execute(
            "UPDATE members SET password_reset_required = TRUE, password_hash = NULL, password_scheme = 'reset_required' "
            "WHERE member_id IN (SELECT member_id FROM credential_exposure_findings WHERE member_id IS NOT NULL) "
            "AND password_scheme <> 'reset_required'"
        )
        affected_members = cur.rowcount
        total = conn.execute("SELECT count(*), count(member_id) FROM credential_exposure_findings").fetchone()
    return {"scrubbed_entries": scrubbed_entries, "newly_flagged": affected_members,
            "findings_total": total[0], "findings_members": total[1]}


def enforce_legacy_cutoff() -> int:
    with db() as conn:
        cur = conn.execute(
            "UPDATE members SET password_reset_required = TRUE, password_hash = NULL, password_scheme = 'reset_required' "
            "WHERE password_scheme = 'legacy_sha1' AND (last_login_at IS NULL OR last_login_at < %s::timestamptz)",
            (LEGACY_HASH_CUTOFF,),
        )
        return cur.rowcount


def purge_old_audit_logs() -> int:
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
    result = scrub_existing_logs()
    cut = enforce_legacy_cutoff()
    purged = purge_old_audit_logs()
    log_event("INFO", "app_started", log_scrub=result, legacy_rows_reset=cut, audit_purged=purged)
    yield


app = FastAPI(title="Lab Score Shop (hardened solution)", lifespan=lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)


def legacy_hash(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8")).hexdigest()


def member_from_token(conn, authorization: str | None) -> int | None:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    row = conn.execute("SELECT member_id FROM sessions WHERE token = %s", (token,)).fetchone()
    return row[0] if row else None


class RegisterIn(BaseModel):
    email: str
    display_name: str
    password: str


class LoginIn(BaseModel):
    email: str
    password: str


NO_STORE = {"Cache-Control": "no-store"}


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
    email = normalize_email(body.email)
    try:
        with db() as conn:
            # 小文字にそろえて保存し、DB の一意索引 lower(email) で大文字・小文字だけ違う重複も拒む
            row = conn.execute(
                "INSERT INTO members (email, display_name, password_hash, password_scheme, password_migrated_at) "
                "VALUES (%s, %s, %s, 'argon2id', now()) RETURNING member_id",
                (email, body.display_name, password_hasher.hash(body.password)),
            ).fetchone()
        log_event("INFO", "register_ok", member_id=row[0])
        return {"member_id": row[0]}
    except psycopg.Error as exc:
        # 層2：失敗の経路でも認証情報は伏せ字、メールアドレスも一部だけにする
        safe_body = redact(body.model_dump())
        safe_body["email"] = mask_email(email)
        log_event("ERROR", "register_failed", error=type(exc).__name__, request_body=safe_body)
        return JSONResponse(status_code=409, content={"detail": "registration_failed"})


@app.post("/api/login")
def login(body: LoginIn):
    with db() as conn:
        # 一意索引 lower(email) があるので、当たる行は多くても1件（大文字・小文字の違いで別の会員を引かない）
        row = conn.execute(
            "SELECT member_id, password_hash, password_scheme, password_reset_required FROM members WHERE lower(email) = %s",
            (normalize_email(body.email),),
        ).fetchone()
        if not row:
            try:
                password_hasher.verify(_DUMMY_HASH, body.password)
            except VerificationError:
                pass
            audit(conn, "login", None, None, "login", "denied", "invalid_credentials")
            raise HTTPException(status_code=401, detail="invalid_credentials")
        member_id, stored, scheme, reset_required = row
        # 層3：再設定が必須の行は、パスワードが正しくてもログインさせない
        if reset_required or stored is None or scheme == "reset_required":
            audit(conn, "login", member_id, None, "login", "denied", "password_reset_required")
            return JSONResponse(status_code=403, content={"detail": "password_reset_required"})
        ok = False
        if scheme == "legacy_sha1":
            if hmac.compare_digest(stored, legacy_hash(body.password)):
                ok = True
                # 層3：旧方式の行はログイン成功時に新方式へ移す
                conn.execute(
                    "UPDATE members SET password_hash = %s, password_scheme = 'argon2id', password_migrated_at = now() "
                    "WHERE member_id = %s AND password_scheme = 'legacy_sha1'",
                    (password_hasher.hash(body.password), member_id),
                )
        elif scheme == "argon2id":
            try:
                ok = password_hasher.verify(stored, body.password)
            except (VerifyMismatchError, InvalidHashError, VerificationError):
                ok = False
            if ok and password_hasher.check_needs_rehash(stored):
                conn.execute("UPDATE members SET password_hash = %s WHERE member_id = %s",
                             (password_hasher.hash(body.password), member_id))
        if not ok:
            audit(conn, "login", member_id, None, "login", "denied", "invalid_credentials")
            raise HTTPException(status_code=401, detail="invalid_credentials")
        token = "sess_" + secrets.token_urlsafe(24)
        conn.execute("INSERT INTO sessions (token, member_id) VALUES (%s, %s)", (token, member_id))
        conn.execute("UPDATE members SET last_login_at = now() WHERE member_id = %s", (member_id,))
        audit(conn, "login", member_id, None, "login", "allowed", "ok")
    return {"token": token, "member_id": member_id}


@app.get("/api/me/orders")
def my_orders(authorization: str | None = Header(default=None)):
    with db() as conn:
        member_id = member_from_token(conn, authorization)
        if member_id is None:
            raise HTTPException(status_code=401, detail="authentication_required")
        rows = conn.execute(
            "SELECT o.order_id, o.status, s.score_id, s.title, s.file_key FROM orders o "
            "JOIN scores s ON s.score_id = o.score_id WHERE o.buyer_member_id = %s ORDER BY o.order_id",
            (member_id,),
        ).fetchall()
    return JSONResponse(
        {"orders": [{"order_id": r[0], "status": r[1], "score_id": r[2], "title": r[3], "file_key": r[4]} for r in rows]},
        headers=NO_STORE,
    )


def _within_allowlist(path: pathlib.Path) -> bool:
    return any(path.parent == d.resolve() for d in DELIVERY_ALLOWED_DIRS)


@app.get("/api/orders/{order_id}/download")
def download(order_id: int, key: str | None = Query(default=None, max_length=200),
             authorization: str | None = Header(default=None)):
    target_ref = f"order:{order_id}:key:{key if key is not None else '-'}"
    with db() as conn:
        member_id = member_from_token(conn, authorization)
        if member_id is None:
            audit(conn, "delivery", None, order_id, target_ref, "denied", "unauthenticated")
            raise HTTPException(status_code=401, detail="authentication_required")

        def deny(reason: str):
            audit(conn, "delivery", member_id, order_id, target_ref, "denied", reason)
            return JSONResponse(status_code=404, content={"detail": "not_found"}, headers=NO_STORE)

        # 層1：注文IDから「この会員の支払い済みの注文」と購入した楽譜を引く
        row = conn.execute(
            "SELECT o.status, s.file_key FROM orders o JOIN scores s ON s.score_id = o.score_id "
            "WHERE o.order_id = %s AND o.buyer_member_id = %s",
            (order_id, member_id),
        ).fetchone()
        if not row:
            return deny("not_owner_or_not_found")
        status, file_key = row
        if status != "paid":
            return deny("not_paid")
        if key is not None and key != file_key:
            return deny("key_not_purchased")
        if not FILE_KEY_PATTERN.fullmatch(file_key):
            return deny("outside_allowlist")
        target = (STORAGE_ROOT / file_key).resolve()
        if not _within_allowlist(target) or not target.is_file():
            return deny("outside_allowlist")
        content = target.read_text(encoding="utf-8")
        audit(conn, "delivery", member_id, order_id, target_ref, "allowed", "purchased")
    return PlainTextResponse(content, headers=NO_STORE)
