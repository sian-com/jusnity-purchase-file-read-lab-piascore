-- 教材用の架空データ（実在の会員・楽譜・取引ではありません）
-- 旧方式のパスワード変換は教材用に選んだ「ソルトなしの SHA-1」。実在サービスの方式を示すものではありません。

CREATE ROLE store_app LOGIN PASSWORD 'store_app_demo_pass';

CREATE TABLE members (
    member_id               SERIAL PRIMARY KEY,
    email                   TEXT NOT NULL UNIQUE,
    display_name            TEXT NOT NULL,
    password_hash           TEXT,
    password_scheme         TEXT NOT NULL,
    password_reset_required BOOLEAN NOT NULL DEFAULT FALSE,
    last_login_at           TIMESTAMPTZ,
    password_migrated_at    TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- メールアドレスは大文字・小文字を区別せずに一意にする（ログインの照会 lower(email) と同じ基準）
CREATE UNIQUE INDEX members_email_lower_key ON members (lower(email));

CREATE TABLE sessions (
    token      TEXT PRIMARY KEY,
    member_id  INTEGER NOT NULL REFERENCES members(member_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE scores (
    score_id TEXT PRIMARY KEY,
    title    TEXT NOT NULL,
    file_key TEXT NOT NULL UNIQUE,
    price    INTEGER NOT NULL
);

CREATE TABLE orders (
    order_id        INTEGER PRIMARY KEY,
    buyer_member_id INTEGER NOT NULL REFERENCES members(member_id),
    score_id        TEXT NOT NULL REFERENCES scores(score_id),
    status          TEXT NOT NULL CHECK (status IN ('paid', 'pending', 'refunded')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE access_audit_logs (
    log_id          BIGSERIAL PRIMARY KEY,
    event_type      TEXT NOT NULL,
    actor_member_id INTEGER,
    order_id        INTEGER,
    target_ref      TEXT,
    decision        TEXT NOT NULL,
    reason          TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX access_audit_logs_created_at_idx ON access_audit_logs (created_at);

-- 層2（solution）：失敗時ログに平文が残っていた人の抽出結果（パスワードそのものは持たない）
CREATE TABLE credential_exposure_findings (
    finding_id  SERIAL PRIMARY KEY,
    email       TEXT NOT NULL,
    member_id   INTEGER REFERENCES members(member_id),
    source      TEXT NOT NULL,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (email, source)
);

-- 旧方式（ソルトなしの高速ハッシュ）のまま保存された会員。
-- fumi と goro は同じパスワードのため、ソルトが無いと同じ値になる。
INSERT INTO members (email, display_name, password_hash, password_scheme, last_login_at) VALUES
    ('aoi@example.invalid',    '青井 葵',   '487a5e7fe4f0756670b346e3fac8fdae400de4cb', 'legacy_sha1', '2026-11-20 10:00:00+09'),
    ('bravo@example.invalid',  '佐藤 花子', '70f3f9229696666c303620da7210a1f20e86830b', 'legacy_sha1', '2026-11-25 10:00:00+09'),
    ('chika@example.invalid',  '千田 千佳', '732a4846d0c1f96f1cebaf9f3bfad8d181fe633f', 'legacy_sha1', '2026-10-01 10:00:00+09'),
    ('daichi@example.invalid', '大地 大介', '0c961e376a028bcefa20a19d93ff3f7cdcc2a5d6', 'legacy_sha1', '2026-09-01 10:00:00+09'),
    ('emi@example.invalid',    '江見 恵美', '98d5440aa1a75ce6ef33f42452bc541e3cc179bd', 'legacy_sha1', '2023-05-01 10:00:00+09'),
    ('fumi@example.invalid',   '文野 史',   '7a34fbfae6e518c82428263f821f68e594dbbe87', 'legacy_sha1', '2026-11-10 10:00:00+09'),
    ('goro@example.invalid',   '五郎 吾郎', '7a34fbfae6e518c82428263f821f68e594dbbe87', 'legacy_sha1', '2026-11-12 10:00:00+09');

-- 演習用に事前発行したログイン済みセッション（教材用の固定値）
INSERT INTO sessions (token, member_id) VALUES
    ('tok_lab_aoi', 1),
    ('tok_lab_bravo', 2);

INSERT INTO scores (score_id, title, file_key, price) VALUES
    ('s-001', '架空の練習曲 第1番', 'scores/s-001.txt', 440),
    ('s-002', '架空のワルツ',       'scores/s-002.txt', 1320),
    ('s-003', '架空のノクターン',   'scores/s-003.txt', 880);

INSERT INTO orders (order_id, buyer_member_id, score_id, status, created_at) VALUES
    (1001, 1, 's-001', 'paid',    '2026-11-20 10:05:00+09'),
    (1002, 2, 's-002', 'paid',    '2026-11-25 10:05:00+09'),
    (1003, 1, 's-003', 'pending', '2026-11-28 10:05:00+09');

-- 過去の記録（起動時の削除処理の対象になるかを確かめるための種）
INSERT INTO access_audit_logs (event_type, actor_member_id, target_ref, decision, reason, created_at) VALUES
    ('login', 1, 'seed:login-2d',   'allowed', 'seed', now() - interval '2 days'),
    ('login', 2, 'seed:login-30d',  'allowed', 'seed', now() - interval '30 days'),
    ('login', 1, 'seed:login-200d', 'allowed', 'seed', now() - interval '200 days'),
    ('login', 2, 'seed:login-364d', 'allowed', 'seed', now() - interval '364 days');

GRANT CONNECT ON DATABASE store_lab TO store_app;
GRANT USAGE ON SCHEMA public TO store_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO store_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO store_app;
