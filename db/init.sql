-- 教材用の架空データのみ。実在の組織・人物・メールアドレスとは関係ありません。
-- 複数の利用組織（テナント）が1つの管理画面基盤を共有する、架空の業務用注文ポータルを想定しています。

CREATE ROLE portal_app LOGIN PASSWORD 'portal_app_demo_pass';

CREATE TABLE tenants (
    tenant_id INTEGER PRIMARY KEY,
    tenant_code TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL
);

INSERT INTO tenants (tenant_id, tenant_code, display_name) VALUES
    (1, 'org_alpha', 'アルファ・サンプル株式会社'),
    (2, 'org_bravo', 'ブラボー・サンプル株式会社'),
    (3, 'org_charlie', 'チャーリー・サンプル株式会社');

-- 管理画面にログインするアカウント。role は組織内での役割
--   user_admin : 利用組織の管理者（ユーザ管理者）
--   org_staff  : 利用組織の担当者
--   member     : 一般の利用者
CREATE TABLE portal_accounts (
    account_id INTEGER PRIMARY KEY,
    tenant_id INTEGER NOT NULL REFERENCES tenants(tenant_id),
    role TEXT NOT NULL CHECK (role IN ('user_admin', 'org_staff', 'member')),
    login_name TEXT NOT NULL UNIQUE,
    api_token_sha256 TEXT NOT NULL UNIQUE
);

INSERT INTO portal_accounts (account_id, tenant_id, role, login_name, api_token_sha256) VALUES
    (1, 1, 'user_admin', 'alpha_admin',   encode(sha256('tok_alpha_admin'::bytea), 'hex')),
    (2, 1, 'org_staff',  'alpha_staff',   encode(sha256('tok_alpha_staff'::bytea), 'hex')),
    (3, 1, 'member',     'alpha_member',  encode(sha256('tok_alpha_member'::bytea), 'hex')),
    (4, 2, 'user_admin', 'bravo_admin',   encode(sha256('tok_bravo_admin'::bytea), 'hex')),
    (5, 3, 'user_admin', 'charlie_admin', encode(sha256('tok_charlie_admin'::bytea), 'hex'));

-- 各組織の利用者（架空）
CREATE TABLE members (
    member_id INTEGER PRIMARY KEY,
    tenant_id INTEGER NOT NULL REFERENCES tenants(tenant_id),
    member_code TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT NOT NULL,
    address TEXT NOT NULL
);

INSERT INTO members (member_id, tenant_id, member_code, full_name, email, phone, address) VALUES
    (1, 1, 'M-1001', '山田 太郎', 'taro.yamada@example.invalid',    '090-0000-0011', '東京都サンプル区1-1-1'),
    (2, 1, 'M-1002', '佐藤 花子', 'hanako.sato@example.invalid',    '090-0000-0012', '東京都サンプル区1-1-2'),
    (3, 1, 'M-1003', '鈴木 一郎', 'ichiro.suzuki@example.invalid',  '090-0000-0013', '東京都サンプル区1-1-3'),
    (4, 1, 'M-1004', '高橋 次郎', 'jiro.takahashi@example.invalid', '090-0000-0014', '東京都サンプル区1-1-4'),
    (5, 2, 'M-2001', '伊藤 美咲', 'misaki.ito@example.invalid',     '090-0000-0021', '東京都サンプル区2-2-1'),
    (6, 2, 'M-2002', '渡辺 健太', 'kenta.watanabe@example.invalid', '090-0000-0022', '東京都サンプル区2-2-2'),
    (7, 2, 'M-2003', '中村 彩',   'aya.nakamura@example.invalid',   '090-0000-0023', '東京都サンプル区2-2-3'),
    (8, 3, 'M-3001', '小林 誠',   'makoto.kobayashi@example.invalid', '090-0000-0031', '東京都サンプル区3-3-1'),
    (9, 3, 'M-3002', '加藤 愛',   'ai.kato@example.invalid',        '090-0000-0032', '東京都サンプル区3-3-2');

-- ブロックアドレス：送ったメールが届かなかったアドレス（架空）
CREATE TABLE blocked_addresses (
    block_id INTEGER PRIMARY KEY,
    tenant_id INTEGER NOT NULL REFERENCES tenants(tenant_id),
    member_id INTEGER NOT NULL REFERENCES members(member_id),
    email TEXT NOT NULL,
    bounce_reason TEXT NOT NULL,
    blocked_at TIMESTAMPTZ NOT NULL
);

INSERT INTO blocked_addresses (block_id, tenant_id, member_id, email, bounce_reason, blocked_at) VALUES
    (101, 1, 1, 'taro.yamada@example.invalid',      'mailbox_full',     '2025-08-04 09:00:00+09'),
    (102, 1, 2, 'hanako.sato@example.invalid',      'user_unknown',     '2025-08-11 09:00:00+09'),
    (103, 1, 3, 'ichiro.suzuki@example.invalid',    'domain_not_found', '2025-08-18 09:00:00+09'),
    (201, 2, 5, 'misaki.ito@example.invalid',       'user_unknown',     '2025-08-05 09:00:00+09'),
    (202, 2, 6, 'kenta.watanabe@example.invalid',   'mailbox_full',     '2025-08-12 09:00:00+09'),
    (203, 2, 7, 'aya.nakamura@example.invalid',     'user_unknown',     '2025-08-19 09:00:00+09'),
    (301, 3, 8, 'makoto.kobayashi@example.invalid', 'domain_not_found', '2025-08-06 09:00:00+09'),
    (302, 3, 9, 'ai.kato@example.invalid',          'mailbox_full',     '2025-08-13 09:00:00+09');

-- 設計工程で定めた「役割ごとの操作可否」（教材用の設計表）。行が無い組み合わせは不可
CREATE TABLE role_permissions (
    role TEXT NOT NULL,
    feature_key TEXT NOT NULL,
    can_view BOOLEAN NOT NULL DEFAULT FALSE,
    can_download BOOLEAN NOT NULL DEFAULT FALSE,
    can_delete BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (role, feature_key)
);

INSERT INTO role_permissions (role, feature_key, can_view, can_download, can_delete) VALUES
    ('user_admin', 'blocked_address_search', TRUE,  TRUE,  TRUE),
    ('org_staff',  'blocked_address_search', TRUE,  FALSE, FALSE),
    ('user_admin', 'member_bulk_export',     FALSE, TRUE,  FALSE);

-- 委託先の週次自動更新で配備された機能と、発注側（サービス提供者）の事前確認の結果（教材用）
--   owner_review_status: pending（未確認） / approved（確認・承認済み） / rejected（差し戻し）
CREATE TABLE feature_releases (
    feature_key TEXT PRIMARY KEY,
    description TEXT NOT NULL,
    deployed_by TEXT NOT NULL,
    deployed_at TIMESTAMPTZ NOT NULL,
    owner_review_status TEXT NOT NULL CHECK (owner_review_status IN ('pending', 'approved', 'rejected')),
    owner_reviewed_at TIMESTAMPTZ
);

INSERT INTO feature_releases (feature_key, description, deployed_by, deployed_at, owner_review_status, owner_reviewed_at) VALUES
    ('blocked_address_search', 'ブロックアドレスの検索・一覧・CSV出力・解除', 'vendor_weekly_update', '2025-07-29 22:00:00+09', 'approved', '2025-08-01 10:00:00+09'),
    ('member_bulk_export',     '利用者情報の一括CSV出力',                    'vendor_weekly_update', '2025-09-02 22:00:00+09', 'pending',  NULL);

-- 管理機能の操作記録（教材用）
CREATE TABLE admin_access_logs (
    log_id BIGSERIAL PRIMARY KEY,
    logged_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_account_id INTEGER,
    actor_tenant_id INTEGER,
    feature_key TEXT NOT NULL,
    operation TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    decision TEXT NOT NULL,
    returned_count INTEGER NOT NULL DEFAULT 0
);

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

-- アプリ接続ロールは、画面APIに必要な最小限の権限だけを持つ
GRANT SELECT ON tenants, members TO portal_app;
-- 認証に使う列だけを読めるようにする（login_name などは読ませない）
GRANT SELECT (account_id, tenant_id, role, api_token_sha256) ON portal_accounts TO portal_app;
GRANT SELECT, DELETE ON blocked_addresses TO portal_app;

-- 層2・層3：設計表（操作可否）と承認状態はアプリから読むだけ。アプリ自身が書き換えて権限や承認を広げられないようにする
GRANT SELECT ON role_permissions, feature_releases TO portal_app;

-- 層4：操作記録は追記（INSERT）のみ。アプリロールからの閲覧・改ざん・削除は拒否する
GRANT INSERT (actor_account_id, actor_tenant_id, feature_key, operation, target_ref, decision, returned_count) ON admin_access_logs TO portal_app;
GRANT USAGE ON SEQUENCE admin_access_logs_log_id_seq TO portal_app;
