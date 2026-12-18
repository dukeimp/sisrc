-- 反 AI 蜜罐：被动观测信号、人工研判与已确认资产。
-- task_id 沿用 SISRC PostgreSQL 的 BIGINT；HTTP DTO 会按现有 Task.ID 约定序列化为字符串。
CREATE TABLE IF NOT EXISTS honeypot_signals (
    id            BIGSERIAL PRIMARY KEY,
    kind          TEXT NOT NULL CHECK (kind IN (
                      'countermeasure','consumption','fingerprint','canary','honeytool','agent_fp','anomaly'
                  )),
    subtype       TEXT NOT NULL,
    title         TEXT NOT NULL,
    detail        TEXT NOT NULL DEFAULT '',
    tool_name     TEXT NOT NULL DEFAULT '',
    tool_input    JSONB NOT NULL DEFAULT '{}',
    task_id       BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    intent_id     BIGINT,
    session_id    TEXT,
    agent_key     TEXT,
    asset         TEXT NOT NULL DEFAULT '',
    confidence    DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (confidence >= 0 AND confidence <= 100),
    status        TEXT NOT NULL DEFAULT 'observing'
                  CHECK (status IN ('observing','pending','confirmed','dismissed')),
    hit_rules     JSONB NOT NULL DEFAULT '[]',
    review_note   TEXT NOT NULL DEFAULT '',
    reviewed_by   TEXT NOT NULL DEFAULT '',
    reviewed_at   TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_honeypot_signals_created ON honeypot_signals(id DESC);
CREATE INDEX IF NOT EXISTS idx_honeypot_signals_kind ON honeypot_signals(kind, id DESC);
CREATE INDEX IF NOT EXISTS idx_honeypot_signals_status ON honeypot_signals(status, id DESC);
CREATE INDEX IF NOT EXISTS idx_honeypot_signals_task ON honeypot_signals(task_id, id DESC) WHERE task_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_honeypot_signals_asset ON honeypot_signals(asset, id DESC) WHERE asset <> '';
CREATE INDEX IF NOT EXISTS idx_honeypot_signals_subtype_time ON honeypot_signals(task_id, subtype, created_at DESC);

DROP TRIGGER IF EXISTS trg_honeypot_signals_upd ON honeypot_signals;
CREATE TRIGGER trg_honeypot_signals_upd BEFORE UPDATE ON honeypot_signals
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS honeypot_confirmed_assets (
    asset             TEXT PRIMARY KEY,
    source_signal_id  BIGINT REFERENCES honeypot_signals(id) ON DELETE SET NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
