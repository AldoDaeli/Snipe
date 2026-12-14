CREATE TABLE IF NOT EXISTS checks (
    id          BIGSERIAL PRIMARY KEY,
    ioc_type    TEXT        NOT NULL CHECK (ioc_type IN ('ip', 'domain', 'url', 'hash')),
    ioc_value   TEXT        NOT NULL,
    score       SMALLINT    NOT NULL CHECK (score BETWEEN 0 AND 100),
    verdict     TEXT        NOT NULL CHECK (verdict IN ('berbahaya', 'mencurigakan', 'aman', 'tidak_diketahui')),
    results     JSONB       NOT NULL,
    cached      BOOLEAN     NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS checks_lookup_idx  ON checks (ioc_type, ioc_value, created_at DESC);
CREATE INDEX IF NOT EXISTS checks_created_idx ON checks (created_at DESC);
CREATE INDEX IF NOT EXISTS checks_verdict_idx ON checks (verdict, created_at DESC);

CREATE TABLE IF NOT EXISTS feed_cache (
    id          INT PRIMARY KEY,
    data        JSONB       NOT NULL,
    fetched_at  TIMESTAMPTZ NOT NULL
);
