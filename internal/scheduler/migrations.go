package scheduler

import "github.com/carteiro-app/carteiro/internal/store"

// Migrations devolve as migrações do scheduler (faixa 800–899).
func Migrations() []store.Migration {
	return []store.Migration{{Module: "scheduler", Version: 800, SQL: schemaV800}}
}

const schemaV800 = `
CREATE TABLE jobs (
	id           INTEGER PRIMARY KEY,
	kind         TEXT    NOT NULL,
	payload      TEXT    NOT NULL DEFAULT '{}',
	unique_key   TEXT    UNIQUE,
	run_at       INTEGER NOT NULL,
	attempts     INTEGER NOT NULL DEFAULT 0,
	max_attempts INTEGER NOT NULL,
	state        TEXT    NOT NULL DEFAULT 'queued',
	lease_until  INTEGER NOT NULL DEFAULT 0,
	last_error   TEXT    NOT NULL DEFAULT '',
	created_at   INTEGER NOT NULL,
	updated_at   INTEGER NOT NULL
);
CREATE INDEX jobs_run_at ON jobs (state, run_at);
CREATE INDEX jobs_kind_state ON jobs (kind, state, run_at);

CREATE TABLE job_schedules (
	name        TEXT PRIMARY KEY,
	kind        TEXT    NOT NULL,
	every_ms    INTEGER NOT NULL,
	next_run_at INTEGER NOT NULL,
	last_run_at INTEGER NOT NULL DEFAULT 0
);
`
