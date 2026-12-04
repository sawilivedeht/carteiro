package backup

import "github.com/carteiro-app/carteiro/internal/store"

// Migrations devolve as migrações de backup (faixa 600–699).
func Migrations() []store.Migration {
	return []store.Migration{
		{Module: "backup", Version: 600, SQL: schemaV600},
		{Module: "backup", Version: 601, SQL: schemaV601},
	}
}

const schemaV600 = `
CREATE TABLE backup_runs (
	id          INTEGER PRIMARY KEY,
	target      TEXT    NOT NULL,
	account     TEXT    NOT NULL,
	snapshot    TEXT    NOT NULL DEFAULT '',
	seq         INTEGER NOT NULL DEFAULT 0,
	started_at  INTEGER NOT NULL,
	finished_at INTEGER NOT NULL DEFAULT 0,
	objects     INTEGER NOT NULL DEFAULT 0,
	uploaded    INTEGER NOT NULL DEFAULT 0,
	bytes       INTEGER NOT NULL DEFAULT 0,
	status      TEXT    NOT NULL,
	error       TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX backup_runs_target_account ON backup_runs (target, account, started_at DESC);

CREATE TABLE backup_objects (
	target      TEXT    NOT NULL,
	key         TEXT    NOT NULL,
	size        INTEGER NOT NULL DEFAULT 0,
	uploaded_at INTEGER NOT NULL,
	PRIMARY KEY (target, key)
);

CREATE TABLE backup_state (
	target     TEXT    NOT NULL,
	account    TEXT    NOT NULL,
	last_seq   INTEGER NOT NULL DEFAULT 0,
	reconciled INTEGER NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (target, account)
);

CREATE TABLE backup_verifications (
	id          INTEGER PRIMARY KEY,
	target      TEXT    NOT NULL,
	account     TEXT    NOT NULL,
	snapshot    TEXT    NOT NULL DEFAULT '',
	seq         INTEGER NOT NULL DEFAULT 0,
	checked     INTEGER NOT NULL DEFAULT 0,
	status      TEXT    NOT NULL,
	error       TEXT    NOT NULL DEFAULT '',
	verified_at INTEGER NOT NULL
);
CREATE INDEX backup_verifications_target_account ON backup_verifications (target, account, verified_at DESC);
`

const schemaV601 = `
ALTER TABLE backup_state ADD COLUMN target_id  TEXT    NOT NULL DEFAULT '';
ALTER TABLE backup_state ADD COLUMN last_gc_at INTEGER NOT NULL DEFAULT 0;
`
