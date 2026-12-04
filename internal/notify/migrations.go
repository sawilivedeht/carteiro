package notify

import "github.com/carteiro-app/carteiro/internal/store"

// Migrations devolve as migrações de notify (faixa 500–599).
func Migrations() []store.Migration {
	return []store.Migration{
		{
			Module:  "notify",
			Version: 500,
			SQL:     schemaV500,
		},
		{
			Module:  "notify",
			Version: 501,
			SQL:     schemaV501,
		},
	}
}

const schemaV500 = `
CREATE TABLE reminders (
	id          INTEGER PRIMARY KEY,
	deadline_id INTEGER NOT NULL REFERENCES deadlines(id) ON DELETE CASCADE,
	stage       TEXT    NOT NULL,
	due_at      INTEGER NOT NULL,
	critical    INTEGER NOT NULL DEFAULT 0,
	status      TEXT    NOT NULL DEFAULT 'pending',
	created_at  INTEGER NOT NULL,
	updated_at  INTEGER NOT NULL,
	UNIQUE (deadline_id, stage)
);
CREATE INDEX reminders_status_due ON reminders (status, due_at);
CREATE INDEX reminders_deadline ON reminders (deadline_id);

CREATE TABLE notifications_log (
	id          INTEGER PRIMARY KEY,
	dedupe_key  TEXT    NOT NULL UNIQUE,
	deadline_id INTEGER REFERENCES deadlines(id) ON DELETE CASCADE,
	stage       TEXT    NOT NULL DEFAULT '',
	kind        TEXT    NOT NULL DEFAULT 'reminder',
	status      TEXT    NOT NULL,
	sent_at     INTEGER NOT NULL DEFAULT 0,
	created_at  INTEGER NOT NULL
);
CREATE INDEX notifications_log_sent_at ON notifications_log (sent_at);
CREATE INDEX notifications_log_deadline ON notifications_log (deadline_id);

CREATE TABLE notification_deliveries (
	id              INTEGER PRIMARY KEY,
	notification_id INTEGER NOT NULL REFERENCES notifications_log(id) ON DELETE CASCADE,
	channel         TEXT    NOT NULL,
	status          TEXT    NOT NULL,
	error           TEXT    NOT NULL DEFAULT '',
	sent_at         INTEGER NOT NULL
);
CREATE INDEX notification_deliveries_notif ON notification_deliveries (notification_id);

CREATE TABLE action_tokens_used (
	token_hash  TEXT    PRIMARY KEY,
	deadline_id INTEGER NOT NULL,
	action      TEXT    NOT NULL,
	used_at     INTEGER NOT NULL,
	expires_at  INTEGER NOT NULL
);
CREATE INDEX action_tokens_used_expires ON action_tokens_used (expires_at);

CREATE TABLE deadline_feedback (
	id          INTEGER PRIMARY KEY,
	deadline_id INTEGER NOT NULL REFERENCES deadlines(id) ON DELETE CASCADE,
	action      TEXT    NOT NULL,
	reason      TEXT    NOT NULL,
	created_at  INTEGER NOT NULL
);
CREATE INDEX deadline_feedback_deadline ON deadline_feedback (deadline_id);
`

const schemaV501 = `
ALTER TABLE reminders ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE reminders ADD COLUMN next_retry_at INTEGER NOT NULL DEFAULT 0;

CREATE TABLE reminder_plans (
	deadline_id INTEGER PRIMARY KEY REFERENCES deadlines(id) ON DELETE CASCADE,
	due_at      INTEGER NOT NULL,
	all_day     INTEGER NOT NULL,
	kind        TEXT    NOT NULL,
	updated_at  INTEGER NOT NULL
);
`
