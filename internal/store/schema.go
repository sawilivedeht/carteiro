package store

// Migrations devolve as migrações do schema principal (módulo "store",
// versões 1–99). Open as aplica sempre; passá-las de novo é inofensivo.
//
// Convenções: instantes em INTEGER (Unix em milissegundos, 0 = ausente),
// listas em TEXT JSON, booleanos em INTEGER 0/1.
func Migrations() []Migration {
	return []Migration{{Module: "store", Version: 1, SQL: schemaV1}}
}

const schemaV1 = `
CREATE TABLE accounts (
	id             INTEGER PRIMARY KEY,
	address        TEXT    NOT NULL UNIQUE COLLATE NOCASE,
	username       TEXT    NOT NULL UNIQUE,
	display_name   TEXT    NOT NULL DEFAULT '',
	provider       TEXT    NOT NULL,
	imap_host      TEXT    NOT NULL DEFAULT '',
	imap_port      INTEGER NOT NULL DEFAULT 993,
	auth_kind      TEXT    NOT NULL,
	secret_ref     TEXT    NOT NULL DEFAULT '',
	status         TEXT    NOT NULL DEFAULT 'active',
	enabled        INTEGER NOT NULL DEFAULT 1,
	allow_cloud_ai INTEGER NOT NULL DEFAULT 0,
	created_at     INTEGER NOT NULL
);

CREATE TABLE folders (
	id            INTEGER PRIMARY KEY,
	account_id    INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
	name          TEXT    NOT NULL,
	delimiter     TEXT    NOT NULL DEFAULT '',
	special_use   TEXT    NOT NULL DEFAULT '',
	uidvalidity   INTEGER NOT NULL DEFAULT 0,
	uidnext       INTEGER NOT NULL DEFAULT 0,
	highestmodseq INTEGER NOT NULL DEFAULT 0,
	last_sync_at  INTEGER NOT NULL DEFAULT 0,
	UNIQUE (account_id, name)
);

CREATE TABLE messages (
	id                INTEGER PRIMARY KEY,
	account_id        INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
	folder_id         INTEGER NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
	uid               INTEGER NOT NULL,
	gmail_msgid       INTEGER NOT NULL DEFAULT 0,
	message_id_header TEXT    NOT NULL DEFAULT '',
	thread_key        TEXT    NOT NULL DEFAULT '',
	from_name         TEXT    NOT NULL DEFAULT '',
	from_email        TEXT    NOT NULL DEFAULT '',
	to_json           TEXT    NOT NULL DEFAULT '[]',
	cc_json           TEXT    NOT NULL DEFAULT '[]',
	subject           TEXT    NOT NULL DEFAULT '',
	date              INTEGER NOT NULL,
	size              INTEGER NOT NULL DEFAULT 0,
	flags_json        TEXT    NOT NULL DEFAULT '[]',
	labels_json       TEXT    NOT NULL DEFAULT '[]',
	seen              INTEGER NOT NULL DEFAULT 0,
	has_attachments   INTEGER NOT NULL DEFAULT 0,
	blob_sha256       TEXT    NOT NULL DEFAULT '',
	snippet           TEXT    NOT NULL DEFAULT '',
	is_bulk           INTEGER NOT NULL DEFAULT 0,
	ai_status         TEXT    NOT NULL DEFAULT 'pending',
	created_at        INTEGER NOT NULL,
	updated_at        INTEGER NOT NULL,
	UNIQUE (folder_id, uid)
);
CREATE INDEX messages_account_date ON messages (account_id, date DESC);
CREATE INDEX messages_date_id ON messages (date DESC, id DESC);
CREATE INDEX messages_message_id_header ON messages (message_id_header);
CREATE INDEX messages_thread_key ON messages (thread_key);
CREATE INDEX messages_ai_pending ON messages (ai_status) WHERE ai_status = 'pending';

-- Texto limpo (extraído pelo mimex) e índice de busca FTS5 com conteúdo externo.
CREATE TABLE message_text (
	message_id INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
	subject    TEXT NOT NULL DEFAULT '',
	from_text  TEXT NOT NULL DEFAULT '',
	body       TEXT NOT NULL DEFAULT ''
);
CREATE VIRTUAL TABLE messages_fts USING fts5(
	subject, from_text, body,
	content='message_text',
	content_rowid='message_id',
	tokenize='unicode61 remove_diacritics 2'
);
CREATE TRIGGER message_text_ai AFTER INSERT ON message_text BEGIN
	INSERT INTO messages_fts (rowid, subject, from_text, body)
	VALUES (new.message_id, new.subject, new.from_text, new.body);
END;
CREATE TRIGGER message_text_ad AFTER DELETE ON message_text BEGIN
	INSERT INTO messages_fts (messages_fts, rowid, subject, from_text, body)
	VALUES ('delete', old.message_id, old.subject, old.from_text, old.body);
END;
CREATE TRIGGER message_text_au AFTER UPDATE ON message_text BEGIN
	INSERT INTO messages_fts (messages_fts, rowid, subject, from_text, body)
	VALUES ('delete', old.message_id, old.subject, old.from_text, old.body);
	INSERT INTO messages_fts (rowid, subject, from_text, body)
	VALUES (new.message_id, new.subject, new.from_text, new.body);
END;

CREATE TABLE attachments (
	id         INTEGER PRIMARY KEY,
	message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
	part_path  TEXT    NOT NULL,
	filename   TEXT    NOT NULL DEFAULT '',
	mime       TEXT    NOT NULL DEFAULT 'application/octet-stream',
	size       INTEGER NOT NULL DEFAULT 0,
	sha256     TEXT    NOT NULL DEFAULT '',
	inline     INTEGER NOT NULL DEFAULT 0,
	content_id TEXT    NOT NULL DEFAULT '',
	UNIQUE (message_id, part_path)
);

CREATE TABLE classifications (
	message_id     INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
	category       TEXT    NOT NULL,
	priority       INTEGER NOT NULL,
	source         TEXT    NOT NULL,
	confidence     REAL    NOT NULL DEFAULT 0,
	reason         TEXT    NOT NULL DEFAULT '',
	model          TEXT    NOT NULL DEFAULT '',
	prompt_version TEXT    NOT NULL DEFAULT '',
	updated_at     INTEGER NOT NULL
);
CREATE INDEX classifications_category ON classifications (category);
CREATE INDEX classifications_priority ON classifications (priority);

CREATE TABLE summaries (
	message_id     INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
	text           TEXT    NOT NULL,
	source         TEXT    NOT NULL,
	model          TEXT    NOT NULL DEFAULT '',
	prompt_version TEXT    NOT NULL DEFAULT '',
	updated_at     INTEGER NOT NULL
);

-- Prazos. message_id NULL = prazo criado à mão. due_day é a data local de
-- due_at (fuso de DB.SetLocation) e entra na chave de deduplicação.
CREATE TABLE deadlines (
	id           INTEGER PRIMARY KEY,
	message_id   INTEGER REFERENCES messages(id) ON DELETE CASCADE,
	account_id   INTEGER REFERENCES accounts(id) ON DELETE CASCADE,
	kind         TEXT    NOT NULL,
	title        TEXT    NOT NULL,
	due_at       INTEGER NOT NULL,
	due_day      TEXT    NOT NULL,
	all_day      INTEGER NOT NULL DEFAULT 0,
	source_quote TEXT    NOT NULL DEFAULT '',
	amount_cents INTEGER,
	status       TEXT    NOT NULL DEFAULT 'open',
	snooze_until INTEGER,
	source       TEXT    NOT NULL,
	confidence   REAL    NOT NULL DEFAULT 0,
	created_at   INTEGER NOT NULL,
	updated_at   INTEGER NOT NULL
);
CREATE INDEX deadlines_status_due ON deadlines (status, due_at);
CREATE INDEX deadlines_message ON deadlines (message_id);
CREATE UNIQUE INDEX deadlines_dedupe ON deadlines (message_id, kind, due_day)
	WHERE message_id IS NOT NULL;

CREATE TABLE extracts (
	id         INTEGER PRIMARY KEY,
	message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
	kind       TEXT    NOT NULL,
	value      TEXT    NOT NULL,
	UNIQUE (message_id, kind, value)
);

CREATE TABLE rules (
	id         INTEGER PRIMARY KEY,
	account_id INTEGER REFERENCES accounts(id) ON DELETE CASCADE,
	name       TEXT    NOT NULL DEFAULT '',
	enabled    INTEGER NOT NULL DEFAULT 1,
	position   INTEGER NOT NULL DEFAULT 0,
	field      TEXT    NOT NULL,
	op         TEXT    NOT NULL,
	value      TEXT    NOT NULL,
	category   TEXT    NOT NULL DEFAULT '',
	priority   INTEGER,
	mark_bulk  INTEGER NOT NULL DEFAULT 0,
	skip_ai    INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL
);

CREATE TABLE settings (
	key        TEXT PRIMARY KEY,
	value      TEXT    NOT NULL,
	updated_at INTEGER NOT NULL
);
`
