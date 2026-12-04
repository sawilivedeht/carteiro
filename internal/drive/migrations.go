package drive

import "github.com/carteiro-app/carteiro/internal/store"

// Migrations devolve as migrações do cache de IDs do Google Drive (faixa 650–699).
func Migrations() []store.Migration {
	return []store.Migration{{Module: "drive", Version: 650, SQL: schemaV650}}
}

const schemaV650 = `
CREATE TABLE drive_ids (
	path       TEXT    PRIMARY KEY,
	id         TEXT    NOT NULL,
	updated_at INTEGER NOT NULL DEFAULT 0
);
`
