// Package sqlitedrv registers the pure-Go SQLite driver used by this module.
// The driver is registered as "sqlite3" by the library and also as "sqlite",
// so existing database/sql opens keep working without linker flags.
// Full-text search (fts5) is registered for every new connection.
package sqlitedrv

import (
	"database/sql"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/driver"
	"github.com/ncruces/go-sqlite3/ext/fts5"
)

func init() {
	sqlite3.AutoExtension(fts5.Register)
	sql.Register("sqlite", &driver.SQLite{})
}
