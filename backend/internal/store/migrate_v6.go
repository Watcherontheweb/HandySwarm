package store

// migrateV6 is the set A ledger marker (plan 3.9, G2-38). It carries no DDL of its own: the import
// (ImportSetADone) empties and drops the credential table, drops webauthn_credentials and invites, and flips the
// authority mode of set A to ledger inside one transaction. This migration only records that the database has been
// through that import, so a binary that predates the ledger (max version 5) refuses it through the existing
// "database newer than the binary" check. A fresh database applies it as a no-op marker.
var migrateV6 = []string{
	`SELECT 1`, // no-op: the ledger row is the whole migration; the import itself is ImportSetADone
}
