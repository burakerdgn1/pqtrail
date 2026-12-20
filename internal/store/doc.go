// Package store is the Postgres query layer rebuilt from the transparency log.
//
// History tables are append-only: pqtrail_app has INSERT and SELECT only, and a
// trigger rejects UPDATE and DELETE for every role. consumption_pending and
// statement_pending are the exceptions. Each holds one write between the
// uniqueness check and the log append. Open refuses a database whose applied
// goose version is not 10.
package store
