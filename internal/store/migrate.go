package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"

	"github.com/pressly/goose/v3"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// Migrate applies every embedded goose migration. adminDSN is the migration
// role (the container superuser in tests). pqtrail_migrate owns the tables
// created by those migrations.
func Migrate(ctx context.Context, adminDSN string) error {
	return migrateUpTo(ctx, adminDSN, SchemaVersion)
}

// migrateUpTo applies embedded migrations through version inclusive.
// version >= SchemaVersion runs goose up, which stops at the newest file.
func migrateUpTo(ctx context.Context, adminDSN string, version int64) error {
	if adminDSN == "" {
		return errors.New("store: empty database url")
	}
	if version < 1 {
		return errors.New("store: migration version must be positive")
	}
	db, err := sql.Open("pqtrail-pgx", adminDSN)
	if err != nil {
		return fmt.Errorf("store: open: %w", err)
	}
	defer func() { _ = db.Close() }()
	// 0001 sets the session role. One connection keeps that role on this session.
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("store: ping: %w", err)
	}
	sub, err := fs.Sub(migrationFiles, "migrations")
	if err != nil {
		return fmt.Errorf("store: migrations: %w", err)
	}
	provider, err := goose.NewProvider(
		goose.DialectPostgres,
		db,
		sub,
		goose.WithSlog(slog.New(slog.DiscardHandler)),
	)
	if err != nil {
		return fmt.Errorf("store: goose: %w", err)
	}
	if version >= SchemaVersion {
		if _, err := provider.Up(ctx); err != nil {
			return fmt.Errorf("store: migrate: %w", err)
		}
		return nil
	}
	if _, err := provider.UpTo(ctx, version); err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}
	return nil
}
