package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"sort"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrations embed.FS

type Store struct {
	db *sql.DB
	*Queries
}

func Open(ctx context.Context, path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, "pragma foreign_keys = on"); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.ExecContext(ctx, "pragma busy_timeout = 5000"); err != nil {
		db.Close()
		return nil, err
	}
	if path != ":memory:" {
		if _, err := db.ExecContext(ctx, "pragma journal_mode = wal"); err != nil {
			db.Close()
			return nil, err
		}
	}
	if err := migrate(ctx, db); err != nil {
		db.Close()
		return nil, err
	}
	queries := New(db)
	return &Store{db: db, Queries: queries}, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) InsertRequesterInvestigationJob(ctx context.Context, investigation InsertRequesterInvestigationParams, job InsertAnalysisJobParams) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	queries := s.Queries.WithTx(tx)
	if err := queries.InsertRequesterInvestigation(ctx, investigation); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := queries.InsertAnalysisJob(ctx, job); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *Store) RequesterInvestigationSummary(ctx context.Context, id string) (string, error) {
	var summary string
	err := s.db.QueryRowContext(ctx, "select summary_json from requester_investigations where id = ?", id).Scan(&summary)
	return summary, err
}

func migrate(ctx context.Context, db *sql.DB) error {
	entries, err := fs.ReadDir(migrations, "migrations")
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		body, err := migrations.ReadFile("migrations/" + entry.Name())
		if err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, string(body)); err != nil {
			return fmt.Errorf("%s: %w", entry.Name(), err)
		}
	}
	return nil
}
