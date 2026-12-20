package store

import (
	"context"
	"database/sql/driver"
	"errors"
	"io"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// pgDriver adapts pgx.Conn to database/sql so goose can apply the embedded
// migrations. One sql connection is one pgx connection, so SET ROLE in a
// non-transactional migration stays on that session.
type pgDriver struct{}

func (pgDriver) Open(dsn string) (driver.Conn, error) {
	c, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		return nil, err
	}
	return &pgSQLConn{c: c}, nil
}

type pgSQLConn struct {
	c  *pgx.Conn
	tx pgx.Tx
}

func (c *pgSQLConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("store: prepared statements are not used")
}

func (c *pgSQLConn) Close() error {
	return c.c.Close(context.Background())
}

func (c *pgSQLConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *pgSQLConn) BeginTx(ctx context.Context, _ driver.TxOptions) (driver.Tx, error) {
	tx, err := c.c.Begin(ctx)
	if err != nil {
		return nil, err
	}
	c.tx = tx
	return &pgSQLTx{c: c}, nil
}

func (c *pgSQLConn) Ping(ctx context.Context) error {
	return c.c.Ping(ctx)
}

func (c *pgSQLConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	tag, err := c.exec(ctx, query, args)
	if err != nil {
		return nil, err
	}
	return pgSQLResult{n: tag.RowsAffected()}, nil
}

func (c *pgSQLConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	var rows pgx.Rows
	var err error
	vals := namedValues(args)
	if c.tx != nil {
		rows, err = c.tx.Query(ctx, query, vals...)
	} else {
		rows, err = c.c.Query(ctx, query, vals...)
	}
	if err != nil {
		return nil, err
	}
	fields := rows.FieldDescriptions()
	cols := make([]string, len(fields))
	for i, f := range fields {
		cols[i] = f.Name
	}
	return &pgSQLRows{rows: rows, cols: cols}, nil
}

func (c *pgSQLConn) exec(ctx context.Context, query string, args []driver.NamedValue) (pgconn.CommandTag, error) {
	vals := namedValues(args)
	if c.tx != nil {
		return c.tx.Exec(ctx, query, vals...)
	}
	return c.c.Exec(ctx, query, vals...)
}

type pgSQLTx struct{ c *pgSQLConn }

func (t *pgSQLTx) Commit() error {
	err := t.c.tx.Commit(context.Background())
	t.c.tx = nil
	return err
}

func (t *pgSQLTx) Rollback() error {
	err := t.c.tx.Rollback(context.Background())
	t.c.tx = nil
	return err
}

type pgSQLResult struct{ n int64 }

func (r pgSQLResult) LastInsertId() (int64, error) {
	return 0, errors.New("store: no last insert id")
}

func (r pgSQLResult) RowsAffected() (int64, error) { return r.n, nil }

type pgSQLRows struct {
	rows pgx.Rows
	cols []string
}

func (r *pgSQLRows) Columns() []string { return r.cols }

func (r *pgSQLRows) Close() error {
	r.rows.Close()
	return r.rows.Err()
}

func (r *pgSQLRows) Next(dest []driver.Value) error {
	if !r.rows.Next() {
		if err := r.rows.Err(); err != nil {
			return err
		}
		return io.EOF
	}
	vals, err := r.rows.Values()
	if err != nil {
		return err
	}
	if len(vals) != len(dest) {
		return errors.New("store: column count")
	}
	for i, v := range vals {
		dv, err := driverValue(v)
		if err != nil {
			return err
		}
		dest[i] = dv
	}
	return nil
}

func namedValues(args []driver.NamedValue) []any {
	sorted := append([]driver.NamedValue(nil), args...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Ordinal < sorted[j].Ordinal })
	out := make([]any, len(sorted))
	for i, a := range sorted {
		out[i] = a.Value
	}
	return out
}

func driverValue(v any) (driver.Value, error) {
	switch n := v.(type) {
	case nil, string, bool, []byte, time.Time:
		return n, nil
	case int:
		return int64(n), nil
	case int8:
		return int64(n), nil
	case int16:
		return int64(n), nil
	case int32:
		return int64(n), nil
	case int64:
		return n, nil
	case uint32:
		return int64(n), nil
	case uint64:
		if n > uint64(^uint64(0)>>1) {
			return nil, errors.New("store: uint64 overflows driver value")
		}
		return int64(n), nil
	case float32:
		return float64(n), nil
	case float64:
		return n, nil
	default:
		return nil, errors.New("store: unsupported postgres value")
	}
}
