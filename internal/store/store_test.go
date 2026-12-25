package store

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"pqtrail/internal/evidence"
)

const (
	PostgresImage = "postgres:17@sha256:2c8b5bd9fc09bfde001dd6a6f7cd19294a20be098d555b64c945a1de8a233a49"
	RyukImage     = "testcontainers/ryuk:0.14.0@sha256:7c1a8a9a47c780ed0f983770a662f80deb115d95cce3e2daa3d12115b8cd28f0"
	testPassword  = "pqtrail-test"
)

var (
	startOnce sync.Once
	startErr  error
	pgAdmin   string
	pgStop    func()
)

func TestMain(m *testing.M) {
	// v0.45.0 does not read TESTCONTAINERS_RYUK_CONTAINER_IMAGE. The reaper
	// this process uses is the digest-pinned container started before postgres.Run.
	id, err := newTestSessionID()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	testSessionID = id
	if err := os.Setenv("TESTCONTAINERS_SESSION_ID", testSessionID); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	stopProxy, err := startDockerListProxy()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	code := m.Run()
	if pgStop != nil {
		pgStop()
	}
	stopPinnedRyuk()
	stopProxy()
	os.Exit(code)
}

func postgresAdmin(t *testing.T) string {
	t.Helper()
	startOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		if err := startPinnedRyuk(ctx); err != nil {
			startErr = err
			return
		}
		ctr, err := postgres.Run(ctx, PostgresImage,
			postgres.BasicWaitStrategies(),
			postgres.WithUsername("postgres"),
			postgres.WithPassword(testPassword),
			postgres.WithDatabase("pqtrail"),
			onHostPort(),
		)
		if err != nil {
			startErr = err
			return
		}
		dsn, err := ctr.ConnectionString(context.Background(), "sslmode=disable")
		if err != nil {
			startErr = err
			return
		}
		pgAdmin = dsn
		pgStop = func() {
			cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer ccancel()
			_ = ctr.Terminate(cctx)
		}
	})
	if startErr != nil {
		t.Fatal(startErr)
	}
	return pgAdmin
}

// onHostPort publishes Postgres on a loopback port that is free on the host.
// The Docker daemon's own choice does not look at the host. The port lies
// below the ephemeral ranges of macOS (49152) and Linux (32768), so the kernel
// does not hand it to another socket before Docker binds it.
func onHostPort() testcontainers.CustomizeRequestOption {
	return func(req *testcontainers.GenericContainerRequest) error {
		port, err := freeHostPort()
		if err != nil {
			return err
		}
		return testcontainers.WithHostConfigModifier(func(hc *container.HostConfig) {
			hc.PortBindings = network.PortMap{network.MustParsePort("5432/tcp"): {{
				HostIP: netip.MustParseAddr("127.0.0.1"), HostPort: strconv.Itoa(port),
			}}}
		})(req)
	}
}

// freeHostPort walks the range from a random start and returns the first port
// this host can bind. The random start keeps parallel test binaries apart.
func freeHostPort() (int, error) {
	const first, count = 20000, 12000
	n, err := rand.Int(rand.Reader, big.NewInt(count))
	if err != nil {
		return 0, err
	}
	for i := range count {
		port := first + (int(n.Int64())+i)%count
		l, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			continue
		}
		return port, l.Close()
	}
	return 0, errors.New("no free host port")
}

func TestMigrateEmptyToVersion5(t *testing.T) {
	ctx := context.Background()
	admin := freshDB(t, ctx)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if got := gooseMax(t, ctx, admin); got != 11 {
		t.Fatalf("version %d", got)
	}
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if got := gooseMax(t, ctx, admin); got != 11 {
		t.Fatalf("version after second migrate %d", got)
	}
	if owner := tableOwner(t, ctx, admin, "projects"); owner != "pqtrail_migrate" {
		t.Fatalf("projects owner %s", owner)
	}
	if owner := tableOwner(t, ctx, admin, "findings"); owner != "pqtrail_migrate" {
		t.Fatalf("findings owner %s", owner)
	}
	if owner := tableOwner(t, ctx, admin, "principals"); owner != "pqtrail_migrate" {
		t.Fatalf("principals owner %s", owner)
	}
}

func TestMigrateFromVersion3(t *testing.T) {
	ctx := context.Background()
	admin := freshDB(t, ctx)
	if err := migrateUpTo(ctx, admin, 3); err != nil {
		t.Fatal(err)
	}
	if got := gooseMax(t, ctx, admin); got != 3 {
		t.Fatalf("version %d", got)
	}
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if got := gooseMax(t, ctx, admin); got != 11 {
		t.Fatalf("version %d", got)
	}
}

func TestOpenRejectsOtherVersion(t *testing.T) {
	ctx := context.Background()
	admin := freshDB(t, ctx)
	if err := migrateUpTo(ctx, admin, 3); err != nil {
		t.Fatal(err)
	}
	if err := enableApp(ctx, admin); err != nil {
		t.Fatal(err)
	}
	app, err := applicationDSN(admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, app); err == nil || !contains(err.Error(), "not 11") {
		t.Fatal(err)
	}
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	st, err := Open(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
}

func TestHistoryAppendOnly(t *testing.T) {
	ctx := context.Background()
	admin, app, _ := openReady(t, ctx)
	super := mustConnect(t, ctx, admin)
	defer func() { _ = super.Close(ctx) }()
	asApp := mustConnect(t, ctx, app)
	defer func() { _ = asApp.Close(ctx) }()

	var superuser bool
	if err := super.QueryRow(ctx, `SELECT rolsuper FROM pg_roles WHERE rolname = 'pqtrail_app'`).Scan(&superuser); err != nil {
		t.Fatal(err)
	}
	if superuser {
		t.Fatal("pqtrail_app is superuser")
	}
	if privilege(t, ctx, super, "pqtrail_app", "projects", "INSERT") != true ||
		privilege(t, ctx, super, "pqtrail_app", "projects", "SELECT") != true ||
		privilege(t, ctx, super, "pqtrail_app", "projects", "UPDATE") != false ||
		privilege(t, ctx, super, "pqtrail_app", "projects", "DELETE") != false ||
		privilege(t, ctx, super, "pqtrail_app", "consumption_pending", "INSERT") != true ||
		privilege(t, ctx, super, "pqtrail_app", "consumption_pending", "DELETE") != true ||
		privilege(t, ctx, super, "pqtrail_app", "consumption_pending", "UPDATE") != false ||
		privilege(t, ctx, super, "pqtrail_app", "statement_pending", "INSERT") != true ||
		privilege(t, ctx, super, "pqtrail_app", "statement_pending", "DELETE") != true ||
		privilege(t, ctx, super, "pqtrail_app", "statement_pending", "UPDATE") != false {
		t.Fatal("privileges")
	}
	if triggers(t, ctx, super, "projects") != 1 {
		t.Fatal("projects trigger")
	}
	if triggers(t, ctx, super, "consumption_pending") != 0 || triggers(t, ctx, super, "statement_pending") != 0 {
		t.Fatal("pending trigger")
	}

	if _, err := asApp.Exec(ctx, `INSERT INTO projects (id, name) VALUES ('p', 'n')`); err != nil {
		t.Fatal(err)
	}
	if _, err := asApp.Exec(ctx, `UPDATE projects SET name = 'm' WHERE id = 'p'`); err == nil {
		t.Fatal("app update succeeded")
	}
	if _, err := asApp.Exec(ctx, `DELETE FROM projects WHERE id = 'p'`); err == nil {
		t.Fatal("app delete succeeded")
	}
	if _, err := super.Exec(ctx, `UPDATE projects SET name = 'm' WHERE id = 'p'`); err == nil || !contains(err.Error(), "append-only") {
		t.Fatal(err)
	}
	if _, err := super.Exec(ctx, `DELETE FROM projects WHERE id = 'p'`); err == nil || !contains(err.Error(), "append-only") {
		t.Fatal(err)
	}
	var name string
	if err := asApp.QueryRow(ctx, `SELECT name FROM projects WHERE id = 'p'`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if name != "n" {
		t.Fatalf("name %s", name)
	}
}

func TestDerivedStatus(t *testing.T) {
	ctx := context.Background()
	_, app, st := openReady(t, ctx)
	conn := mustConnect(t, ctx, app)
	defer func() { _ = conn.Close(ctx) }()
	var statusCols int
	if err := conn.QueryRow(ctx, `
SELECT count(*)
FROM information_schema.columns
WHERE table_schema = 'public'
  AND column_name = 'status'
  AND table_name <> 'finding_status'`).Scan(&statusCols); err != nil {
		t.Fatal(err)
	}
	if statusCols != 0 {
		t.Fatalf("status columns %d", statusCols)
	}
	var nullable string
	if err := conn.QueryRow(ctx, `
SELECT is_nullable FROM information_schema.columns
WHERE table_schema = 'public' AND table_name = 'scans' AND column_name = 'witness_time'`).Scan(&nullable); err != nil {
		t.Fatal(err)
	}
	if nullable != "YES" {
		t.Fatalf("witness_time nullable %s", nullable)
	}

	fix := trustWithSeverities(t, []string{"critical", "critical", "critical"}, 2)
	putTrust(t, ctx, st, fix)
	log := &appendLog{}
	witness := time.Date(2026, 2, 15, 12, 0, 0, 0, time.UTC)
	t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	insertProjectAsset(t, ctx, conn, "p1", "demo", "a1", "asset-1")
	// Omitting witness_time must keep working. This scan sets it because
	// acceptance is judged at that recorded day, not at scanned_at.
	insertScanRow(t, ctx, conn, "s1", "p1", t0, &witness)
	insertFindingRow(t, ctx, conn, "f1", "p1", evidence.DigestOf([]byte("fp-open")), "a1", "s1", "o1", "high", true)
	wantFindingStatus(t, ctx, st, "f1", "open")
	if got := findingStatus(t, ctx, conn, "f1"); got != "open" {
		t.Fatalf("view f1 %s", got)
	}

	insertScanRow(t, ctx, conn, "s2", "p1", t0.Add(time.Hour), &witness)
	insertFindingRow(t, ctx, conn, "f2", "p1", evidence.DigestOf([]byte("fp-resolved")), "a1", "s1", "o2", "high", false)
	wantFindingStatus(t, ctx, st, "f2", "resolved")

	fpOK := evidence.DigestOf([]byte("fp-accepted"))
	insertFindingRow(t, ctx, conn, "f3", "p1", fpOK, "a1", "s2", "o3", "high", true)
	storeRisk(t, ctx, st, log, fix, "p1", fpOK, "high", "2026-01-01", "2026-03-01", "in window", 1)
	wantFindingStatus(t, ctx, st, "f3", "accepted")
	if got := findingStatus(t, ctx, conn, "f3"); got == "accepted" {
		t.Fatal("view still reports acceptance")
	}

	fpOld := evidence.DigestOf([]byte("fp-expired"))
	insertFindingRow(t, ctx, conn, "f4", "p1", fpOld, "a1", "s2", "o4", "high", true)
	storeRisk(t, ctx, st, log, fix, "p1", fpOld, "high", "2026-01-01", "2026-01-20", "already over", 1)
	wantFindingStatus(t, ctx, st, "f4", "expired")
}

func TestFindingStatusTransitions(t *testing.T) {
	ctx := context.Background()
	_, app, st := openReady(t, ctx)
	conn := mustConnect(t, ctx, app)
	defer func() { _ = conn.Close(ctx) }()

	fix := trustWithSeverities(t, []string{"critical", "critical", "critical"}, 2)
	putTrust(t, ctx, st, fix)
	log := &appendLog{}
	t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	witness := time.Date(2026, 2, 15, 12, 0, 0, 0, time.UTC)
	insertProjectAsset(t, ctx, conn, "ps", "status", "as", "asset-s")
	insertScanRow(t, ctx, conn, "ss", "ps", t0, &witness)

	fpBoth := evidence.DigestOf([]byte("fp-both"))
	insertFindingRow(t, ctx, conn, "f-both", "ps", fpBoth, "as", "ss", "o-both", "high", true)
	wantFindingStatus(t, ctx, st, "f-both", "open")

	_, liveEnv, liveApprovals := storeRisk(t, ctx, st, log, fix, "ps", fpBoth, "high", "2026-01-01", "2026-03-01", "in window", 1)
	wantFindingStatus(t, ctx, st, "f-both", "accepted")
	storeRisk(t, ctx, st, log, fix, "ps", fpBoth, "high", "2026-01-01", "2026-01-20", "older window", 1)
	wantFindingStatus(t, ctx, st, "f-both", "accepted")

	fpExp := evidence.DigestOf([]byte("fp-expired-only"))
	insertFindingRow(t, ctx, conn, "f-exp", "ps", fpExp, "as", "ss", "o-exp", "high", true)
	storeRisk(t, ctx, st, log, fix, "ps", fpExp, "high", "2026-01-01", "2026-01-20", "expired only", 1)
	wantFindingStatus(t, ctx, st, "f-exp", "expired")

	revokeRisk(t, ctx, st, log, fix, liveEnv, liveApprovals[0], 1)
	wantFindingStatus(t, ctx, st, "f-both", "open")

	fpRev := evidence.DigestOf([]byte("fp-revoked"))
	insertFindingRow(t, ctx, conn, "f-rev", "ps", fpRev, "as", "ss", "o-rev", "high", true)
	_, revEnv, revApprovals := storeRisk(t, ctx, st, log, fix, "ps", fpRev, "high", "2026-01-01", "2026-03-01", "revoked alone", 1)
	revokeRisk(t, ctx, st, log, fix, revEnv, revApprovals[0], 1)
	wantFindingStatus(t, ctx, st, "f-rev", "open")

	fpCon := evidence.DigestOf([]byte("fp-consumed"))
	insertFindingRow(t, ctx, conn, "f-con", "ps", fpCon, "as", "ss", "o-con", "high", true)
	reqID, _, _ := storeRisk(t, ctx, st, log, fix, "ps", fpCon, "high", "2026-01-01", "2026-03-01", "consumed risk", 1)
	mustExec(t, ctx, conn, `
INSERT INTO consumptions (request_id, leaf, log_index)
VALUES ($1, $2, 90)`, reqID, []byte("consumed"))
	wantFindingStatus(t, ctx, st, "f-con", "accepted")

	insertProjectAsset(t, ctx, conn, "pt", "scans", "at", "asset-t")
	insertScanRow(t, ctx, conn, "s-old", "pt", t0, nil)
	fpScan := evidence.DigestOf([]byte("fp-scan"))
	insertFindingRow(t, ctx, conn, "f-scan", "pt", fpScan, "at", "s-old", "o-old", "high", true)
	insertScanRow(t, ctx, conn, "s-new", "pt", t0.Add(time.Hour), nil)
	wantFindingStatus(t, ctx, st, "f-scan", "resolved")
	var last string
	if err := conn.QueryRow(ctx, `SELECT last_scan_id FROM findings WHERE id = 'f-scan'`).Scan(&last); err != nil {
		t.Fatal(err)
	}
	if last != "s-old" {
		t.Fatalf("last_scan_id %s", last)
	}
	mustExec(t, ctx, conn, `
INSERT INTO finding_observations (id, finding_id, scan_id, severity, policy_digest)
VALUES ('o-new', 'f-scan', 's-new', 'high', $1)`, []byte{12})
	wantFindingStatus(t, ctx, st, "f-scan", "open")
	if err := conn.QueryRow(ctx, `SELECT last_scan_id FROM findings WHERE id = 'f-scan'`).Scan(&last); err != nil {
		t.Fatal(err)
	}
	if last != "s-old" {
		t.Fatalf("last_scan_id after observation %s", last)
	}
}

func TestConsumeConcurrent(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	leaf := []byte("leaf-concurrent-32-bytes-pad!!")
	var appends atomic.Int32
	var nils, consumed, other atomic.Int32
	var otherMsg atomic.Value
	start := make(chan struct{})
	var ready sync.WaitGroup
	var done sync.WaitGroup
	ready.Add(50)
	done.Add(50)
	for range 50 {
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			err := st.Consume(ctx, "req-once", leaf, func(context.Context) (uint64, error) {
				appends.Add(1)
				time.Sleep(20 * time.Millisecond)
				return 7, nil
			})
			switch {
			case err == nil:
				nils.Add(1)
			case errors.Is(err, ErrConsumed):
				consumed.Add(1)
			default:
				other.Add(1)
				otherMsg.Store(err.Error())
			}
		}()
	}
	ready.Wait()
	close(start)
	done.Wait()
	if other.Load() != 0 {
		t.Fatal(otherMsg.Load())
	}
	if nils.Load() != 1 || consumed.Load() != 49 || appends.Load() != 1 {
		t.Fatalf("nils %d consumed %d appends %d", nils.Load(), consumed.Load(), appends.Load())
	}
	if got := countQuery(t, ctx, st, `SELECT count(*) FROM consumption_pending`); got != 0 {
		t.Fatalf("pending %d", got)
	}
	if got := countQuery(t, ctx, st, `SELECT count(*) FROM consumptions`); got != 1 {
		t.Fatalf("consumptions %d", got)
	}
}

func TestReconcileDuringAppendKeepsTheRequest(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	leaf := []byte("leaf-race-one")
	entered := make(chan struct{})
	release := make(chan struct{})
	var appends atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- st.Consume(ctx, "req-race", leaf, func(context.Context) (uint64, error) {
			appends.Add(1)
			close(entered)
			<-release
			return 11, nil
		})
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := st.Reconcile(short, func([]byte) (uint64, bool, error) { return 0, false, nil }); err != nil {
		t.Fatal(err)
	}
	err := st.Consume(short, "req-race", []byte("leaf-race-two"), func(context.Context) (uint64, error) {
		appends.Add(1)
		return 12, nil
	})
	if !errors.Is(err, ErrConsumed) {
		t.Fatalf("second consume: %v", err)
	}
	if appends.Load() != 1 {
		t.Fatalf("appends %d", appends.Load())
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if appends.Load() != 1 {
		t.Fatalf("appends after release %d", appends.Load())
	}
	if got := countQuery(t, ctx, st, `SELECT count(*) FROM consumptions WHERE request_id = 'req-race' AND log_index = 11`); got != 1 {
		t.Fatalf("consumptions %d", got)
	}
	if got := countQuery(t, ctx, st, `SELECT count(*) FROM consumption_pending`); got != 0 {
		t.Fatalf("pending %d", got)
	}
}

func TestConsumeAppendErrorThenReconcile(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	leaf := []byte("leaf-append-failed")
	calls := 0
	err := st.Consume(ctx, "req-fail", leaf, func(context.Context) (uint64, error) {
		calls++
		return 0, errors.New("append failed")
	})
	if err == nil || err.Error() != "append failed" || calls != 1 {
		t.Fatal(err)
	}
	if got := countQuery(t, ctx, st, `SELECT count(*) FROM consumption_pending`); got != 1 {
		t.Fatalf("pending %d", got)
	}
	if got := countQuery(t, ctx, st, `SELECT count(*) FROM consumptions`); got != 0 {
		t.Fatalf("consumptions %d", got)
	}
	if err := st.Reconcile(ctx, func([]byte) (uint64, bool, error) { return 0, false, nil }); err != nil {
		t.Fatal(err)
	}
	if got := countQuery(t, ctx, st, `SELECT count(*) FROM consumption_pending`); got != 0 {
		t.Fatalf("pending after reconcile %d", got)
	}
	if err := st.Consume(ctx, "req-fail", leaf, func(context.Context) (uint64, error) { return 4, nil }); err != nil {
		t.Fatal(err)
	}
	if got := countQuery(t, ctx, st, `SELECT count(*) FROM consumptions WHERE request_id = 'req-fail' AND log_index = 4`); got != 1 {
		t.Fatalf("later consume %d", got)
	}
}

func TestReconcileLanded(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	leaf := []byte("leaf-landed")
	if err := st.withConn(ctx, func(conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `INSERT INTO consumption_pending (request_id, leaf) VALUES ('req-landed', $1)`, leaf)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	lookups := 0
	logHas := func(got []byte) (uint64, bool, error) {
		lookups++
		if string(got) == string(leaf) {
			return 5, true, nil
		}
		return 0, false, nil
	}
	if err := st.Reconcile(ctx, logHas); err != nil {
		t.Fatal(err)
	}
	pending := countQuery(t, ctx, st, `SELECT count(*) FROM consumption_pending`)
	cons := countQuery(t, ctx, st, `SELECT count(*) FROM consumptions WHERE request_id = 'req-landed' AND log_index = 5`)
	logs := countQuery(t, ctx, st, `SELECT count(*) FROM log_entries WHERE log_index = 5 AND kind = 'consumption'`)
	if pending != 0 || cons != 1 || logs != 1 || lookups != 1 {
		t.Fatalf("pending %d cons %d logs %d lookups %d", pending, cons, logs, lookups)
	}
	before := snapshot(t, ctx, st)
	if err := st.Reconcile(ctx, logHas); err != nil {
		t.Fatal(err)
	}
	after := snapshot(t, ctx, st)
	if before != after || lookups != 1 {
		t.Fatalf("second reconcile changed rows %d -> %d lookups %d", before, after, lookups)
	}
}

func TestRebuildIdempotent(t *testing.T) {
	ctx := context.Background()
	_, app, st := openReady(t, ctx)
	defer st.Close()
	conn := mustConnect(t, ctx, app)
	defer func() { _ = conn.Close(ctx) }()
	mustExec(t, ctx, conn, `INSERT INTO projects (id, name) VALUES ('keep', 'history')`)
	entries := []Entry{
		{Index: 1, Leaf: []byte("leaf-c"), Kind: KindConsumption, RequestID: "c1"},
		{Index: 2, Leaf: []byte("leaf-r"), Kind: KindRevocation, RequestID: "r1"},
	}
	if _, err := st.Rebuild(ctx, entries); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Rebuild(ctx, entries); err != nil {
		t.Fatal(err)
	}
	if got := countQuery(t, ctx, st, `SELECT count(*) FROM consumptions`); got != 1 {
		t.Fatalf("consumptions %d", got)
	}
	if got := countQuery(t, ctx, st, `SELECT count(*) FROM revocations`); got != 1 {
		t.Fatalf("revocations %d", got)
	}
	if got := countQuery(t, ctx, st, `SELECT count(*) FROM log_entries`); got != 2 {
		t.Fatalf("log entries %d", got)
	}
	var name string
	if err := conn.QueryRow(ctx, `SELECT name FROM projects WHERE id = 'keep'`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if name != "history" {
		t.Fatalf("project %s", name)
	}
	if _, err := st.Rebuild(ctx, []Entry{{Index: 9, Leaf: []byte("x"), Kind: "other", RequestID: "z"}}); err == nil {
		t.Fatal("bad kind inserted")
	}
	if got := countQuery(t, ctx, st, `SELECT count(*) FROM consumptions`) + countQuery(t, ctx, st, `SELECT count(*) FROM revocations`); got != 2 {
		t.Fatalf("rows after bad kind %d", got)
	}
}

func openReady(t *testing.T, ctx context.Context) (admin, app string, st *Store) {
	t.Helper()
	admin = freshDB(t, ctx)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if err := enableApp(ctx, admin); err != nil {
		t.Fatal(err)
	}
	var err error
	app, err = applicationDSN(admin)
	if err != nil {
		t.Fatal(err)
	}
	st, err = Open(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	return admin, app, st
}

func freshDB(t *testing.T, ctx context.Context) string {
	t.Helper()
	admin := postgresAdmin(t)
	conn := mustConnect(t, ctx, admin)
	defer func() { _ = conn.Close(ctx) }()
	rows, err := conn.Query(ctx, `
SELECT pg_terminate_backend(pid)
FROM pg_stat_activity
WHERE datname = current_database() AND pid <> pg_backend_pid()`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	mustExec(t, ctx, conn, `DROP SCHEMA IF EXISTS public CASCADE`)
	mustExec(t, ctx, conn, `CREATE SCHEMA public`)
	mustExec(t, ctx, conn, `GRANT ALL ON SCHEMA public TO postgres`)
	mustExec(t, ctx, conn, `GRANT ALL ON SCHEMA public TO PUBLIC`)
	dropRole(t, ctx, conn, "pqtrail_migrate")
	dropRole(t, ctx, conn, "pqtrail_app")
	return admin
}

func dropRole(t *testing.T, ctx context.Context, conn *pgx.Conn, role string) {
	t.Helper()
	var exists bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, role).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if !exists {
		return
	}
	switch role {
	case "pqtrail_migrate":
		mustExec(t, ctx, conn, `GRANT pqtrail_migrate TO postgres`)
		mustExec(t, ctx, conn, `REVOKE pqtrail_migrate FROM postgres`)
		mustExec(t, ctx, conn, `DROP OWNED BY pqtrail_migrate`)
		mustExec(t, ctx, conn, `DROP ROLE pqtrail_migrate`)
	case "pqtrail_app":
		mustExec(t, ctx, conn, `DROP OWNED BY pqtrail_app`)
		mustExec(t, ctx, conn, `DROP ROLE pqtrail_app`)
	default:
		t.Fatalf("role %s", role)
	}
}

func enableApp(ctx context.Context, admin string) error {
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()
	_, err = conn.Exec(ctx, `ALTER ROLE pqtrail_app WITH LOGIN PASSWORD 'pqtrail-test'`)
	return err
}

func applicationDSN(admin string) (string, error) {
	u, err := url.Parse(admin)
	if err != nil {
		return "", err
	}
	u.User = url.UserPassword("pqtrail_app", testPassword)
	return u.String(), nil
}

func gooseMax(t *testing.T, ctx context.Context, dsn string) int64 {
	t.Helper()
	conn := mustConnect(t, ctx, dsn)
	defer func() { _ = conn.Close(ctx) }()
	var v int64
	if err := conn.QueryRow(ctx, `SELECT COALESCE(MAX(version_id), 0) FROM goose_db_version WHERE is_applied`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func tableOwner(t *testing.T, ctx context.Context, dsn, table string) string {
	t.Helper()
	conn := mustConnect(t, ctx, dsn)
	defer func() { _ = conn.Close(ctx) }()
	var owner string
	if err := conn.QueryRow(ctx, `SELECT tableowner FROM pg_tables WHERE schemaname = 'public' AND tablename = $1`, table).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	return owner
}

func privilege(t *testing.T, ctx context.Context, conn *pgx.Conn, role, table, priv string) bool {
	t.Helper()
	var ok bool
	if err := conn.QueryRow(ctx, `SELECT has_table_privilege($1, $2, $3)`, role, table, priv).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

func triggers(t *testing.T, ctx context.Context, conn *pgx.Conn, table string) int {
	t.Helper()
	var n int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_trigger WHERE tgrelid = $1::regclass AND NOT tgisinternal`, table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func findingStatus(t *testing.T, ctx context.Context, conn *pgx.Conn, id string) string {
	t.Helper()
	var status string
	if err := conn.QueryRow(ctx, `SELECT status FROM finding_status WHERE finding_id = $1`, id).Scan(&status); err != nil {
		t.Fatal(err)
	}
	return status
}

func countQuery(t *testing.T, ctx context.Context, st *Store, q string) int {
	t.Helper()
	var n int
	if err := st.withConn(ctx, func(conn *pgx.Conn) error {
		return conn.QueryRow(ctx, q).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

func snapshot(t *testing.T, ctx context.Context, st *Store) int {
	t.Helper()
	return countQuery(t, ctx, st, `SELECT count(*) FROM consumption_pending`) +
		countQuery(t, ctx, st, `SELECT count(*) FROM consumptions`) +
		countQuery(t, ctx, st, `SELECT count(*) FROM revocations`) +
		countQuery(t, ctx, st, `SELECT count(*) FROM log_entries`) +
		countQuery(t, ctx, st, `SELECT count(*) FROM projects`)
}

func mustConnect(t *testing.T, ctx context.Context, dsn string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func mustExec(t *testing.T, ctx context.Context, conn *pgx.Conn, q string, args ...any) {
	t.Helper()
	if _, err := conn.Exec(ctx, q, args...); err != nil {
		t.Fatal(err)
	}
}

func contains(s, sub string) bool {
	return strings.Contains(s, sub)
}
