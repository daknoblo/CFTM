package store

import (
	"database/sql"
	"io/fs"
	"path/filepath"
	"slices"
	"sort"
	"testing"
	"time"
)

// A database from before this feature must keep its data and gain the tables.
// oldDatabase returns a database as it was before the named migration.
func oldDatabase(t *testing.T, before string) (path string, exec func(query string, args ...any)) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	names, err := fs.Glob(migrationsFS, "migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(names)
	exec = func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TABLE schema_migrations (name TEXT PRIMARY KEY, applied_at INTEGER NOT NULL)`)
	for _, name := range names {
		if name >= "migrations/"+before {
			continue
		}
		body, err := migrationsFS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		exec(string(body))
		exec(`INSERT INTO schema_migrations VALUES (?, 1)`, name)
	}
	return path, exec
}

// What was recorded before counts up to the last moment the old version vouched for.
func TestMigrationKeepsOldLogSessions(t *testing.T) {
	path, exec := oldDatabase(t, "0008")
	exec(`INSERT INTO log_sessions (tunnel_id, started_at, ended_at) VALUES ('t1', 1000, 1300), ('t1', 2000, 2010)`)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	got, err := s.LogSessions(t.Context(), "t1", time.Unix(0, 0))
	if err != nil || len(got) != 2 || got[0].ConfirmedAt.Unix() != 1230 || got[1].ConfirmedAt.Unix() != 2000 {
		t.Errorf("LogSessions() = %+v, %v, want them confirmed until 1230 and 2000", got, err)
	}
}

// A migration that fails halfway must leave nothing behind that blocks the next start.
func TestFailedMigrationLeavesNothing(t *testing.T) {
	path, exec := oldDatabase(t, "0008")
	exec(`INSERT INTO log_sessions (tunnel_id, started_at, ended_at) VALUES ('t1', 1000, 1300)`)
	exec(`CREATE TRIGGER interrupt BEFORE UPDATE ON log_sessions BEGIN SELECT RAISE(ABORT, 'stopped'); END`)
	for range 2 {
		if s, err := Open(path); err == nil {
			_ = s.Close()
			t.Fatal("Open() error = nil, want the failed migration")
		}
	}
	exec(`DROP TRIGGER interrupt`)
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open() error = %v, want nil", err)
	}
	_ = s.Close()
}

func TestMigrationFromTheVersionBefore(t *testing.T) {
	path, exec := oldDatabase(t, "0006")
	exec(`INSERT INTO tunnels (id, name) VALUES ('t1', 'home-lab')`)
	exec(`INSERT INTO ignored_findings (code, tunnel_id) VALUES ('single_colo', 't1')`)

	for range 2 {
		s, err := Open(path)
		if err != nil {
			t.Fatalf("Open() error = %v, want nil", err)
		}
		if got, found, err := s.Tunnel(t.Context(), "t1"); err != nil || !found || got.Name != "home-lab" {
			t.Errorf("Tunnel() = %+v, %v, %v, want the old row", got, found, err)
		}
		if got, err := s.IgnoredFindings(t.Context()); err != nil || len(got) != 1 {
			t.Errorf("IgnoredFindings() = %+v, %v, want the old row", got, err)
		}
		now := time.Now()
		if err := s.AddLogPatterns(t.Context(), "t1", []LogPattern{{Fingerprint: "a", Count: 1, FirstSeen: now, LastSeen: now}}, 10); err != nil {
			t.Errorf("AddLogPatterns() error = %v, want nil", err)
		}
		if err := s.AddInsightRun(t.Context(), InsightRun{TunnelID: "t1", CreatedAt: now}); err != nil {
			t.Errorf("AddInsightRun() error = %v, want nil", err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestLogPatternsAreCountedAndLimited(t *testing.T) {
	s := openTest(t)
	now := time.Date(2026, 12, 1, 12, 30, 0, 0, time.UTC)
	add := func(fingerprint string, count int, at time.Time) {
		t.Helper()
		if err := s.AddLogPatterns(t.Context(), "t1", []LogPattern{{Fingerprint: fingerprint, Count: count, FirstSeen: at, LastSeen: at}}, 2); err != nil {
			t.Fatal(err)
		}
	}
	add("a", 5, now.Add(-48*time.Hour))
	add("a", 3, now)
	add("b", 1, now)
	add("c", 2, now)
	add("d", 4, now)
	add("a", 1, now)

	got, err := s.LogPatterns(t.Context(), "t1", now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string][2]int{}
	for _, p := range got {
		counts[p.Fingerprint] = [2]int{p.Count, p.Recent}
	}
	want := map[string][2]int{"a": {9, 4}, "b": {1, 1}, LogOverflow: {6, 6}}
	if len(counts) != len(want) {
		t.Errorf("patterns = %v, want %v", counts, want)
	}
	for k, v := range want {
		if counts[k] != v {
			t.Errorf("%s total and recent = %v, want %v", k, counts[k], v)
		}
	}

	// A quiet pattern makes room for a new one.
	add("e", 1, now.Add(25*time.Hour))
	got, err = s.LogPatterns(t.Context(), "t1", now)
	if err != nil {
		t.Fatal(err)
	}
	if listed := slices.ContainsFunc(got, func(p LogPattern) bool { return p.Fingerprint == "e" }); !listed || len(got) != 3 {
		t.Errorf("patterns = %+v, want the new one in place of a quiet one", got)
	}

	if err := s.PruneLogs(t.Context(), now.Add(26*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.LogPatterns(t.Context(), "", now); len(got) != 0 {
		t.Errorf("patterns after pruning = %+v, want none", got)
	}
}

func TestInsightRunsAreLimitedPerTunnel(t *testing.T) {
	s := openTest(t)
	for i := range maxInsightRuns + 5 {
		if err := s.AddInsightRun(t.Context(), InsightRun{TunnelID: "t1", CreatedAt: time.Now(), Discarded: i}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.InsightRuns(t.Context(), "t1", 100)
	if err != nil || len(got) != maxInsightRuns || got[0].Discarded != maxInsightRuns+4 {
		t.Errorf("runs = %d, newest %d (err %v), want the newest %d", len(got), got[0].Discarded, err, maxInsightRuns)
	}
}

// The page keeps showing the last assessment that worked, however often the model
// has failed since.
func TestLastGoodInsightRunOutlivesFailures(t *testing.T) {
	s := openTest(t)
	add := func(status, assessment string) {
		t.Helper()
		if err := s.AddInsightRun(t.Context(), InsightRun{TunnelID: "t1", CreatedAt: time.Now(), Status: status, Assessment: assessment}); err != nil {
			t.Fatal(err)
		}
	}
	add(InsightOK, "old")
	add(InsightOK, "good")
	for range maxInsightRuns + 5 {
		add(InsightFailed, "")
	}
	got, err := s.InsightRuns(t.Context(), "t1", 3)
	if err != nil || len(got) != 4 || got[0].Status != InsightFailed || got[3].Assessment != "good" {
		t.Errorf("InsightRuns() = %+v, %v, want three failures and the last good one", got, err)
	}
	if got, err := s.InsightRuns(t.Context(), "t1", 100); err != nil || len(got) != maxInsightRuns+1 {
		t.Errorf("kept %d runs (err %v), want the older good one gone", len(got), err)
	}
}

// Sessions that keep breaking off add up to a recording as well.
func TestLogRecording(t *testing.T) {
	s := openTest(t)
	start := time.Unix(100000, 0)
	add := func(minute int, length time.Duration, reason string) {
		t.Helper()
		at := start.Add(time.Duration(minute) * time.Minute)
		if _, err := s.StartLogSession(t.Context(), LogSession{TunnelID: "t1", StartedAt: at, EndedAt: at.Add(length), EndReason: reason}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want LogRecording) {
		t.Helper()
		got, err := s.LogRecording(t.Context(), "t1", 150*time.Second)
		if err != nil || !got.Tried.Equal(want.Tried) || !got.Began.Equal(want.Began) || !got.Completed.Equal(want.Completed) {
			t.Errorf("LogRecording() = %+v, %v, want %+v", got, err, want)
		}
	}
	check(LogRecording{})
	add(0, 0, "refused")
	check(LogRecording{Tried: start})
	add(1, time.Minute, "lost")
	add(3, time.Minute, "lost")
	add(5, time.Hour, "")
	check(LogRecording{Tried: start, Began: start.Add(time.Minute)})
	add(70, time.Minute, "lost")
	check(LogRecording{Tried: start, Began: start.Add(time.Minute), Completed: start.Add(71 * time.Minute)})
}

func TestLogPatternHours(t *testing.T) {
	s := openTest(t)
	hour := time.Now().Truncate(time.Hour)
	for ago, count := range map[time.Duration]int{0: 3, 2 * time.Hour: 5, 30 * time.Hour: 7} {
		at := hour.Add(-ago)
		if err := s.AddLogPatterns(t.Context(), "t1", []LogPattern{{Fingerprint: "a", Count: count, FirstSeen: at, LastSeen: at}}, 10); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.LogPatternHours(t.Context(), "t1", hour.Add(-23*time.Hour))
	if err != nil || len(got["a"]) != 2 || got["a"][hour.Unix()] != 3 || got["a"][hour.Add(-2*time.Hour).Unix()] != 5 {
		t.Errorf("LogPatternHours() = %v, %v, want 3 now and 5 two hours ago", got, err)
	}
}
