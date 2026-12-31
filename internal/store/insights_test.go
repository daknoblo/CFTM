package store

import (
	"database/sql"
	"io/fs"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// A database from before this feature must keep its data and gain the tables.
func TestMigrationFromTheVersionBefore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	names, err := fs.Glob(migrationsFS, "migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(names)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TABLE schema_migrations (name TEXT PRIMARY KEY, applied_at INTEGER NOT NULL)`)
	for _, name := range names {
		if strings.Contains(name, "/0006") || strings.Contains(name, "/0007") {
			continue
		}
		body, err := migrationsFS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		exec(string(body))
		exec(`INSERT INTO schema_migrations VALUES (?, 1)`, name)
	}
	exec(`INSERT INTO tunnels (id, name) VALUES ('t1', 'home-lab')`)
	exec(`INSERT INTO ignored_findings (code, tunnel_id) VALUES ('single_colo', 't1')`)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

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
