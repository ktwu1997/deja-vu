package usage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWornSessionsSinceDeduplicatesByInto(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DEJA_INDEX_DIR", dir)
	p := Path(dir)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}

	t0 := time.Now().UTC().Add(-time.Hour)
	evs := []Event{
		// Multiple recalls of s1 into the same consumer session target-A must count once.
		{Time: t0.Add(1 * time.Minute), Kind: KindRecall, SessionIDs: []string{"s1"}, Into: "target-A"},
		{Time: t0.Add(2 * time.Minute), Kind: KindContext, SessionIDs: []string{"s1"}, Into: "target-A"},
		{Time: t0.Add(3 * time.Minute), Kind: KindBlame, SessionIDs: []string{"s1", "s1"}, Into: "target-A"},
		// Distinct consumer session counts separately.
		{Time: t0.Add(4 * time.Minute), Kind: KindRecall, SessionIDs: []string{"s1"}, Into: "target-B"},
		// Empty Into retains legacy counting so untagged events still aggregate.
		{Time: t0.Add(5 * time.Minute), Kind: KindRecall, SessionIDs: []string{"s2"}, Into: ""},
		{Time: t0.Add(6 * time.Minute), Kind: KindContext, SessionIDs: []string{"s2"}, Into: ""},
	}
	lines := make([]string, 0, len(evs))
	for _, e := range evs {
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(b))
	}
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got := WornSessionsSince(dir, t0)
	if got["s1"] != 2 {
		t.Fatalf("s1 worn count = %d, want 2 (target-A + target-B)", got["s1"])
	}
	if got["s2"] != 2 {
		t.Fatalf("s2 worn count = %d, want 2 (untagged events)", got["s2"])
	}
}
