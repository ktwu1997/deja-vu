package stats

import (
	"reflect"
	"testing"
	"time"

	"github.com/vshulcz/deja-vu/internal/model"
	"github.com/vshulcz/deja-vu/internal/search"
)

func TestBuildFromSummariesParity(t *testing.T) {
	ist := time.FixedZone("UTC+5:30", 5*3600+30*60)
	base := time.Date(2026, 6, 15, 18, 40, 0, 0, time.UTC)

	sessions := []model.Session{
		{
			ID:      "s1",
			Harness: "claude",
			Project: "alex/api",
			Path:    "/Users/alex/api/s1.jsonl",
			Title:   "First session",
			Started: base.Add(-10 * 24 * time.Hour),
			Updated: base.Add(-2 * time.Hour),
			Messages: []model.Message{
				{Role: "user", Text: "picking up work handed off from a previous run\nHow does connection pool retry work?", Time: base.Add(-9 * 24 * time.Hour)},
				{Role: "assistant", Text: "déjà vu: reuse backoff formula (deja:abc12345)", Time: base.Add(-8 * 24 * time.Hour)},
				{Role: "user", Text: "why does build cache invalidate on tag?", Time: base.Add(-24 * time.Hour)},
				{Role: "assistant", Text: "deja:abc12345 mentions tag hash", Time: base.Add(-23 * time.Hour)},
			},
		},
		{
			// Fork/copy carrying identical timestamp for repeated question should not double-count,
			// while a later ask in another session SHOULD count as repeat.
			ID:      "s2",
			Harness: "codex",
			Project: "alex/api",
			Path:    "/Users/alex/api/s2.jsonl",
			Started: base.Add(-3 * 24 * time.Hour),
			Updated: base,
			Messages: []model.Message{
				{Role: "user", Text: "why does build cache invalidate on tag?", Time: base.Add(-24 * time.Hour)},
				{Role: "user", Text: "How does connection pool retry work?", Time: base.Add(-1 * time.Hour)},
				{Role: "user", Text: "為什麼資料庫連接池超時", Time: time.Time{}}, // zero-time CJK question
				{Role: "assistant", Text: "run ssh -i /Users/alex/.ssh/id host on 203.0.113.10\ndéjà vu: fixed (deja:def67890)", Time: base},
			},
		},
		{
			ID:      "s3",
			Harness: "opencode",
			Project: "",
			Path:    "/Users/alex/misc/s3.jsonl",
			Started: base.Add(-2 * time.Hour),
			Updated: base.Add(-30 * time.Minute),
			Messages: []model.Message{
				{Role: "user", Text: "为什么资料库连接池超时", Time: base.Add(-20 * time.Minute)},
				{Role: "assistant", Text: "checked", Time: time.Time{}},
			},
		},
	}

	sums := make([]SessionSummary, len(sessions))
	for i, s := range sessions {
		sums[i] = SummarizeSession(s)
	}
	if !sums[1].HasSSH {
		t.Fatal("expected HasSSH=true on s2")
	}
	if !sums[0].HandoffIn || sums[1].HandoffIn {
		t.Fatalf("unexpected HandoffIn flags: s1=%v s2=%v", sums[0].HandoffIn, sums[1].HandoffIn)
	}

	for _, loc := range []*time.Location{time.UTC, ist} {
		now := base.In(loc)
		want := Build(sessions, now)
		got := BuildFromSummaries(sums, now)
		if !reflect.DeepEqual(want, got) {
			t.Fatalf("loc=%s parity mismatch:\nwant=%+v\ngot=%+v", loc, want, got)
		}
	}

	// Empty corpus parity
	wantEmpty := Build(nil, base.In(ist))
	gotEmpty := BuildFromSummaries(nil, base.In(ist))
	if !reflect.DeepEqual(wantEmpty, gotEmpty) {
		t.Fatalf("empty parity mismatch:\nwant=%+v\ngot=%+v", wantEmpty, gotEmpty)
	}

	// Filter parity
	opts := search.Options{Project: "api"}
	wantFiltered := Build(Filter(sessions, opts), base)
	gotFiltered := BuildFromSummaries(FilterSummaries(sums, opts), base)
	if !reflect.DeepEqual(wantFiltered, gotFiltered) {
		t.Fatalf("filtered parity mismatch:\nwant=%+v\ngot=%+v", wantFiltered, gotFiltered)
	}
}
