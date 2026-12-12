package index

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/vshulcz/deja-vu/internal/model"
)

func TestLoadSessionsByMetasTailAndRoles(t *testing.T) {
	tmp := hermeticIndexEnv(t)
	dir := filepath.Join(tmp, "idx")
	t0 := time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC)

	msgs := make([]model.Message, 0, 120)
	for i := range 60 {
		ts := t0.Add(time.Duration(i*2) * time.Minute)
		msgs = append(msgs,
			model.Message{Role: "user", Text: "ask turn", Time: ts},
			model.Message{Role: "assistant", Text: "reply turn", Time: ts.Add(time.Second)},
		)
	}
	sess := model.Session{
		Harness:  "claude",
		ID:       "tail-role-1",
		Project:  "alex/proj",
		Path:     "/Users/alex/proj/tail-role-1.jsonl",
		Started:  t0,
		Updated:  t0.Add(2 * time.Hour),
		Messages: msgs,
	}
	writeCopyCheckTestIndex(t, dir, []model.Session{sess})

	metas, err := RecentProjectMetasUnder(dir, []string{"alex/proj"}, "/Users/alex/proj", time.Time{}, 10)
	if err != nil {
		t.Fatalf("RecentProjectMetasUnder: %v", err)
	}
	if len(metas) != 1 {
		t.Fatalf("expected 1 meta, got %d", len(metas))
	}

	tailLoaded, err := LoadSessionsByMetasTail(dir, metas, 50)
	if err != nil {
		t.Fatalf("LoadSessionsByMetasTail: %v", err)
	}
	if len(tailLoaded) != 1 || len(tailLoaded[0].Messages) != 50 {
		t.Fatalf("LoadSessionsByMetasTail len = %d msgs=%d, want 1 session with 50 msgs", len(tailLoaded), len(tailLoaded[0].Messages))
	}

	userLoaded, err := LoadSessionsByMetasRoles(dir, metas, []string{"user"})
	if err != nil {
		t.Fatalf("LoadSessionsByMetasRoles: %v", err)
	}
	if len(userLoaded) != 1 || len(userLoaded[0].Messages) != 60 {
		t.Fatalf("LoadSessionsByMetasRoles len = %d msgs=%d, want 1 session with 60 user msgs", len(userLoaded), len(userLoaded[0].Messages))
	}
	for i, m := range userLoaded[0].Messages {
		if m.Role != "user" {
			t.Fatalf("message[%d] role = %q, want user", i, m.Role)
		}
	}
}
