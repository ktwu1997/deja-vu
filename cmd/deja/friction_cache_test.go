package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/vshulcz/deja-vu/internal/index"
	"github.com/vshulcz/deja-vu/internal/policy"
)

func writeFrictionClaudeSession(t *testing.T, dir, id, cwd, command, toolOutput string, when time.Time) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t0 := when.UTC().Format(time.RFC3339)
	t1 := when.Add(10 * time.Second).UTC().Format(time.RFC3339)
	t2 := when.Add(20 * time.Second).UTC().Format(time.RFC3339)
	body := fmt.Sprintf(
		`{"type":"user","sessionId":%q,"cwd":%q,"timestamp":%q,"message":{"role":"user","content":"run checks"}}`+"\n"+
			`{"type":"assistant","sessionId":%q,"cwd":%q,"timestamp":%q,"message":{"role":"assistant","content":[{"type":"tool_use","id":"call-1","name":"Bash","input":{"command":%q}}]}}`+"\n"+
			`{"type":"user","sessionId":%q,"cwd":%q,"timestamp":%q,"message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"call-1","content":[{"type":"text","text":%q}]}]}}`+"\n",
		id, cwd, t0,
		id, cwd, t1, command,
		id, cwd, t2, toolOutput,
	)
	if err := os.WriteFile(filepath.Join(dir, id+".jsonl"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFrictionScanCacheParityPolicyAndAppend(t *testing.T) {
	hermeticEnv(t)
	root := filepath.Join(t.TempDir(), "claude")
	t.Setenv("DEJA_CLAUDE_ROOT", root)
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	t.Setenv("DEJA_POLICY_FILE", policyPath)

	alphaDir := filepath.Join(root, "-Users-alex-alpha")
	betaDir := filepath.Join(root, "-Users-alex-beta")
	base := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)

	const errLine = "zsh:1: command not found: widget-probe"
	writeFrictionClaudeSession(t, alphaDir, "f-a1", "/Users/alex/alpha", "widget-probe", errLine, base)
	writeFrictionClaudeSession(t, alphaDir, "f-a2", "/Users/alex/alpha", "widget-probe", errLine, base.Add(time.Hour))
	writeFrictionClaudeSession(t, alphaDir, "f-a3", "/Users/alex/alpha", "widget-probe", errLine, base.Add(2*time.Hour))
	writeFrictionClaudeSession(t, betaDir, "f-b1", "/Users/alex/beta", "echo ok", "ok 12 tests passed", base.Add(3*time.Hour))

	dir := index.DefaultDir()
	if err := index.Ensure(dir, "", true, nil); err != nil {
		t.Fatalf("index.Ensure: %v", err)
	}

	cold, err := scanFriction(dir, policy.Load())
	if err != nil {
		t.Fatalf("cold scanFriction: %v", err)
	}
	cachePath := filepath.Join(dir, "friction-scan.gob")
	fiCold, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("friction-scan.gob missing after cold scan: %v", err)
	}
	if cold.sessions != 4 || len(cold.rows) != 1 || cold.rows[0].n != 3 {
		t.Fatalf("unexpected cold scan: %+v", cold)
	}

	warm, err := scanFriction(dir, policy.Load())
	if err != nil {
		t.Fatalf("warm scanFriction: %v", err)
	}
	if !reflect.DeepEqual(cold, warm) {
		t.Fatalf("warm scan != cold scan:\ncold=%+v\nwarm=%+v", cold, warm)
	}
	fiWarm, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("stat warm friction-scan.gob: %v", err)
	}
	if fiWarm.ModTime() != fiCold.ModTime() || fiWarm.Size() != fiCold.Size() {
		t.Fatalf("warm scan rewrote cache unnecessarily: cold=%v/%d warm=%v/%d",
			fiCold.ModTime(), fiCold.Size(), fiWarm.ModTime(), fiWarm.Size())
	}

	// Live ignore toggle must distinguish green tool output from friction hits.
	if writeErr := os.WriteFile(policyPath, []byte(`{"ignore":["*beta*"]}`), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	ignoredBeta, err := scanFriction(dir, policy.Load())
	if err != nil {
		t.Fatalf("scanFriction with beta ignored: %v", err)
	}
	if ignoredBeta.sessions != 3 || ignoredBeta.ignoredOutput != 1 || ignoredBeta.ignoredSessions != 0 || len(ignoredBeta.rows) != 1 {
		t.Fatalf("beta ignore mismatch: %+v", ignoredBeta)
	}

	if writeErr := os.WriteFile(policyPath, []byte(`{"ignore":["*alpha*"]}`), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	ignoredAlpha, err := scanFriction(dir, policy.Load())
	if err != nil {
		t.Fatalf("scanFriction with alpha ignored: %v", err)
	}
	if ignoredAlpha.sessions != 1 || ignoredAlpha.ignoredOutput != 3 || ignoredAlpha.ignoredSessions != 3 || len(ignoredAlpha.rows) != 0 {
		t.Fatalf("alpha ignore mismatch: %+v", ignoredAlpha)
	}

	// Live activation deny rule must withhold matching sessions and output counts.
	if writeErr := os.WriteFile(policyPath, []byte(`{"activations":{"search":{"*":false}}}`), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	deniedAll, err := scanFriction(dir, policy.Load())
	if err != nil {
		t.Fatalf("scanFriction with search denied: %v", err)
	}
	if deniedAll.sessions != 0 || deniedAll.withheldOutput != 4 || deniedAll.withheldSessions != 3 || len(deniedAll.rows) != 0 {
		t.Fatalf("denied scan mismatch: %+v", deniedAll)
	}

	// Live harness exclusion applies without re-indexing.
	if writeErr := os.WriteFile(policyPath, []byte(`{}`), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	t.Setenv("DEJA_EXCLUDE_HARNESSES", "claude")
	excluded, err := scanFriction(dir, policy.Load())
	if err != nil {
		t.Fatalf("scanFriction with harness excluded: %v", err)
	}
	if excluded.sessions != 0 || len(excluded.rows) != 0 {
		t.Fatalf("excluded harness scan mismatch: %+v", excluded)
	}
	t.Setenv("DEJA_EXCLUDE_HARNESSES", "")

	// Incremental append updates only the newly added session count.
	writeFrictionClaudeSession(t, alphaDir, "f-a4", "/Users/alex/alpha", "widget-probe", errLine, base.Add(4*time.Hour))
	if ensureErr := index.Ensure(dir, "", false, nil); ensureErr != nil {
		t.Fatalf("incremental index.Ensure: %v", ensureErr)
	}
	appended, err := scanFriction(dir, policy.Load())
	if err != nil {
		t.Fatalf("scanFriction after append: %v", err)
	}
	if appended.sessions != 5 || len(appended.rows) != 1 || appended.rows[0].n != 4 {
		t.Fatalf("appended scan mismatch: %+v", appended)
	}
}
