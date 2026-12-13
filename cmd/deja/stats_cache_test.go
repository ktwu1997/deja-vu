package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vshulcz/deja-vu/internal/index"
	"github.com/vshulcz/deja-vu/internal/policy"
	"github.com/vshulcz/deja-vu/internal/search"
	"github.com/vshulcz/deja-vu/internal/stats"
)

func writeStatsClaudeSession(t *testing.T, dir, id, cwd string, when time.Time, userText, assistantText string, sshNote string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t0 := when.UTC().Format(time.RFC3339)
	t1 := when.Add(time.Minute).UTC().Format(time.RFC3339)
	t2 := when.Add(2 * time.Minute).UTC().Format(time.RFC3339)
	lines := fmt.Sprintf(
		`{"type":"user","sessionId":%q,"cwd":%q,"timestamp":%q,"message":{"role":"user","content":%q}}`+"\n"+
			`{"type":"assistant","sessionId":%q,"cwd":%q,"timestamp":%q,"message":{"role":"assistant","content":%q}}`+"\n",
		id, cwd, t0, userText,
		id, cwd, t1, assistantText,
	)
	if sshNote != "" {
		lines += fmt.Sprintf(
			`{"type":"assistant","sessionId":%q,"cwd":%q,"timestamp":%q,"message":{"role":"assistant","content":[{"type":"tool_use","id":"c1","name":"Bash","input":{"command":%q}}]}}`+"\n"+
				`{"type":"user","sessionId":%q,"cwd":%q,"timestamp":%q,"message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"c1","content":[{"type":"text","text":"connected"}]}]}}`+"\n",
			id, cwd, t2, sshNote,
			id, cwd, t2,
		)
	}
	if err := os.WriteFile(filepath.Join(dir, id+".jsonl"), []byte(lines), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestStatsCacheParityPolicyAndAppend(t *testing.T) {
	hermeticEnv(t)
	root := filepath.Join(t.TempDir(), "claude")
	t.Setenv("DEJA_CLAUDE_ROOT", root)
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	t.Setenv("DEJA_POLICY_FILE", policyPath)

	repoA := filepath.Join(root, "-Users-alex-repo-a")
	repoB := filepath.Join(root, "-Users-alex-repo-b")
	now := time.Now().UTC()
	d1 := now.Add(-48 * time.Hour)
	d2 := now.Add(-24 * time.Hour)
	d3 := now.Add(-2 * time.Hour)

	writeStatsClaudeSession(t, repoA, "s-a1", "/Users/alex/repo-a", d1,
		"why did retry loop stall on backoff?",
		"déjà vu: reuse exponential cap formula (deja:abc11111)",
		"ssh 203.0.113.10 make check")
	writeStatsClaudeSession(t, repoA, "s-a2", "/Users/alex/repo-a", d2,
		"check database pool timeout settings",
		"pool timeout bumped to 5s",
		"")
	writeStatsClaudeSession(t, repoB, "s-b1", "/Users/alex/repo-b", d3,
		"why did retry loop stall on backoff?",
		"deja:abc11111 helped resolve retry cap",
		"")

	dir := index.DefaultDir()
	if err := index.Ensure(dir, "", true, nil); err != nil {
		t.Fatalf("index.Ensure: %v", err)
	}

	oracleSessions, err := index.SearchWithRecovery(dir, search.Options{All: true, StubToolOutput: true}, io.Discard)
	if err != nil {
		t.Fatalf("oracle SearchWithRecovery: %v", err)
	}
	argsAll := statsArgs{}
	oracleReport, oracleKept := buildStatsReport(oracleSessions, argsAll, true)

	coldSummaries, err := loadStatsSummaries(dir)
	if err != nil {
		t.Fatalf("cold loadStatsSummaries: %v", err)
	}
	cachePath := filepath.Join(dir, "stats-cache.gob")
	fiCold, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("stats-cache.gob missing after cold load: %v", err)
	}
	coldReport, coldKept := buildStatsReportFromSummaries(coldSummaries, argsAll)
	if !reflect.DeepEqual(oracleReport, coldReport) {
		t.Fatalf("cold cached report != oracle:\noracle=%+v\ncached=%+v", oracleReport, coldReport)
	}

	// Verify SSH tip detection parity without writing the sentinel across different paths.
	oracleTip := sshSyncTip(filepath.Join(t.TempDir(), "tip"), oracleKept)
	coldTip := sshSyncTipSummaries(filepath.Join(t.TempDir(), "tip"), coldKept)
	if oracleTip != coldTip {
		t.Fatalf("sshSyncTip mismatch: oracle=%q cached=%q", oracleTip, coldTip)
	}

	// Warm load returns identical summaries without rewriting stats-cache.gob.
	warmSummaries, err := loadStatsSummaries(dir)
	if err != nil {
		t.Fatalf("warm loadStatsSummaries: %v", err)
	}
	if !reflect.DeepEqual(coldSummaries, warmSummaries) {
		t.Fatalf("warm summaries != cold summaries")
	}
	fiWarm, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("stat warm stats-cache.gob: %v", err)
	}
	if fiWarm.ModTime() != fiCold.ModTime() || fiWarm.Size() != fiCold.Size() {
		t.Fatalf("warm load rewrote stats-cache.gob: cold=%v/%d warm=%v/%d",
			fiCold.ModTime(), fiCold.Size(), fiWarm.ModTime(), fiWarm.Size())
	}

	// Filtered parity (--project repo-a).
	argsProj := statsArgs{options: search.Options{Project: "repo-a"}}
	oracleProj, _ := buildStatsReport(oracleSessions, argsProj, true)
	cachedProj, _ := buildStatsReportFromSummaries(warmSummaries, argsProj)
	if !reflect.DeepEqual(oracleProj, cachedProj) {
		t.Fatalf("filtered report mismatch:\noracle=%+v\ncached=%+v", oracleProj, cachedProj)
	}

	// Live ignore rule takes effect immediately on warm cache.
	if writeErr := os.WriteFile(policyPath, []byte(`{"ignore":["*repo-b*"]}`), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	ignoredSummaries, err := loadStatsSummaries(dir)
	if err != nil {
		t.Fatalf("loadStatsSummaries with ignore: %v", err)
	}
	if len(ignoredSummaries) != 2 {
		t.Fatalf("expected 2 summaries after ignoring repo-b, got %d", len(ignoredSummaries))
	}

	// Live activation deny rule sets EmptiedByPolicy + PolicyWithheld without rebuild.
	if writeErr := os.WriteFile(policyPath, []byte(`{"activations":{"search":{"*":false}}}`), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	deniedSummaries, err := loadStatsSummaries(dir)
	if err != nil {
		t.Fatalf("loadStatsSummaries with policy deny: %v", err)
	}
	deniedReport, _ := buildStatsReportFromSummaries(deniedSummaries, argsAll)
	if !deniedReport.EmptiedByPolicy || deniedReport.PolicyWithheld != 3 || deniedReport.TotalSessions != 0 {
		t.Fatalf("denied report mismatch: %+v", deniedReport)
	}

	// Restore policy and incrementally append another session.
	if writeErr := os.WriteFile(policyPath, []byte(`{}`), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	_ = policy.Load()
	writeStatsClaudeSession(t, repoB, "s-b2", "/Users/alex/repo-b", now.Add(-30*time.Minute),
		"check nginx upstream timeout",
		"increased proxy_read_timeout",
		"")
	if ensureErr := index.Ensure(dir, "", false, nil); ensureErr != nil {
		t.Fatalf("incremental index.Ensure: %v", ensureErr)
	}
	afterAppendOracleSessions, err := index.SearchWithRecovery(dir, search.Options{All: true, StubToolOutput: true}, io.Discard)
	if err != nil {
		t.Fatalf("oracle after append: %v", err)
	}
	afterOracle, _ := buildStatsReport(afterAppendOracleSessions, argsAll, true)
	afterSummaries, err := loadStatsSummaries(dir)
	if err != nil {
		t.Fatalf("loadStatsSummaries after append: %v", err)
	}
	afterCached, _ := buildStatsReportFromSummaries(afterSummaries, argsAll)
	if afterCached.TotalSessions != 4 || !reflect.DeepEqual(afterOracle, afterCached) {
		t.Fatalf("after append mismatch:\noracle=%+v\ncached=%+v", afterOracle, afterCached)
	}
}

func writeStatsClaudeEditSession(t *testing.T, dir, id, cwd string, when time.Time, userText string, editedFiles []string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, `{"type":"user","sessionId":%q,"cwd":%q,"timestamp":%q,"message":{"role":"user","content":%q}}`+"\n",
		id, cwd, when.UTC().Format(time.RFC3339), userText)
	for idx, fpath := range editedFiles {
		ts := when.Add(time.Duration(idx+1) * time.Minute).UTC().Format(time.RFC3339)
		fmt.Fprintf(&b, `{"type":"assistant","sessionId":%q,"cwd":%q,"timestamp":%q,"message":{"role":"assistant","content":[{"type":"tool_use","id":"e%d","name":"Edit","input":{"file_path":%q,"old_string":"oldVal := 1","new_string":"newVal := 2"}}]}}`+"\n",
			id, cwd, ts, idx+1, fpath)
	}
	if err := os.WriteFile(filepath.Join(dir, id+".jsonl"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestStatsCacheSpanInventoryParityFilterAndAppend(t *testing.T) {
	hermeticEnv(t)
	root := filepath.Join(t.TempDir(), "claude")
	t.Setenv("DEJA_CLAUDE_ROOT", root)
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	t.Setenv("DEJA_POLICY_FILE", policyPath)

	repoA := filepath.Join(root, "-Users-alex-repo-a")
	repoB := filepath.Join(root, "-Users-alex-repo-b")
	now := time.Now().UTC()

	// Share /Users/alex/shared/config.go across repo-a and repo-b to verify cross-session file dedup.
	writeStatsClaudeEditSession(t, repoA, "edit-a1", "/Users/alex/repo-a", now.Add(-4*time.Hour),
		"adjust router timeout in shared config",
		[]string{"/Users/alex/shared/config.go", "/Users/alex/repo-a/router.go"})
	writeStatsClaudeEditSession(t, repoB, "edit-b1", "/Users/alex/repo-b", now.Add(-3*time.Hour),
		"update billing timeout in shared config",
		[]string{"/Users/alex/shared/config.go", "/Users/alex/repo-b/billing.go"})
	writeStatsClaudeSession(t, repoA, "plain-a2", "/Users/alex/repo-a", now.Add(-2*time.Hour),
		"check metrics output without editing files",
		"Decision: metrics output looks healthy.", "")

	dir := index.DefaultDir()
	if err := index.Ensure(dir, "", true, nil); err != nil {
		t.Fatalf("index.Ensure: %v", err)
	}

	// 1. Unfiltered parity + cold stats-cache.gob write.
	oracleAllSpans, oracleAllFiles, err := index.SpanInventoryWhere(dir, nil)
	if err != nil || oracleAllSpans != 4 || oracleAllFiles != 3 {
		t.Fatalf("oracle unfiltered spans=(%d,%d,%v), want (4,3,nil)", oracleAllSpans, oracleAllFiles, err)
	}
	summaries, visibleSpans, err := loadStatsCached(dir)
	if err != nil {
		t.Fatalf("cold loadStatsCached: %v", err)
	}
	gotSpans, gotFiles := aggregateCachedSpans(visibleSpans, nil)
	if gotSpans != oracleAllSpans || gotFiles != oracleAllFiles {
		t.Fatalf("cached unfiltered spans=(%d,%d), want (%d,%d)", gotSpans, gotFiles, oracleAllSpans, oracleAllFiles)
	}
	cachePath := filepath.Join(dir, statsCacheFile)
	fiCold, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("stat stats-cache.gob: %v", err)
	}

	// 2. Warm second call must not rewrite stats-cache.gob.
	summariesWarm, visibleWarm, err := loadStatsCached(dir)
	if err != nil {
		t.Fatalf("warm loadStatsCached: %v", err)
	}
	if !reflect.DeepEqual(summaries, summariesWarm) || !reflect.DeepEqual(visibleSpans, visibleWarm) {
		t.Fatalf("warm cache differed from cold cache")
	}
	fiWarm, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("stat warm stats-cache.gob: %v", err)
	}
	if fiWarm.ModTime() != fiCold.ModTime() || fiWarm.Size() != fiCold.Size() {
		t.Fatalf("warm loadStatsCached rewrote stats-cache.gob: cold=%v/%d warm=%v/%d",
			fiCold.ModTime(), fiCold.Size(), fiWarm.ModTime(), fiWarm.Size())
	}

	// 3. Filtered parity (--project repo-a).
	argsProj := statsArgs{options: search.Options{Project: "repo-a"}}
	_, keptSummaries := buildStatsReportFromSummaries(summariesWarm, argsProj)
	keptKeys := map[string]bool{}
	for _, s := range stats.FilterSummaries(keptSummaries, argsProj.options) {
		keptKeys[s.Key] = true
	}
	oracleProjSpans, oracleProjFiles, err := index.SpanInventoryWhere(dir, func(m index.SessionMeta) bool { return keptKeys[m.Key()] })
	if err != nil {
		t.Fatalf("oracle filtered SpanInventoryWhere: %v", err)
	}
	gotProjSpans, gotProjFiles := aggregateCachedSpans(visibleWarm, keptKeys)
	if gotProjSpans != oracleProjSpans || gotProjFiles != oracleProjFiles {
		t.Fatalf("filtered cached spans=(%d,%d), want (%d,%d)", gotProjSpans, gotProjFiles, oracleProjSpans, oracleProjFiles)
	}

	// 4. Live ignore rule applied after cache build affects results without rebuild.
	if writeErr := os.WriteFile(policyPath, []byte(`{"ignore":["*repo-b*"]}`), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	_, ignoredVisible, err := loadStatsCached(dir)
	if err != nil {
		t.Fatalf("loadStatsCached with ignore: %v", err)
	}
	oracleIgnSpans, oracleIgnFiles, err := index.SpanInventoryWhere(dir, nil)
	if err != nil {
		t.Fatalf("oracle ignored SpanInventoryWhere: %v", err)
	}
	gotIgnSpans, gotIgnFiles := aggregateCachedSpans(ignoredVisible, nil)
	if gotIgnSpans != oracleIgnSpans || gotIgnFiles != oracleIgnFiles {
		t.Fatalf("ignored cached spans=(%d,%d), want (%d,%d)", gotIgnSpans, gotIgnFiles, oracleIgnSpans, oracleIgnFiles)
	}

	// 5. Incremental append updates cached spans in lockstep with oracle.
	if writeErr := os.WriteFile(policyPath, []byte(`{}`), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	_ = policy.Load()
	writeStatsClaudeEditSession(t, repoB, "edit-b2", "/Users/alex/repo-b", now.Add(-1*time.Hour),
		"patch worker pool size",
		[]string{"/Users/alex/repo-b/worker.go"})
	if ensureErr := index.Ensure(dir, "", false, nil); ensureErr != nil {
		t.Fatalf("incremental index.Ensure: %v", ensureErr)
	}
	_, appendVisible, err := loadStatsCached(dir)
	if err != nil {
		t.Fatalf("loadStatsCached after append: %v", err)
	}
	oracleAppendSpans, oracleAppendFiles, err := index.SpanInventoryWhere(dir, nil)
	if err != nil {
		t.Fatalf("oracle after append SpanInventoryWhere: %v", err)
	}
	gotAppendSpans, gotAppendFiles := aggregateCachedSpans(appendVisible, nil)
	if gotAppendSpans != oracleAppendSpans || gotAppendFiles != oracleAppendFiles || gotAppendSpans != 5 || gotAppendFiles != 4 {
		t.Fatalf("after append spans=(%d,%d), oracle=(%d,%d), want (5,4)",
			gotAppendSpans, gotAppendFiles, oracleAppendSpans, oracleAppendFiles)
	}
}
