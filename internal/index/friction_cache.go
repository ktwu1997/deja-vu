package index

import (
	"bytes"
	"cmp"
	"encoding/gob"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vshulcz/deja-vu/internal/atomicfile"
)

const (
	frictionCacheFile    = "friction-scan.gob"
	frictionCacheVersion = 1
)

// StatsSessionStamp fingerprints the manifest state of one session so
// derived disk caches (friction-scan.gob, stats-cache.gob) can skip unchanged
// sessions and re-scan only added or updated ones.
type StatsSessionStamp struct {
	Ord           uint32
	Updated       int64
	Started       int64
	Counted       int
	Words         int
	LastMsg       uint64
	Opening       uint64
	Title         string
	Project       string
	Path          string
	Harness       string
	ID            string
	Shared        bool
	SharedUpdated int64
	SharedStarted int64
	Copies        int
	Lifecycle     string
}

func stampNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func sessionStampFor(meta SessionMeta) StatsSessionStamp {
	return StatsSessionStamp{
		Ord:           meta.Ord,
		Updated:       stampNano(meta.Updated),
		Started:       stampNano(meta.Started),
		Counted:       meta.Counted,
		Words:         meta.Words,
		LastMsg:       meta.LastMsg,
		Opening:       meta.Opening,
		Title:         meta.Title,
		Project:       meta.Project,
		Path:          meta.Path,
		Harness:       meta.Harness,
		ID:            meta.ID,
		Shared:        meta.Shared,
		SharedUpdated: stampNano(meta.SharedUpdated),
		SharedStarted: stampNano(meta.SharedStarted),
		Copies:        len(meta.Copies),
		Lifecycle:     meta.Lifecycle,
	}
}

func effectiveRecordsSize(dir string, m Manifest) int64 {
	if m.RecordsSize > 0 {
		return m.RecordsSize
	}
	fi, err := os.Stat(filepath.Join(dir, "records.bin"))
	if err != nil {
		return 0
	}
	return fi.Size()
}

// FrictionHit captures one per-session deduplicated friction signature summary
// produced while scanning a session's tool-output records.
type FrictionHit struct {
	Sig  uint64
	Line string
	Time time.Time
}

// FrictionSession holds cached per-session friction extraction results before
// live policy, ignore, and harness-exclusion filtering.
type FrictionSession struct {
	Key         string
	Ord         uint32
	Harness     string
	Project     string
	Path        string
	Started     time.Time
	HasOutput   bool
	HasFriction bool
	Hits        []FrictionHit
}

type frictionCacheEntry struct {
	Stamp   StatsSessionStamp
	Session FrictionSession
}

type frictionCacheFileData struct {
	Version     int
	Generation  string
	RecordsSize int64
	Redacted    int
	Entries     map[string]frictionCacheEntry
}

type frictionAccum struct {
	hasOutput   bool
	hasFriction bool
	hits        map[uint64]FrictionHit
}

func (acc *frictionAccum) addRecord(r Record) {
	acc.hasOutput = true
	for raw := range strings.SplitSeq(r.Text, "\n") {
		line, sig, ok := FrictionSignature(raw)
		if !ok {
			continue
		}
		acc.hasFriction = true
		if acc.hits == nil {
			acc.hits = make(map[uint64]FrictionHit)
		}
		acc.addHit(sig, line, r.Time)
	}
}

func (acc *frictionAccum) addHit(sig uint64, line string, t time.Time) {
	cur, exists := acc.hits[sig]
	if exists && !t.After(cur.Time) && cur.Line != "" {
		return
	}
	if !t.IsZero() {
		t = t.Local()
	}
	acc.hits[sig] = FrictionHit{
		Sig:  sig,
		Line: line,
		Time: t,
	}
}

func frictionSessionFromAccum(k string, meta SessionMeta, acc *frictionAccum) FrictionSession {
	started := NewestStart([]SessionMeta{meta})
	if !started.IsZero() {
		started = started.UTC()
	}
	fs := FrictionSession{
		Key:     k,
		Ord:     meta.Ord,
		Harness: meta.Harness,
		Project: meta.Project,
		Path:    meta.Path,
		Started: started,
	}
	if acc == nil {
		return fs
	}
	fs.HasOutput = acc.hasOutput
	fs.HasFriction = acc.hasFriction
	if len(acc.hits) == 0 {
		return fs
	}
	fs.Hits = make([]FrictionHit, 0, len(acc.hits))
	for _, h := range acc.hits {
		fs.Hits = append(fs.Hits, h)
	}
	slices.SortFunc(fs.Hits, func(a, b FrictionHit) int {
		return cmp.Compare(a.Sig, b.Sig)
	})
	return fs
}

func refreshMissingFrictionEntries(dir string, m Manifest, needKeys map[string]bool, entries map[string]frictionCacheEntry) error {
	byKey := make(map[string]*frictionAccum, len(needKeys))
	before := manifestStamp(dir)
	recordsPath := filepath.Join(dir, "records.bin")
	tables := tablesFromManifest(m)
	roles := map[string]bool{roleToolOutput: true}

	onRecord := func(r Record) {
		acc := byKey[r.Key]
		if acc == nil {
			acc = &frictionAccum{}
			byKey[r.Key] = acc
		}
		acc.addRecord(r)
	}

	var walkErr error
	if len(m.Sessions) > 0 && int64(len(needKeys))*offsetsWalkShare <= int64(len(m.Sessions)) {
		walkErr = eachRecordForKeysInRoles(recordsPath, tables, needKeys, roles, onRecord)
	} else {
		walkErr = eachRecordInRolesWhere(recordsPath, tables, roles, func(k string) bool { return needKeys[k] }, onRecord)
	}
	if walkErr != nil {
		return walkErr
	}
	if manifestStamp(dir) != before {
		if after, readErr := readVisibleManifest(dir); readErr == nil && after.Generation != m.Generation {
			return errors.New("the index was rebuilt while this read was in flight — run it again")
		}
	}

	for k := range needKeys {
		meta := m.Sessions[k]
		entries[k] = frictionCacheEntry{
			Stamp:   sessionStampFor(meta),
			Session: frictionSessionFromAccum(k, meta, byKey[k]),
		}
	}
	return nil
}

// EachFrictionSession streams cached per-session friction summaries for every
// visible session that holds tool-output records. Only newly added or modified
// sessions are scanned from records.bin; live policy and harness filters stay
// with the caller.
func EachFrictionSession(dir string, fn func(FrictionSession)) error {
	if dir == "" {
		dir = DefaultDir()
	}
	m, err := readVisibleManifest(dir)
	if err != nil {
		return err
	}
	recordsSize := effectiveRecordsSize(dir, m)

	entries := make(map[string]frictionCacheEntry, len(m.Sessions))
	dirty := false
	cachePath := filepath.Join(dir, frictionCacheFile)
	if data, readErr := os.ReadFile(cachePath); readErr == nil {
		var disk frictionCacheFileData
		if gob.NewDecoder(bytes.NewReader(data)).Decode(&disk) == nil &&
			disk.Version == frictionCacheVersion &&
			disk.Generation == m.Generation &&
			disk.Redacted == m.Redacted &&
			recordsSize >= disk.RecordsSize &&
			disk.Entries != nil {
			entries = disk.Entries
		} else {
			dirty = true
		}
	} else {
		dirty = true
	}

	for k := range entries {
		if _, ok := m.Sessions[k]; !ok {
			delete(entries, k)
			dirty = true
		}
	}

	needKeys := make(map[string]bool)
	for k, meta := range m.Sessions {
		entry, ok := entries[k]
		if !ok || entry.Stamp != sessionStampFor(meta) {
			needKeys[k] = true
		}
	}

	if len(needKeys) > 0 {
		if refreshErr := refreshMissingFrictionEntries(dir, m, needKeys, entries); refreshErr != nil {
			return refreshErr
		}
		dirty = true
	}

	if dirty {
		var buf bytes.Buffer
		if gob.NewEncoder(&buf).Encode(frictionCacheFileData{
			Version:     frictionCacheVersion,
			Generation:  m.Generation,
			RecordsSize: recordsSize,
			Redacted:    m.Redacted,
			Entries:     entries,
		}) == nil {
			_ = atomicfile.Write(cachePath, buf.Bytes(), 0o600)
		}
	}

	sessions := make([]FrictionSession, 0, len(m.Sessions))
	for k := range m.Sessions {
		entry, ok := entries[k]
		if !ok || !entry.Session.HasOutput {
			continue
		}
		sessions = append(sessions, entry.Session)
	}
	slices.SortFunc(sessions, func(a, b FrictionSession) int {
		if c := cmp.Compare(a.Ord, b.Ord); c != 0 {
			return c
		}
		return cmp.Compare(a.Key, b.Key)
	})
	for _, fs := range sessions {
		if len(fs.Hits) > 0 {
			hits := slices.Clone(fs.Hits)
			for i := range hits {
				if !hits[i].Time.IsZero() {
					hits[i].Time = hits[i].Time.Local()
				}
			}
			fs.Hits = hits
		}
		fn(fs)
	}
	return nil
}
