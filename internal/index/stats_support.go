package index

import (
	"fmt"
	"slices"

	"github.com/vshulcz/deja-vu/internal/model"
	"github.com/vshulcz/deja-vu/internal/query"
)

// StatsManifest holds the visible manifest snapshot and per-session cache
// stamps needed to drive incremental summary caches in cmd/deja.
type StatsManifest struct {
	Generation  string
	RecordsSize int64
	Redacted    int
	Sessions    map[string]SessionMeta
	Stamps      map[string]StatsSessionStamp
}

// ReadStatsManifest returns the visible manifest snapshot together with
// per-session change stamps, validating that records.bin is intact.
func ReadStatsManifest(dir string) (StatsManifest, error) {
	if dir == "" {
		dir = DefaultDir()
	}
	unlock, ok, err := tryLockDir(dir)
	if err != nil {
		return StatsManifest{}, err
	}
	if ok {
		defer unlock()
	}
	m, err := readVisibleManifest(dir)
	if err != nil {
		return StatsManifest{}, fmt.Errorf("manifest: %w", err)
	}
	if !recordsReadable(dir, m) {
		return StatsManifest{}, fmt.Errorf("%w: records.bin size does not match the manifest (crash-truncated or uncommitted tail)", errCorruptIndex)
	}
	stamps := make(map[string]StatsSessionStamp, len(m.Sessions))
	for k, meta := range m.Sessions {
		stamps[k] = sessionStampFor(meta)
	}
	return StatsManifest{
		Generation:  m.Generation,
		RecordsSize: effectiveRecordsSize(dir, m),
		Redacted:    m.Redacted,
		Sessions:    m.Sessions,
		Stamps:      stamps,
	}, nil
}

// LoadSessionsForKeys loads the full records for keys filtered to o's servable
// roles without applying ignore/exclusion filters, so callers can cache raw
// per-session digests and apply live policy rules at read time.
func LoadSessionsForKeys(dir string, keys []string, o query.Options) ([]model.Session, error) {
	if dir == "" {
		dir = DefaultDir()
	}
	unlock, ok, err := tryLockDir(dir)
	if err != nil {
		return nil, err
	}
	if ok {
		defer unlock()
	}
	m, err := readVisibleManifest(dir)
	if err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if !recordsReadable(dir, m) {
		return nil, fmt.Errorf("%w: records.bin size does not match the manifest (crash-truncated or uncommitted tail)", errCorruptIndex)
	}
	metas := make([]SessionMeta, 0, len(keys))
	for _, k := range keys {
		if meta, exists := m.Sessions[k]; exists {
			metas = append(metas, meta)
		}
	}
	if len(metas) == 0 {
		return nil, nil
	}

	roles := servableRoles(o)
	out, err := sessionsForMetasInWindowedTail(dir, m, metas, roles, nil, 0)
	for attempt := 0; attempt < sessionRereads; attempt++ {
		if err != nil && !IsCorrupt(err) {
			break
		}
		cur, changed := liveManifest(dir, m)
		if !changed {
			break
		}
		m = cur
		metas = slices.DeleteFunc(slices.Clone(metas), func(meta SessionMeta) bool {
			_, exists := m.Sessions[meta.Key()]
			return !exists
		})
		if sessionReread != nil {
			sessionReread()
		}
		out, err = sessionsForMetasInWindowedTail(dir, m, metas, roles, nil, 0)
	}
	if err != nil {
		return nil, err
	}
	for i := range out {
		orderPromotedNote(&out[i])
	}
	return out, nil
}
