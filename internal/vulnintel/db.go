package vulnintel

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Store is the local vulnerability intelligence database backed by one
// atomically written JSON file (0600). An empty path keeps it in memory.
type Store struct {
	mu   sync.Mutex
	path string
	now  func() time.Time
	db   database
	// pg is non-nil when the store persists to PostgreSQL instead of a file.
	pg *sql.DB
}

// Open loads or creates the intelligence database at path.
func Open(path string) (*Store, error) {
	s := &Store{path: path, now: time.Now, db: newDatabase()}
	if path == "" {
		return s, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("creating vulnerability intelligence directory: %w", err)
	}
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, fmt.Errorf("reading %s: %w", path, err)
	case len(raw) == 0:
		return nil, fmt.Errorf("%s is empty; remove it or restore a verified backup", path)
	}
	if err := json.Unmarshal(raw, &s.db); err != nil {
		return nil, fmt.Errorf("decoding %s: %w", path, err)
	}
	if s.db.SchemaVersion == 0 {
		s.db.SchemaVersion = SchemaVersion
	}
	if s.db.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("%s has schema version %d, this build supports %d", path, s.db.SchemaVersion, SchemaVersion)
	}
	s.db.ensure()
	return s, nil
}

// NewMemory returns an in-memory intelligence store for tests and callers that
// explicitly do not want persistence.
func NewMemory() *Store {
	return &Store{now: time.Now, db: newDatabase()}
}

func newDatabase() database {
	return database{
		SchemaVersion: SchemaVersion,
		Feeds:         map[string]FeedStatus{},
		CVEs:          map[string]CVE{},
		Advisories:    map[string]Advisory{},
	}
}

func (d *database) ensure() {
	if d.Feeds == nil {
		d.Feeds = map[string]FeedStatus{}
	}
	if d.CVEs == nil {
		d.CVEs = map[string]CVE{}
	}
	if d.Advisories == nil {
		d.Advisories = map[string]Advisory{}
	}
}

// Path returns the database file path, the PostgreSQL table name when the
// store persists to PostgreSQL, or empty for in-memory.
func (s *Store) Path() string {
	if s.pg != nil {
		return "postgresql (vuln_intel)"
	}
	return s.path
}

// Snapshot returns a deep-enough copy for read-only use. When the PostgreSQL
// store cannot be reloaded, the snapshot keeps the cached data and sets
// ReadError so callers and health do not treat it as current.
func (s *Store) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	var readErr string
	if s.pg != nil {
		if err := s.loadPostgresLocked(); err != nil {
			readErr = err.Error()
		}
	}
	out := Snapshot{
		UpdatedAt:  s.db.UpdatedAt,
		Feeds:      make(map[string]FeedStatus, len(s.db.Feeds)),
		CVEs:       make(map[string]CVE, len(s.db.CVEs)),
		Advisories: make(map[string]Advisory, len(s.db.Advisories)),
		ReadError:  readErr,
	}
	for k, v := range s.db.Feeds {
		out.Feeds[k] = v
	}
	for k, v := range s.db.CVEs {
		out.CVEs[k] = cloneCVE(v)
	}
	for k, v := range s.db.Advisories {
		out.Advisories[k] = cloneAdvisory(v)
	}
	return out
}

func cloneCVE(c CVE) CVE {
	c.CPEs = append([]AffectedProduct(nil), c.CPEs...)
	return c
}

func cloneAdvisory(a Advisory) Advisory {
	a.OS = append([]string(nil), a.OS...)
	a.KBs = append([]string(nil), a.KBs...)
	a.CVEs = append([]string(nil), a.CVEs...)
	if a.FixedVersions != nil {
		m := make(map[string]string, len(a.FixedVersions))
		for k, v := range a.FixedVersions {
			m[k] = v
		}
		a.FixedVersions = m
	}
	return a
}

// persist writes the database atomically with 0600 permissions.
func (s *Store) persistLocked() error {
	if s.path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(s.db, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding vulnerability intelligence: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), "vuln-intel-*.json")
	if err != nil {
		return fmt.Errorf("creating temporary intelligence file: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("securing temporary intelligence file: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return fmt.Errorf("writing vulnerability intelligence: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("syncing vulnerability intelligence: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing vulnerability intelligence: %w", err)
	}
	if err := os.Rename(name, s.path); err != nil {
		return fmt.Errorf("replacing vulnerability intelligence: %w", err)
	}
	return nil
}

// ApplyFeed merges the result of one feed fetch and records its health.
// status is stored even when the fetch failed, so LastError is preserved.
// After a successful merge, Items reflects the records currently loaded from
// that feed, not just the records changed by this refresh.
func (s *Store) ApplyFeed(status FeedStatus, apply func(*database)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pg != nil {
		return s.withPostgresMutation(func() error {
			s.db.ensure()
			if apply != nil {
				apply(&s.db)
				status.Items = feedItemCount(&s.db, status.Kind, status.Items)
			}
			status.LastAttempt = status.LastAttempt.UTC()
			if !status.LastSuccess.IsZero() {
				status.LastSuccess = status.LastSuccess.UTC()
			}
			s.db.Feeds[status.Name] = status
			s.db.UpdatedAt = s.now().UTC()
			return nil
		})
	}
	s.db.ensure()
	if apply != nil {
		apply(&s.db)
		status.Items = feedItemCount(&s.db, status.Kind, status.Items)
	}
	status.LastAttempt = status.LastAttempt.UTC()
	if !status.LastSuccess.IsZero() {
		status.LastSuccess = status.LastSuccess.UTC()
	}
	s.db.Feeds[status.Name] = status
	s.db.UpdatedAt = s.now().UTC()
	return s.persistLocked()
}

// feedItemCount counts the stored records a feed contributes. NVD records carry
// a publication or modification date, KEV records carry the flag and EPSS
// records carry their update time. Vendor feeds report their own count.
func feedItemCount(db *database, kind string, fallback int) int {
	switch kind {
	case KindNVD:
		n := 0
		for _, c := range db.CVEs {
			if !c.Published.IsZero() || !c.Modified.IsZero() {
				n++
			}
		}
		return n
	case KindKEV:
		n := 0
		for _, c := range db.CVEs {
			if c.KEV {
				n++
			}
		}
		return n
	case KindEPSS:
		n := 0
		for _, c := range db.CVEs {
			if !c.EPSSUpdatedAt.IsZero() {
				n++
			}
		}
		return n
	default:
		return fallback
	}
}

// Configure records configured feeds without changing their health, so a feed
// that has never run appears as unavailable rather than absent.
func (s *Store) Configure(configs []FeedConfig, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	applyConfig := func() {
		s.db.ensure()
		for _, cfg := range configs {
			st := s.db.Feeds[cfg.Name]
			st.Name = cfg.Name
			st.Kind = cfg.Kind
			st.URL = cfg.URL
			s.db.Feeds[cfg.Name] = st
		}
		if s.db.UpdatedAt.IsZero() {
			s.db.UpdatedAt = now.UTC()
		}
	}
	if s.pg != nil {
		return s.withPostgresMutation(func() error {
			applyConfig()
			return nil
		})
	}
	applyConfig()
	return s.persistLocked()
}

// Health computes feed freshness against maxAge. Availability is true only
// when every configured feed is fresh and at least one vulnerability record is
// loaded; otherwise Reasons says exactly what is missing, stale or failed.
func (s *Store) Health(now time.Time, maxAge time.Duration) HealthView {
	s.mu.Lock()
	defer s.mu.Unlock()
	var readErr error
	if s.pg != nil {
		readErr = s.loadPostgresLocked()
	}
	return healthOf(s.db, now, maxAge, true, readErr)
}

// HealthOf computes health from a snapshot.
func (sn Snapshot) HealthOf(now time.Time, maxAge time.Duration) HealthView {
	db := database{UpdatedAt: sn.UpdatedAt, Feeds: sn.Feeds, CVEs: sn.CVEs, Advisories: sn.Advisories}
	var readErr error
	if sn.ReadError != "" {
		readErr = errors.New(sn.ReadError)
	}
	return healthOf(db, now, maxAge, true, readErr)
}

func healthOf(db database, now time.Time, maxAge time.Duration, requireFresh bool, readErr error) HealthView {
	view := HealthView{
		UpdatedAt:  db.UpdatedAt,
		StaleAfter: maxAge.String(),
		CVEs:       len(db.CVEs),
		Advisories: len(db.Advisories),
		Feeds:      make([]FeedHealthView, 0, len(db.Feeds)),
	}
	names := make([]string, 0, len(db.Feeds))
	for name := range db.Feeds {
		names = append(names, name)
	}
	sort.Strings(names)
	available := len(names) > 0 && (len(db.CVEs) > 0 || len(db.Advisories) > 0)
	if len(names) == 0 {
		view.Reasons = append(view.Reasons, "no vulnerability feeds are configured")
	}
	for _, name := range names {
		st := db.Feeds[name]
		health := st.Health(now, maxAge)
		view.Feeds = append(view.Feeds, FeedHealthView{
			Name: st.Name, Kind: st.Kind, URL: st.URL, Status: health,
			LastAttempt: st.LastAttempt, LastSuccess: st.LastSuccess, LastError: st.LastError,
			Items: st.Items, Changed: st.Changed,
		})
		if requireFresh && health != HealthFresh {
			available = false
			detail := "feed " + name + " is " + health
			if st.LastError != "" {
				detail += ": " + st.LastError
			}
			view.Reasons = append(view.Reasons, detail)
		}
	}
	if len(db.CVEs) == 0 && len(db.Advisories) == 0 {
		available = false
		view.Reasons = append(view.Reasons, "no vulnerability intelligence data is loaded")
	}
	if readErr != nil {
		// A failed read must never look like current intelligence: keep any
		// cached counts for display but refuse availability and mark stale.
		available = false
		view.Reasons = append([]string{"vulnerability intelligence could not be read from PostgreSQL: " + readErr.Error()}, view.Reasons...)
	}
	view.Available = available
	switch {
	case available:
		view.Status = "available"
	case readErr != nil:
		if len(db.CVEs) > 0 || len(db.Advisories) > 0 || len(db.Feeds) > 0 {
			view.Status = HealthStale
		} else {
			view.Status = "unavailable"
		}
	case len(db.CVEs) > 0 || len(db.Advisories) > 0:
		view.Status = "incomplete"
	default:
		view.Status = "unavailable"
	}
	// Stable output order: reasons are built in sorted feed order already.
	return view
}

// MergeAdvisories adds validated advisories, keyed by vendor and id.
func (d *database) MergeAdvisories(list []Advisory) (int, error) {
	changed := 0
	for i := range list {
		a := cloneAdvisory(list[i])
		a.ID = strings.TrimSpace(a.ID)
		a.Vendor = strings.ToLower(strings.TrimSpace(a.Vendor))
		a.Package = strings.TrimSpace(a.Package)
		a.Product = strings.TrimSpace(a.Product)
		if a.ID == "" || a.Vendor == "" {
			return changed, fmt.Errorf("advisory[%d]: id and vendor are required", i)
		}
		if len(a.CVEs) == 0 {
			return changed, fmt.Errorf("advisory %s: at least one CVE is required", a.ID)
		}
		if a.Package == "" && a.Product == "" {
			return changed, fmt.Errorf("advisory %s: package or product is required", a.ID)
		}
		if a.FixedVersion == "" && len(a.FixedVersions) == 0 && a.FixedBuild == "" && len(a.KBs) == 0 {
			return changed, fmt.Errorf("advisory %s: a fixed version, fixed build or KB list is required", a.ID)
		}
		for j := range a.CVEs {
			a.CVEs[j] = strings.ToUpper(strings.TrimSpace(a.CVEs[j]))
		}
		key := a.Vendor + ":" + a.ID
		if _, exists := d.Advisories[key]; !exists {
			changed++
		}
		d.Advisories[key] = a
	}
	return changed, nil
}
