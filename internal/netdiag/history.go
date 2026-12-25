package netdiag

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const maxHistoryEntries = 60

// HistoryEntry is a compact persisted snapshot of one full diagnosis run.
type HistoryEntry struct {
	ID             string    `json:"id"`
	Timestamp      time.Time `json:"timestamp"`
	Label          string    `json:"label,omitempty"`
	OverallScore   int       `json:"overallScore"`
	WiFiScore      int       `json:"wifiScore"`
	LANAndISPScore int       `json:"lanAndIspScore"`
	ProxyScore     int       `json:"proxyScore"`
	DNSScore       int       `json:"dnsScore"`
	HasProxy       bool      `json:"hasProxy"`
	ProxyModeLabel string    `json:"proxyModeLabel"`
	WiFiBand       string    `json:"wifiBand"`
	WiFiChannel    int       `json:"wifiChannel"`
	WiFiWidth      int       `json:"wifiWidth"`
	WiFiRSSI       int       `json:"wifiRssi"`
	GatewayAvgMs   float64   `json:"gatewayAvgMs"`
	PhysISPAvgMs   float64   `json:"physIspAvgMs"`
	PhysISPLossPct float64   `json:"physIspLossPct"`
	AWDLAffected   bool      `json:"awdlAffected"`
	RootSeverity   string    `json:"rootSeverity"`
	RootCauseTitle string    `json:"rootCauseTitle"`
}

// NewHistoryEntry converts a FullReport into a compact persistent HistoryEntry.
func NewHistoryEntry(rep FullReport) HistoryEntry {
	ts := rep.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}
	return HistoryEntry{
		ID:             fmt.Sprintf("%d", ts.UnixNano()),
		Timestamp:      ts,
		OverallScore:   rep.Diag.Scores.Overall,
		WiFiScore:      rep.Diag.Scores.WiFi,
		LANAndISPScore: rep.Diag.Scores.LANAndISP,
		ProxyScore:     rep.Diag.Scores.Proxy,
		DNSScore:       rep.Diag.Scores.DNS,
		HasProxy:       rep.Diag.Scores.HasProxy,
		ProxyModeLabel: rep.Diag.Proxy.ModeLabel,
		WiFiBand:       rep.WiFi.Interface.Band,
		WiFiChannel:    rep.WiFi.Interface.Channel,
		WiFiWidth:      rep.WiFi.Interface.ChannelWidth,
		WiFiRSSI:       rep.WiFi.Interface.RSSI,
		GatewayAvgMs:   rep.Diag.GatewayPing.AvgMs,
		PhysISPAvgMs:   rep.Diag.PhysISPPing.AvgMs,
		PhysISPLossPct: rep.Diag.PhysISPPing.LossPct,
		AWDLAffected:   rep.Diag.AWDL != nil && rep.Diag.AWDL.Affected,
		RootSeverity:   rep.Diag.RootCause.Severity,
		RootCauseTitle: rep.Diag.RootCause.Title,
	}
}

// HistoryStore atomically persists diagnosis history snapshots to disk.
type HistoryStore struct {
	mu   sync.Mutex
	path string
}

// NewHistoryStore constructs a HistoryStore backed by filePath.
func NewHistoryStore(filePath string) *HistoryStore {
	return &HistoryStore{path: filePath}
}

// Load returns persisted history entries (newest first). Missing or corrupt files yield an empty slice.
func (s *HistoryStore) Load() ([]HistoryEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked()
}

func (s *HistoryStore) loadLocked() ([]HistoryEntry, error) {
	if s.path == "" {
		return []HistoryEntry{}, nil
	}
	var entries []HistoryEntry
	if err := readJSONFile(s.path, &entries); err != nil {
		return []HistoryEntry{}, nil
	}
	if entries == nil {
		return []HistoryEntry{}, nil
	}
	return entries, nil
}

// Append prepends an entry (newest first), caps at 60 items, and persists atomically.
func (s *HistoryStore) Append(entry HistoryEntry) ([]HistoryEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries, _ := s.loadLocked()
	next := make([]HistoryEntry, 0, minInt(len(entries)+1, maxHistoryEntries))
	next = append(next, entry)
	for _, e := range entries {
		if len(next) >= maxHistoryEntries {
			break
		}
		if e.ID != entry.ID {
			next = append(next, e)
		}
	}
	if err := writeJSONFileAtomic(s.path, next); err != nil {
		return next, err
	}
	return next, nil
}

// SetLabel updates the custom annotation label for a snapshot ID.
func (s *HistoryStore) SetLabel(id, label string) ([]HistoryEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries, _ := s.loadLocked()
	for i := range entries {
		if entries[i].ID == id {
			entries[i].Label = label
			break
		}
	}
	if err := writeJSONFileAtomic(s.path, entries); err != nil {
		return entries, err
	}
	return entries, nil
}

// Delete removes one snapshot by ID.
func (s *HistoryStore) Delete(id string) ([]HistoryEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries, _ := s.loadLocked()
	filtered := make([]HistoryEntry, 0, len(entries))
	for _, e := range entries {
		if e.ID != id {
			filtered = append(filtered, e)
		}
	}
	if err := writeJSONFileAtomic(s.path, filtered); err != nil {
		return filtered, err
	}
	return filtered, nil
}

// Clear removes all persisted diagnosis history.
func (s *HistoryStore) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path == "" {
		return nil
	}
	return writeJSONFileAtomic(s.path, []HistoryEntry{})
}

func readJSONFile(path string, dst any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return fmt.Errorf("empty file")
	}
	return json.Unmarshal(data, dst)
}

func writeJSONFileAtomic(path string, src any) error {
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(src, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
