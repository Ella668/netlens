package netdiag

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestHistoryStorePersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	store := NewHistoryStore(path)

	// Missing file loads cleanly as empty slice
	initList, err := store.Load()
	if err != nil || len(initList) != 0 {
		t.Fatalf("expected empty initial history, got len=%d err=%v", len(initList), err)
	}

	// Append 65 entries -> capped at 60, newest first
	baseTime := time.Now().Add(-2 * time.Hour)
	for i := 1; i <= 65; i++ {
		_, err := store.Append(HistoryEntry{
			ID:           fmt.Sprintf("id-%02d", i),
			Timestamp:    baseTime.Add(time.Duration(i) * time.Minute),
			OverallScore: 70 + (i % 30),
			WiFiBand:     "5GHz",
			WiFiChannel:  149,
		})
		if err != nil {
			t.Fatalf("Append %d failed: %v", i, err)
		}
	}

	reloaded, err := NewHistoryStore(path).Load()
	if err != nil || len(reloaded) != 60 {
		t.Fatalf("expected 60 capped entries on reload, got %d err=%v", len(reloaded), err)
	}
	if reloaded[0].ID != "id-65" {
		t.Fatalf("expected newest entry id-65 first, got %q", reloaded[0].ID)
	}

	// SetLabel & Delete
	labeled, err := store.SetLabel("id-65", "换 149 信道后")
	if err != nil || labeled[0].Label != "换 149 信道后" {
		t.Fatalf("SetLabel failed: %+v err=%v", labeled[0], err)
	}
	afterDel, err := store.Delete("id-65")
	if err != nil || len(afterDel) != 59 || afterDel[0].ID != "id-64" {
		t.Fatalf("Delete failed: len=%d first=%q err=%v", len(afterDel), afterDel[0].ID, err)
	}

	// Clear
	if err := store.Clear(); err != nil {
		t.Fatalf("Clear failed: %v", err)
	}
	empty, _ := NewHistoryStore(path).Load()
	if len(empty) != 0 {
		t.Fatalf("expected 0 entries after Clear, got %d", len(empty))
	}
}

func TestWatchdogEventEvaluation(t *testing.T) {
	now := time.Now()

	// Normal baseline tick -> 0 events
	t1 := watchdogTickState{
		Timestamp: now, GatewayOK: true, GatewayMs: 4.5, ISPOK: true, ISPMs: 20.0,
		WiFiConnected: true, WiFiBand: "5GHz", WiFiChannel: 149, WiFiBSSID: "aa:bb:cc:dd:ee:01", WiFiRSSI: -52,
	}
	evs, st := evaluateWatchdogTick(nil, t1)
	if len(evs) != 0 {
		t.Fatalf("expected 0 events on initial normal tick, got %+v", evs)
	}

	// Gateway spike + ISP spike
	t2 := t1
	t2.Timestamp = now.Add(10 * time.Second)
	t2.GatewayMs = 75.0
	t2.ISPMs = 180.0
	evs, st = evaluateWatchdogTick(&st, t2)
	if len(evs) != 2 || evs[0].Type != "gw_spike" || evs[1].Type != "isp_spike" {
		t.Fatalf("expected gw_spike and isp_spike, got %+v", evs)
	}

	// Single ISP loss -> isp_loss
	t3 := t1
	t3.Timestamp = now.Add(20 * time.Second)
	t3.ISPOK = false
	t3.ISPMs = 0
	evs, st = evaluateWatchdogTick(&st, t3)
	if len(evs) != 1 || evs[0].Type != "isp_loss" {
		t.Fatalf("expected isp_loss on 1st failure, got %+v", evs)
	}

	// Second consecutive ISP failure -> offline
	t4 := t3
	t4.Timestamp = now.Add(30 * time.Second)
	evs, st = evaluateWatchdogTick(&st, t4)
	if len(evs) != 1 || evs[0].Type != "offline" {
		t.Fatalf("expected offline on 2nd consecutive failure, got %+v", evs)
	}

	// Recovery -> recovered
	t5 := t1
	t5.Timestamp = now.Add(40 * time.Second)
	evs, st = evaluateWatchdogTick(&st, t5)
	if len(evs) != 1 || evs[0].Type != "recovered" {
		t.Fatalf("expected recovered event, got %+v", evs)
	}

	// Wi-Fi 5G -> 2.4G band drop
	t6 := t5
	t6.Timestamp = now.Add(50 * time.Second)
	t6.WiFiBand = "2.4GHz"
	t6.WiFiChannel = 6
	evs, st = evaluateWatchdogTick(&st, t6)
	if len(evs) != 1 || evs[0].Type != "wifi_band_drop" {
		t.Fatalf("expected wifi_band_drop, got %+v", evs)
	}

	// BSSID roam
	t7 := t6
	t7.Timestamp = now.Add(60 * time.Second)
	t7.WiFiBSSID = "aa:bb:cc:dd:ee:02"
	evs, _ = evaluateWatchdogTick(&st, t7)
	if len(evs) != 1 || evs[0].Type != "wifi_roam" {
		t.Fatalf("expected wifi_roam, got %+v", evs)
	}
}

func TestWatchdogEventStorePersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watchdog_events.json")
	store := NewWatchdogEventStore(path)

	res := store.Prepend([]WatchdogEvent{
		{ID: "e1", Type: "gw_spike", Severity: "warning", Title: "网关延迟尖峰", Timestamp: time.Now()},
		{ID: "e2", Type: "recovered", Severity: "ok", Title: "恢复", Timestamp: time.Now()},
	})
	if len(res) != 2 || res[0].ID != "e2" {
		t.Fatalf("expected newest prepended event e2 first, got %+v", res)
	}
	reloaded := NewWatchdogEventStore(path).Load()
	if len(reloaded) != 2 {
		t.Fatalf("expected 2 reloaded events, got %d", len(reloaded))
	}
	cleared := store.Clear()
	if len(cleared) != 0 || len(NewWatchdogEventStore(path).Load()) != 0 {
		t.Fatalf("expected 0 events after Clear")
	}
}
