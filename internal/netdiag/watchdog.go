package netdiag

import (
	"context"
	"fmt"
	"math"
	"sync"
	"time"

	"netlens/internal/wifi"
)

const maxWatchdogEvents = 200

// WatchdogOptions configures lightweight background network anomaly monitoring.
type WatchdogOptions struct {
	IntervalSec   int  `json:"intervalSec"`   // 5, 10, 15
	NotifyOnAlert bool `json:"notifyOnAlert"`
}

// WatchdogEvent records one observed outage, latency spike, packet loss, or Wi-Fi roaming anomaly.
type WatchdogEvent struct {
	ID        string    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Type      string    `json:"type"`     // "offline" | "recovered" | "gw_spike" | "isp_spike" | "isp_loss" | "wifi_roam" | "wifi_band_drop" | "wifi_disconnect"
	Severity  string    `json:"severity"` // "critical" | "warning" | "info" | "ok"
	Title     string    `json:"title"`
	Detail    string    `json:"detail"`
	GatewayMs float64   `json:"gatewayMs"`
	ISPMs     float64   `json:"ispMs"`
	WiFiBand  string    `json:"wifiBand"`
	WiFiCh    int       `json:"wifiCh"`
	RSSI      int       `json:"rssi"`
}

// WatchdogStatus describes live state and persisted anomaly timeline of the background watchdog.
type WatchdogStatus struct {
	Running       bool            `json:"running"`
	IntervalSec   int             `json:"intervalSec"`
	NotifyOnAlert bool            `json:"notifyOnAlert"`
	StartedAt     string          `json:"startedAt,omitempty"`
	ChecksRun     int             `json:"checksRun"`
	AnomalyCount  int             `json:"anomalyCount"`
	LastCheckAt   string          `json:"lastCheckAt,omitempty"`
	LastGatewayMs float64         `json:"lastGatewayMs"`
	LastISPMs     float64         `json:"lastIspMs"`
	LastOnline    bool            `json:"lastOnline"`
	LastWiFiInfo  string          `json:"lastWifiInfo,omitempty"`
	RecentEvents  []WatchdogEvent `json:"recentEvents"`
}

// WatchdogEventStore atomically persists anomaly events to disk.
type WatchdogEventStore struct {
	mu   sync.Mutex
	path string
}

// NewWatchdogEventStore constructs a WatchdogEventStore backed by filePath.
func NewWatchdogEventStore(filePath string) *WatchdogEventStore {
	return &WatchdogEventStore{path: filePath}
}

// Load returns persisted watchdog events (newest first).
func (s *WatchdogEventStore) Load() []WatchdogEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked()
}

func (s *WatchdogEventStore) loadLocked() []WatchdogEvent {
	if s.path == "" {
		return []WatchdogEvent{}
	}
	var evs []WatchdogEvent
	if err := readJSONFile(s.path, &evs); err != nil || evs == nil {
		return []WatchdogEvent{}
	}
	return evs
}

// Prepend adds new events (newest first), caps at 200 entries, and saves atomically.
func (s *WatchdogEventStore) Prepend(added []WatchdogEvent) []WatchdogEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	existing := s.loadLocked()
	next := make([]WatchdogEvent, 0, minInt(len(added)+len(existing), maxWatchdogEvents))
	for i := len(added) - 1; i >= 0; i-- {
		if len(next) >= maxWatchdogEvents {
			break
		}
		next = append(next, added[i])
	}
	for _, e := range existing {
		if len(next) >= maxWatchdogEvents {
			break
		}
		next = append(next, e)
	}
	_ = writeJSONFileAtomic(s.path, next)
	return next
}

// Clear removes all persisted watchdog events.
func (s *WatchdogEventStore) Clear() []WatchdogEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = writeJSONFileAtomic(s.path, []WatchdogEvent{})
	return []WatchdogEvent{}
}

type watchdogTickState struct {
	Timestamp     time.Time
	GatewayOK     bool
	GatewayMs     float64
	ISPOK         bool
	ISPMs         float64
	WiFiConnected bool
	WiFiBand      string
	WiFiChannel   int
	WiFiBSSID     string
	WiFiRSSI      int

	// Carried state across ticks
	GWBase        float64
	ISPBase       float64
	ISPFailStreak int
	WasOffline    bool
}

func evaluateWatchdogTick(prev *watchdogTickState, cur watchdogTickState) ([]WatchdogEvent, watchdogTickState) {
	next := cur
	var events []WatchdogEvent

	if prev != nil {
		next.GWBase = prev.GWBase
		next.ISPBase = prev.ISPBase
		next.ISPFailStreak = prev.ISPFailStreak
		next.WasOffline = prev.WasOffline
	}

	ts := cur.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}
	mkEvent := func(evType, severity, title, detail string) WatchdogEvent {
		return WatchdogEvent{
			ID:        fmt.Sprintf("%s-%d", evType, ts.UnixNano()),
			Timestamp: ts,
			Type:      evType,
			Severity:  severity,
			Title:     title,
			Detail:    detail,
			GatewayMs: cur.GatewayMs,
			ISPMs:     cur.ISPMs,
			WiFiBand:  cur.WiFiBand,
			WiFiCh:    cur.WiFiChannel,
			RSSI:      cur.WiFiRSSI,
		}
	}

	// 1. Outage / recovery / single packet loss
	if !cur.ISPOK {
		next.ISPFailStreak++
	} else {
		next.ISPFailStreak = 0
	}

	bothDown := !cur.GatewayOK && !cur.ISPOK
	if bothDown || next.ISPFailStreak >= 2 {
		if !next.WasOffline {
			next.WasOffline = true
			cause := "物理宽带连续丢包/断网"
			if bothDown {
				cause = "路由器网关与物理宽带均无响应"
			}
			events = append(events, mkEvent(
				"offline",
				"critical",
				"检测到网络中断或连续丢包",
				fmt.Sprintf("%s（Wi-Fi %s Ch %d, RSSI %d dBm）", cause, fallbackStr(cur.WiFiBand, "-"), cur.WiFiChannel, cur.WiFiRSSI),
			))
		}
	} else if cur.ISPOK && next.WasOffline {
		next.WasOffline = false
		events = append(events, mkEvent(
			"recovered",
			"ok",
			"网络连接已恢复正常",
			fmt.Sprintf("物理宽带恢复响应（%.1f ms，网关 %.1f ms）", cur.ISPMs, cur.GatewayMs),
		))
	} else if !cur.ISPOK && cur.GatewayOK && !next.WasOffline {
		events = append(events, mkEvent(
			"isp_loss",
			"warning",
			"外网宽带单次探测超时丢包",
			fmt.Sprintf("路由器网关正常（%.1f ms），但物理宽带直连 223.5.5.5 未响应", cur.GatewayMs),
		))
	}

	// 2. Latency spikes against EWMA baseline
	if cur.GatewayOK && cur.GatewayMs > 0 {
		gwThresh := math.Max(60.0, next.GWBase*4.0)
		if next.GWBase > 0 && cur.GatewayMs >= 35.0 && cur.GatewayMs >= gwThresh {
			events = append(events, mkEvent(
				"gw_spike",
				"warning",
				fmt.Sprintf("网关延迟尖峰（%.1f ms）", cur.GatewayMs),
				fmt.Sprintf("Mac 到路由器 RTT 突增至 %.1f ms（基线约 %.1f ms）", cur.GatewayMs, next.GWBase),
			))
		} else {
			next.GWBase = updateEWMA(next.GWBase, cur.GatewayMs)
		}
	}

	if cur.ISPOK && cur.ISPMs > 0 {
		ispThresh := math.Max(150.0, next.ISPBase*3.0)
		if next.ISPBase > 0 && cur.ISPMs >= 100.0 && cur.ISPMs >= ispThresh {
			events = append(events, mkEvent(
				"isp_spike",
				"warning",
				fmt.Sprintf("外网宽带延迟尖峰（%.1f ms）", cur.ISPMs),
				fmt.Sprintf("物理宽带直连 RTT 突增至 %.1f ms（基线约 %.1f ms）", cur.ISPMs, next.ISPBase),
			))
		} else {
			next.ISPBase = updateEWMA(next.ISPBase, cur.ISPMs)
		}
	}

	// 3. Wi-Fi association transitions
	if prev != nil {
		if prev.WiFiConnected && !cur.WiFiConnected {
			events = append(events, mkEvent(
				"wifi_disconnect",
				"critical",
				"Wi-Fi 无线连接断开",
				fmt.Sprintf("此前连接于 %s Ch %d", fallbackStr(prev.WiFiBand, "-"), prev.WiFiChannel),
			))
		} else if cur.WiFiConnected && prev.WiFiConnected {
			if prev.WiFiBand != "" && cur.WiFiBand != "" && prev.WiFiBand != cur.WiFiBand && cur.WiFiBand == "2.4GHz" {
				events = append(events, mkEvent(
					"wifi_band_drop",
					"warning",
					"Wi-Fi 从 5GHz 回落至 2.4GHz",
					fmt.Sprintf("由 %s Ch %d 切换至 2.4GHz Ch %d（%d dBm）", prev.WiFiBand, prev.WiFiChannel, cur.WiFiChannel, cur.WiFiRSSI),
				))
			} else if (prev.WiFiBSSID != "" && cur.WiFiBSSID != "" && prev.WiFiBSSID != cur.WiFiBSSID) ||
				(prev.WiFiChannel != 0 && cur.WiFiChannel != 0 && prev.WiFiChannel != cur.WiFiChannel) {
				events = append(events, mkEvent(
					"wifi_roam",
					"info",
					fmt.Sprintf("Wi-Fi 发生漫游/切信道（%s Ch %d）", cur.WiFiBand, cur.WiFiChannel),
					fmt.Sprintf("从 %s Ch %d 切换至 %s Ch %d（%d dBm）", prev.WiFiBand, prev.WiFiChannel, cur.WiFiBand, cur.WiFiChannel, cur.WiFiRSSI),
				))
			}
		}
	}

	return events, next
}

func updateEWMA(prev, sample float64) float64 {
	if prev <= 0 {
		return sample
	}
	return round2(prev*0.75 + sample*0.25)
}

// Watchdog runs a lightweight background probe loop and persists anomalous events only.
type Watchdog struct {
	mu           sync.Mutex
	store        *WatchdogEventStore
	onStatus     func(WatchdogStatus)
	onNotify     func(WatchdogEvent)
	cancel       context.CancelFunc
	seq          uint64
	running      bool
	opts         WatchdogOptions
	startedAt    time.Time
	checksRun    int
	lastCheckAt  time.Time
	lastGWMs     float64
	lastISPMs    float64
	lastOnline   bool
	lastWiFiInfo string
	lastNotifyAt time.Time
}

// NewWatchdog creates a Watchdog controller backed by eventStore.
func NewWatchdog(store *WatchdogEventStore, onStatus func(WatchdogStatus), onNotify func(WatchdogEvent)) *Watchdog {
	return &Watchdog{
		store:    store,
		onStatus: onStatus,
		onNotify: onNotify,
	}
}

// SetCallbacks updates status and notification handlers.
func (w *Watchdog) SetCallbacks(onStatus func(WatchdogStatus), onNotify func(WatchdogEvent)) {
	w.mu.Lock()
	w.onStatus = onStatus
	w.onNotify = onNotify
	w.mu.Unlock()
}

// Start begins periodic background checks until Stop is called or parentCtx cancels.
func (w *Watchdog) Start(parentCtx context.Context, opts WatchdogOptions) WatchdogStatus {
	if opts.IntervalSec != 5 && opts.IntervalSec != 10 && opts.IntervalSec != 15 {
		opts.IntervalSec = 10
	}

	w.mu.Lock()
	if w.cancel != nil {
		w.cancel()
	}
	ctx, cancel := context.WithCancel(parentCtx)
	w.seq++
	mySeq := w.seq
	w.cancel = cancel
	w.running = true
	w.opts = opts
	w.startedAt = time.Now()
	w.checksRun = 0
	w.mu.Unlock()

	go w.loop(ctx, mySeq, opts)
	st := w.Status()
	w.emitStatus(st)
	return st
}

// Stop stops the active background watchdog loop.
func (w *Watchdog) Stop() WatchdogStatus {
	w.mu.Lock()
	cancel := w.cancel
	w.cancel = nil
	w.running = false
	w.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	st := w.Status()
	w.emitStatus(st)
	return st
}

// ClearEvents clears persisted watchdog events and returns refreshed status.
func (w *Watchdog) ClearEvents() WatchdogStatus {
	if w.store != nil {
		w.store.Clear()
	}
	st := w.Status()
	w.emitStatus(st)
	return st
}

// Status returns a thread-safe snapshot of current watchdog state and persisted events.
func (w *Watchdog) Status() WatchdogStatus {
	w.mu.Lock()
	running := w.running
	opts := w.opts
	startedAt := w.startedAt
	checks := w.checksRun
	lastCheck := w.lastCheckAt
	lastGW := w.lastGWMs
	lastISP := w.lastISPMs
	lastOnline := w.lastOnline
	lastWiFi := w.lastWiFiInfo
	w.mu.Unlock()

	var events []WatchdogEvent
	if w.store != nil {
		events = w.store.Load()
	} else {
		events = []WatchdogEvent{}
	}

	st := WatchdogStatus{
		Running:       running,
		IntervalSec:   opts.IntervalSec,
		NotifyOnAlert: opts.NotifyOnAlert,
		ChecksRun:     checks,
		AnomalyCount:  len(events),
		LastGatewayMs: lastGW,
		LastISPMs:     lastISP,
		LastOnline:    lastOnline,
		LastWiFiInfo:  lastWiFi,
		RecentEvents:  events,
	}
	if running && !startedAt.IsZero() {
		st.StartedAt = startedAt.Format(time.RFC3339)
	}
	if !lastCheck.IsZero() {
		st.LastCheckAt = lastCheck.Format(time.RFC3339)
	}
	return st
}

func (w *Watchdog) emitStatus(st WatchdogStatus) {
	w.mu.Lock()
	fn := w.onStatus
	w.mu.Unlock()
	if fn != nil {
		fn(st)
	}
}

func (w *Watchdog) loop(ctx context.Context, mySeq uint64, opts WatchdogOptions) {
	defer func() {
		w.mu.Lock()
		if w.seq == mySeq {
			w.running = false
			w.cancel = nil
		}
		w.mu.Unlock()
		w.emitStatus(w.Status())
	}()

	var prevState *watchdogTickState
	var physIface, gwIP string

	runOneTick := func(tickIdx int) {
		if tickIdx%6 == 0 || physIface == "" {
			ps := InspectProxy(ctx)
			physIface = ps.Routing.PhysicalInterface
			if physIface == "" {
				physIface = "en0"
			}
			gwIP = ps.Routing.PhysicalGateway
		}

		var (
			gwPing  PingStats
			ispPing PingStats
			iface   wifi.InterfaceInfo
			wg      sync.WaitGroup
		)
		wg.Add(3)
		go func() {
			defer wg.Done()
			if gwIP != "" {
				gwPing = runPing(ctx, physIface, gwIP, "gw", 1)
			}
		}()
		go func() {
			defer wg.Done()
			ispPing = runPing(ctx, physIface, "223.5.5.5", "isp", 1)
		}()
		go func() {
			defer wg.Done()
			iface, _ = wifi.ReadCurrentInterface(ctx)
		}()
		wg.Wait()

		if ctx.Err() != nil {
			return
		}

		cur := watchdogTickState{
			Timestamp:     time.Now(),
			GatewayOK:     gwPing.Success,
			GatewayMs:     round2(gwPing.AvgMs),
			ISPOK:         ispPing.Success,
			ISPMs:         round2(ispPing.AvgMs),
			WiFiConnected: iface.Connected,
			WiFiBand:      iface.Band,
			WiFiChannel:   iface.Channel,
			WiFiBSSID:     iface.BSSID,
			WiFiRSSI:      iface.RSSI,
		}

		newEvents, nextState := evaluateWatchdogTick(prevState, cur)
		prevState = &nextState

		if len(newEvents) > 0 && w.store != nil {
			w.store.Prepend(newEvents)
		}

		wifiInfo := "未连接"
		if iface.Connected {
			wifiInfo = fmt.Sprintf("%s Ch %d (%d dBm)", iface.Band, iface.Channel, iface.RSSI)
		}

		var notifyEv *WatchdogEvent
		w.mu.Lock()
		w.checksRun++
		w.lastCheckAt = cur.Timestamp
		w.lastGWMs = cur.GatewayMs
		w.lastISPMs = cur.ISPMs
		w.lastOnline = !nextState.WasOffline && (cur.ISPOK || cur.GatewayOK)
		w.lastWiFiInfo = wifiInfo
		notifyFn := w.onNotify
		if opts.NotifyOnAlert && notifyFn != nil && len(newEvents) > 0 {
			for i := range newEvents {
				if newEvents[i].Severity == "critical" || newEvents[i].Severity == "warning" {
					if time.Since(w.lastNotifyAt) >= 60*time.Second {
						w.lastNotifyAt = time.Now()
						evCopy := newEvents[i]
						notifyEv = &evCopy
					}
					break
				}
			}
		}
		w.mu.Unlock()

		if notifyEv != nil {
			notifyFn(*notifyEv)
		}
		w.emitStatus(w.Status())
	}

	ticker := time.NewTicker(time.Duration(opts.IntervalSec) * time.Second)
	defer ticker.Stop()

	runOneTick(0)
	tickIdx := 1
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runOneTick(tickIdx)
			tickIdx++
		}
	}
}
