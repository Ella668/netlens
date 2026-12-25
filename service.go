package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"time"

	"github.com/egoist/mygo"

	"netlens/internal/netdiag"
	"netlens/internal/wifi"
)

// DiagOptions configures a full network & Wi-Fi diagnostic run.
type DiagOptions struct {
	TargetWidth5G    int  `json:"targetWidth5G"`
	IncludeDFS       bool `json:"includeDFS"`
	MeshRepeaterMode bool `json:"meshRepeaterMode"`
}

// DiagProgress streams live progress updates during RunFullDiagnosis.
type DiagProgress struct {
	Step    string `json:"step"`
	Percent int    `json:"percent"`
	Detail  string `json:"detail"`
}

type streamGuard struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	seq    uint64
}

func (g *streamGuard) start(opCtx context.Context) (context.Context, func()) {
	streamCtx, cancel := context.WithCancel(opCtx)
	g.mu.Lock()
	if g.cancel != nil {
		g.cancel()
	}
	g.seq++
	mySeq := g.seq
	g.cancel = cancel
	g.mu.Unlock()

	return streamCtx, func() {
		cancel()
		g.mu.Lock()
		if g.seq == mySeq {
			g.cancel = nil
		}
		g.mu.Unlock()
	}
}

func (g *streamGuard) stop() {
	g.mu.Lock()
	cancel := g.cancel
	g.cancel = nil
	g.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// NetLensService exposes macOS network diagnostics and Wi-Fi optimization RPCs to the frontend.
type NetLensService struct {
	mu             sync.Mutex
	baseCtx        context.Context
	cancelAll      context.CancelFunc
	trackMu        sync.Mutex
	trackCancel    context.CancelFunc
	trackSeq       uint64
	trafficGuard   streamGuard
	roamGuard      streamGuard
	lanSpeedServer *netdiag.LANSpeedServer
	historyStore   *netdiag.HistoryStore
	watchdog       *netdiag.Watchdog
	onWDStatus     func(netdiag.WatchdogStatus)
	onWDNotify     func(netdiag.WatchdogEvent)
	lastRawScan    *wifi.RawScan
	lastPhysIf     string
	lastGatewayMAC string
	lastFullReport *netdiag.FullReport
	lastAWDLReport *netdiag.AWDLReport
}

func resolveUserDataDir() string {
	if dir, err := mygo.App.Path(mygo.PathUserData); err == nil && dir != "" {
		return dir
	}
	if cfg, err := os.UserConfigDir(); err == nil && cfg != "" {
		return filepath.Join(cfg, "NetLens")
	}
	return filepath.Join(os.TempDir(), "NetLens")
}

func (s *NetLensService) setWatchdogCallbacks(onStatus func(netdiag.WatchdogStatus), onNotify func(netdiag.WatchdogEvent)) {
	s.mu.Lock()
	s.onWDStatus = onStatus
	s.onWDNotify = onNotify
	wd := s.watchdog
	s.mu.Unlock()
	if wd != nil {
		wd.SetCallbacks(onStatus, onNotify)
	}
}

func (s *NetLensService) getHistoryStore() *netdiag.HistoryStore {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.historyStore == nil {
		s.historyStore = netdiag.NewHistoryStore(filepath.Join(resolveUserDataDir(), "history.json"))
	}
	return s.historyStore
}

func (s *NetLensService) getWatchdog() *netdiag.Watchdog {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.watchdog == nil {
		store := netdiag.NewWatchdogEventStore(filepath.Join(resolveUserDataDir(), "watchdog_events.json"))
		s.watchdog = netdiag.NewWatchdog(store, s.onWDStatus, s.onWDNotify)
	}
	return s.watchdog
}

func (s *NetLensService) getLANSpeedServer() *netdiag.LANSpeedServer {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lanSpeedServer == nil {
		s.lanSpeedServer = &netdiag.LANSpeedServer{}
	}
	return s.lanSpeedServer
}

func newNetLensService() *NetLensService {
	baseCtx, cancelAll := context.WithCancel(context.Background())
	return &NetLensService{
		baseCtx:   baseCtx,
		cancelAll: cancelAll,
	}
}

func (s *NetLensService) cancelAllOps() {
	s.mu.Lock()
	cancel := s.cancelAll
	lanSrv := s.lanSpeedServer
	wd := s.watchdog
	if cancel != nil {
		baseCtx, nextCancel := context.WithCancel(context.Background())
		s.baseCtx = baseCtx
		s.cancelAll = nextCancel
	}
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if lanSrv != nil {
		lanSrv.Stop()
	}
	if wd != nil {
		wd.Stop()
	}
}

func (s *NetLensService) opContext(ctx context.Context) (context.Context, context.CancelFunc) {
	s.mu.Lock()
	base := s.baseCtx
	s.mu.Unlock()
	if base == nil {
		return context.WithCancel(ctx)
	}
	opCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(base, cancel)
	return opCtx, func() {
		stop()
		cancel()
	}
}

// RunFullDiagnosis executes Wi-Fi scanning, proxy/routing inspection, dual-path probing, DNS benchmarking, and scoring.
func (s *NetLensService) RunFullDiagnosis(ctx context.Context, opts DiagOptions, progress *mygo.Channel[DiagProgress]) (netdiag.FullReport, error) {
	defer debug.FreeOSMemory()
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	var (
		progMu sync.Mutex
		maxPct int
	)
	emit := func(step string, pct int, detail string) {
		if progress == nil {
			return
		}
		progMu.Lock()
		if pct < maxPct {
			pct = maxPct
		} else {
			maxPct = pct
		}
		progMu.Unlock()
		_ = progress.Send(DiagProgress{
			Step:    step,
			Percent: pct,
			Detail:  detail,
		})
	}

	emit("start", 10, "正在并发扫描 Wi-Fi 信道与系统代理/路由状态…")

	// Start CoreWLAN Wi-Fi scan immediately in parallel with proxy/network probes.
	type wifiOutcome struct {
		raw wifi.RawScan
		err error
	}
	wifiCh := make(chan wifiOutcome, 1)
	go func() {
		raw, err := wifi.Scan(opCtx)
		wifiCh <- wifiOutcome{raw: raw, err: err}
	}()

	proxyState := netdiag.InspectProxy(opCtx)

	s.mu.Lock()
	s.lastPhysIf = proxyState.Routing.PhysicalInterface
	s.mu.Unlock()

	diagRep := netdiag.RunDiagnostics(opCtx, proxyState, func(step string, pct int, detail string) {
		emit(step, pct, detail)
	})

	emit("wifi_wait", 84, "正在合并 Wi-Fi 信道分析与链路诊断结果…")
	wifiOut := <-wifiCh
	rawScan := wifiOut.raw

	emit("awdl", 87, "正在检测隔空投送 (AWDL) 与 USB 3.0/蓝牙射频共存…")
	var (
		awdlRep netdiag.AWDLReport
		rfRep   netdiag.RFCoexReport
		rfWG    sync.WaitGroup
	)
	rfWG.Add(2)
	go func() {
		defer rfWG.Done()
		awdlRep = netdiag.DetectAWDLInterference(opCtx, proxyState, rawScan.Interface)
	}()
	go func() {
		defer rfWG.Done()
		rfRep = netdiag.DetectRFCoexistence(opCtx, rawScan.Interface)
	}()
	rfWG.Wait()

	diagRep.AWDL = &awdlRep
	diagRep.RFCoex = &rfRep

	s.mu.Lock()
	s.lastRawScan = &rawScan
	s.lastAWDLReport = &awdlRep
	s.mu.Unlock()

	preferAWDL := 0
	if awdlRep.Affected && awdlRep.RecommendedChannel > 0 {
		preferAWDL = awdlRep.RecommendedChannel
	}

	wifiRep := wifi.Analyze(rawScan, wifi.AnalyzeOptions{
		TargetWidth5G:     opts.TargetWidth5G,
		IncludeDFS:        opts.IncludeDFS,
		MeshRepeaterMode:  opts.MeshRepeaterMode,
		PreferAWDLChannel: preferAWDL,
	})

	emit("scoring", 94, "正在综合评估链路瓶颈并生成优化方案…")
	scores, root, advice := netdiag.Evaluate(wifiRep, diagRep)
	diagRep.Scores = scores
	diagRep.RootCause = root
	diagRep.Advice = advice

	full := netdiag.FullReport{
		Timestamp: time.Now(),
		WiFi:      wifiRep,
		Diag:      diagRep,
	}
	full.Markdown = netdiag.FormatMarkdownReport(full)

	s.mu.Lock()
	s.lastFullReport = &full
	s.mu.Unlock()

	_, _ = s.getHistoryStore().Append(netdiag.NewHistoryEntry(full))

	emit("done", 100, "全面诊断完成")
	return full, nil
}

// ScanWiFi performs a fresh CoreWLAN Wi-Fi scan and returns channel optimization recommendations.
func (s *NetLensService) ScanWiFi(ctx context.Context, opts wifi.AnalyzeOptions) (wifi.WiFiReport, error) {
	defer debug.FreeOSMemory()
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	raw, err := wifi.Scan(opCtx)
	if err != nil && len(raw.Networks) == 0 && !raw.Interface.Connected {
		return wifi.WiFiReport{}, err
	}
	s.mu.Lock()
	s.lastRawScan = &raw
	s.mu.Unlock()
	return wifi.Analyze(raw, opts), nil
}

// ReanalyzeWiFi re-evaluates the latest Wi-Fi scan using updated channel width / DFS options without rescanning.
func (s *NetLensService) ReanalyzeWiFi(opts wifi.AnalyzeOptions) (wifi.WiFiReport, error) {
	s.mu.Lock()
	raw := s.lastRawScan
	s.mu.Unlock()
	if raw == nil {
		return wifi.WiFiReport{}, fmt.Errorf("暂无缓存的 Wi-Fi 扫描数据，请先执行一次扫描")
	}
	return wifi.Analyze(*raw, opts), nil
}

// RunAWDLCheck runs an A/B latency probe to check whether macOS AirDrop/AWDL off-channel switching
// degrades Wi-Fi stability and updates Wi-Fi channel recommendations when interference is confirmed.
func (s *NetLensService) RunAWDLCheck(ctx context.Context, opts wifi.AnalyzeOptions) (netdiag.AWDLCheckResult, error) {
	defer debug.FreeOSMemory()
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	proxyState := netdiag.InspectProxy(opCtx)

	s.mu.Lock()
	cachedScan := s.lastRawScan
	s.lastPhysIf = proxyState.Routing.PhysicalInterface
	s.mu.Unlock()

	var raw wifi.RawScan
	if cachedScan != nil {
		raw = *cachedScan
	} else {
		scanned, err := wifi.Scan(opCtx)
		if err != nil && len(scanned.Networks) == 0 && !scanned.Interface.Connected {
			return netdiag.AWDLCheckResult{}, err
		}
		raw = scanned
		s.mu.Lock()
		s.lastRawScan = &raw
		s.mu.Unlock()
	}

	awdlRep := netdiag.DetectAWDLInterference(opCtx, proxyState, raw.Interface)
	s.mu.Lock()
	s.lastAWDLReport = &awdlRep
	s.mu.Unlock()

	opts.PreferAWDLChannel = 0
	if awdlRep.Affected && awdlRep.RecommendedChannel > 0 {
		opts.PreferAWDLChannel = awdlRep.RecommendedChannel
	}
	wifiRep := wifi.Analyze(raw, opts)

	return netdiag.AWDLCheckResult{
		AWDL: awdlRep,
		WiFi: &wifiRep,
	}, nil
}

// StartTrafficMonitor streams 2-second per-process external traffic rates and active connection counts.
func (s *NetLensService) StartTrafficMonitor(ctx context.Context, durationSec int, ch *mygo.Channel[netdiag.ProcessTrafficSnapshot]) error {
	opCtx, opCancel := s.opContext(ctx)
	defer opCancel()
	streamCtx, release := s.trafficGuard.start(opCtx)
	defer release()

	return netdiag.StreamProcessTraffic(streamCtx, durationSec, func(snap netdiag.ProcessTrafficSnapshot) bool {
		if ch == nil {
			return false
		}
		return ch.Send(snap) == nil
	})
}

// StopTrafficMonitor stops any active per-process traffic monitor session.
func (s *NetLensService) StopTrafficMonitor() {
	s.trafficGuard.stop()
}

// RunNATTest probes physical STUN mapping behavior, Double NAT, and CGNAT detection.
func (s *NetLensService) RunNATTest(ctx context.Context) (netdiag.NATReport, error) {
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	state := netdiag.InspectProxy(opCtx)
	return netdiag.RunNATTest(opCtx, state), nil
}

// StartWiFiRoamMonitor streams 1.5s live current-interface Wi-Fi telemetry for roaming and room walk tests.
func (s *NetLensService) StartWiFiRoamMonitor(ctx context.Context, durationSec int, ch *mygo.Channel[netdiag.WiFiRoamSample]) error {
	opCtx, opCancel := s.opContext(ctx)
	defer opCancel()
	streamCtx, release := s.roamGuard.start(opCtx)
	defer release()

	return netdiag.StreamWiFiRoamMonitor(streamCtx, durationSec, func(sample netdiag.WiFiRoamSample) bool {
		if ch == nil {
			return false
		}
		return ch.Send(sample) == nil
	})
}

// StopWiFiRoamMonitor stops any active Wi-Fi roaming monitor session.
func (s *NetLensService) StopWiFiRoamMonitor() {
	s.roamGuard.stop()
}

// InspectProxy inspects current macOS proxy, TUN, VPN, and routing configuration.
func (s *NetLensService) InspectProxy(ctx context.Context) netdiag.ProxyState {
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	state := netdiag.InspectProxy(opCtx)
	s.mu.Lock()
	s.lastPhysIf = state.Routing.PhysicalInterface
	s.mu.Unlock()
	return state
}

// RunDNSBenchmark benchmarks DHCP DNS and public DNS resolvers over the physical interface.
func (s *NetLensService) RunDNSBenchmark(ctx context.Context) []netdiag.DNSResult {
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	state := netdiag.InspectProxy(opCtx)
	return netdiag.BenchmarkDNS(opCtx, state.Routing.PhysicalInterface, state.Routing.DHCPDNS)
}

// RunLeakTest runs DNS leak, native UDP STUN leak, and IPv6 bypass leak checks.
func (s *NetLensService) RunLeakTest(ctx context.Context) netdiag.LeakReport {
	defer debug.FreeOSMemory()
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	state := netdiag.InspectProxy(opCtx)
	return netdiag.RunLeakTest(opCtx, state)
}

// RunMTUTest probes Path MTU and checks for PMTUD blackholes along the physical interface.
func (s *NetLensService) RunMTUTest(ctx context.Context, target string) netdiag.MTUReport {
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	state := netdiag.InspectProxy(opCtx)
	return netdiag.RunMTUTest(opCtx, state, target)
}

// StartJitterMonitor streams 1Hz latency samples across gateway, physical ISP, and proxy paths.
func (s *NetLensService) StartJitterMonitor(ctx context.Context, durationSec int, ch *mygo.Channel[netdiag.JitterSample]) error {
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	state := netdiag.InspectProxy(opCtx)
	return netdiag.StreamJitterMonitor(opCtx, state, durationSec, func(sample netdiag.JitterSample) {
		if ch != nil {
			_ = ch.Send(sample)
		}
	})
}

// RunMTRTrace executes a multi-probe hop-by-hop traceroute, optionally bypassing proxy/TUN via physical interface.
func (s *NetLensService) RunMTRTrace(ctx context.Context, target string, bypassProxy bool) netdiag.MTRReport {
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	state := netdiag.InspectProxy(opCtx)
	return netdiag.RunMTRTrace(opCtx, state, target, bypassProxy)
}

// ScanLAN sweeps the local subnet ARP table, identifies devices/vendors, and checks for ARP conflicts.
func (s *NetLensService) ScanLAN(ctx context.Context) netdiag.LANScanReport {
	defer debug.FreeOSMemory()
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	state := netdiag.InspectProxy(opCtx)
	s.mu.Lock()
	prevMAC := s.lastGatewayMAC
	s.mu.Unlock()

	rep := netdiag.ScanLAN(opCtx, state, prevMAC)
	if rep.GatewayMAC != "" {
		s.mu.Lock()
		s.lastGatewayMAC = rep.GatewayMAC
		s.mu.Unlock()
	}
	return rep
}

// RunCameraGuardScan scans LAN devices, SSDP/ONVIF, camera TCP ports/banners, and optional Wi-Fi/BLE heuristics.
func (s *NetLensService) RunCameraGuardScan(
	ctx context.Context,
	opts netdiag.CameraGuardOptions,
	progress *mygo.Channel[netdiag.CameraGuardProgress],
) (netdiag.CameraGuardReport, error) {
	defer debug.FreeOSMemory()
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	var (
		progMu sync.Mutex
		maxPct int
	)
	emit := func(step string, pct int, detail string) {
		if progress == nil {
			return
		}
		progMu.Lock()
		if pct < maxPct {
			pct = maxPct
		} else {
			maxPct = pct
		}
		progMu.Unlock()
		_ = progress.Send(netdiag.CameraGuardProgress{
			Step:    step,
			Percent: pct,
			Detail:  detail,
		})
	}

	state := netdiag.InspectProxy(opCtx)
	s.mu.Lock()
	s.lastPhysIf = state.Routing.PhysicalInterface
	prevMAC := s.lastGatewayMAC
	s.mu.Unlock()

	rep := netdiag.RunCameraGuardScan(opCtx, state, prevMAC, opts, emit)
	if rep.GatewayMAC != "" {
		s.mu.Lock()
		s.lastGatewayMAC = rep.GatewayMAC
		s.mu.Unlock()
	}
	return rep, nil
}

// StartSignalTrack streams live Wi-Fi AP or BLE peripheral RSSI samples for proximity tracking.
func (s *NetLensService) StartSignalTrack(
	ctx context.Context,
	req netdiag.SignalTrackRequest,
	ch *mygo.Channel[netdiag.SignalSample],
) error {
	opCtx, opCancel := s.opContext(ctx)
	trackCtx, trackCancel := context.WithCancel(opCtx)

	s.trackMu.Lock()
	if s.trackCancel != nil {
		s.trackCancel()
	}
	s.trackSeq++
	mySeq := s.trackSeq
	s.trackCancel = trackCancel
	s.trackMu.Unlock()

	defer func() {
		trackCancel()
		opCancel()
		s.trackMu.Lock()
		if s.trackSeq == mySeq {
			s.trackCancel = nil
		}
		s.trackMu.Unlock()
	}()

	return netdiag.StreamSignalTrack(trackCtx, req, func(sample netdiag.SignalSample) bool {
		if ch == nil {
			return false
		}
		return ch.Send(sample) == nil
	})
}

// StopSignalTrack cancels any active Wi-Fi/BLE RSSI signal tracking session.
func (s *NetLensService) StopSignalTrack() {
	s.trackMu.Lock()
	cancel := s.trackCancel
	s.trackCancel = nil
	s.trackMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// DiscoverProxyPorts discovers active local HTTP/SOCKS proxy ports and listening processes.
func (s *NetLensService) DiscoverProxyPorts(ctx context.Context) []netdiag.DiscoveredProxyPort {
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	state := netdiag.InspectProxy(opCtx)
	return netdiag.DiscoverProxyPorts(opCtx, state)
}

// BenchmarkProxyPorts concurrently measures latency across physical direct, system/TUN, and local proxy ports.
func (s *NetLensService) BenchmarkProxyPorts(ctx context.Context, targetURL string, specs []netdiag.ProxyPortSpec) netdiag.ProxyPortBenchReport {
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	state := netdiag.InspectProxy(opCtx)
	return netdiag.BenchmarkProxyPorts(opCtx, state, targetURL, specs)
}

// RunSpeedTest runs Apple networkQuality (or IP_BOUND_IF physical bypass speed test).
func (s *NetLensService) RunSpeedTest(ctx context.Context, bypassProxy bool) (netdiag.SpeedResult, error) {
	defer debug.FreeOSMemory()
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	s.mu.Lock()
	physIf := s.lastPhysIf
	s.mu.Unlock()
	if physIf == "" {
		state := netdiag.InspectProxy(opCtx)
		physIf = state.Routing.PhysicalInterface
	}
	return netdiag.RunSpeedTest(opCtx, bypassProxy, physIf)
}

// RunVPSBenchmark runs multi-VPS direct latency, TCP connect, and SSH throughput comparisons.
func (s *NetLensService) RunVPSBenchmark(ctx context.Context, opts netdiag.VPSBenchOptions, progress *mygo.Channel[netdiag.VPSBenchProgress]) (netdiag.VPSBenchReport, error) {
	defer debug.FreeOSMemory()
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	var (
		progMu sync.Mutex
		maxPct int
	)
	emit := func(step string, pct int, detail string) {
		if progress == nil {
			return
		}
		progMu.Lock()
		if pct < maxPct {
			pct = maxPct
		} else {
			maxPct = pct
		}
		progMu.Unlock()
		_ = progress.Send(netdiag.VPSBenchProgress{
			Step:    step,
			Percent: pct,
			Detail:  detail,
		})
	}

	state := netdiag.InspectProxy(opCtx)
	return netdiag.RunVPSBenchmark(opCtx, state, opts, emit)
}

// RunDNSSecurityCheck tests local DNS hijacking/poisoning and benchmarks DoH/DoT resolvers.
func (s *NetLensService) RunDNSSecurityCheck(ctx context.Context) (netdiag.DNSSecurityReport, error) {
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	state := netdiag.InspectProxy(opCtx)
	return netdiag.RunDNSSecurityCheck(opCtx, state), nil
}

// InspectDomain inspects DNS records, TLS certificate chain, HTTP/3 support, and dual-path timings for a domain or URL.
func (s *NetLensService) InspectDomain(ctx context.Context, target string) (netdiag.DomainInspectReport, error) {
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	state := netdiag.InspectProxy(opCtx)
	return netdiag.InspectDomain(opCtx, state, target), nil
}

// RunPublicWiFiCheck checks Captive Portal, Wi-Fi encryption, TLS MITM, and outbound firewall ports over the physical interface.
func (s *NetLensService) RunPublicWiFiCheck(ctx context.Context) (netdiag.PublicWiFiReport, error) {
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	state := netdiag.InspectProxy(opCtx)
	iface, _ := wifi.ReadCurrentInterface(opCtx)
	return netdiag.RunPublicWiFiCheck(opCtx, state, iface), nil
}

// RunEgressQualityCheck inspects proxy exit IP classification (residential vs datacenter) and key service reachability.
func (s *NetLensService) RunEgressQualityCheck(ctx context.Context) (netdiag.EgressQualityReport, error) {
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	state := netdiag.InspectProxy(opCtx)
	return netdiag.RunEgressQualityCheck(opCtx, state), nil
}

// StartLANSpeedServer starts the built-in lightweight HTTP LAN speed test server on the given port.
func (s *NetLensService) StartLANSpeedServer(ctx context.Context, port int) (netdiag.LANSpeedServerInfo, error) {
	return s.getLANSpeedServer().Start(port), nil
}

// StopLANSpeedServer stops the built-in HTTP LAN speed test server.
func (s *NetLensService) StopLANSpeedServer() netdiag.LANSpeedServerInfo {
	return s.getLANSpeedServer().Stop()
}

// RunLANSpeedTest measures local LAN throughput via NetLens server, HTTP URL, or iPerf3.
func (s *NetLensService) RunLANSpeedTest(ctx context.Context, opts netdiag.LANSpeedOptions) (netdiag.LANSpeedReport, error) {
	defer debug.FreeOSMemory()
	opCtx, cancel := s.opContext(ctx)
	defer cancel()

	state := netdiag.InspectProxy(opCtx)
	iface, _ := wifi.ReadCurrentInterface(opCtx)
	return netdiag.RunLANSpeedTest(opCtx, state, iface, opts), nil
}

// GetHistory loads persisted diagnosis history entries (newest first).
func (s *NetLensService) GetHistory() ([]netdiag.HistoryEntry, error) {
	return s.getHistoryStore().Load()
}

// LabelHistoryEntry sets a custom tag/label on a persisted diagnosis history entry.
func (s *NetLensService) LabelHistoryEntry(id string, label string) ([]netdiag.HistoryEntry, error) {
	return s.getHistoryStore().SetLabel(id, label)
}

// DeleteHistoryEntry deletes one persisted diagnosis history entry by ID.
func (s *NetLensService) DeleteHistoryEntry(id string) ([]netdiag.HistoryEntry, error) {
	return s.getHistoryStore().Delete(id)
}

// ClearHistory removes all persisted diagnosis history entries.
func (s *NetLensService) ClearHistory() error {
	return s.getHistoryStore().Clear()
}

// StartWatchdog starts the lightweight background anomaly watchdog loop.
func (s *NetLensService) StartWatchdog(ctx context.Context, opts netdiag.WatchdogOptions) (netdiag.WatchdogStatus, error) {
	s.mu.Lock()
	base := s.baseCtx
	s.mu.Unlock()
	if base == nil {
		base = context.Background()
	}
	return s.getWatchdog().Start(base, opts), nil
}

// StopWatchdog stops the active background anomaly watchdog loop.
func (s *NetLensService) StopWatchdog() netdiag.WatchdogStatus {
	return s.getWatchdog().Stop()
}

// GetWatchdogStatus returns current watchdog state and persisted anomaly events.
func (s *NetLensService) GetWatchdogStatus() netdiag.WatchdogStatus {
	return s.getWatchdog().Status()
}

// ClearWatchdogEvents clears all persisted watchdog anomaly events.
func (s *NetLensService) ClearWatchdogEvents() netdiag.WatchdogStatus {
	return s.getWatchdog().ClearEvents()
}

// ExecuteAction performs a safe macOS helper action requested by the user.
func (s *NetLensService) ExecuteAction(ctx context.Context, actionID string, param string) (netdiag.ActionResult, error) {
	return netdiag.ExecuteAction(ctx, actionID, param)
}

// ExportReport prompts the user for a destination and writes a Markdown diagnostic report.
func (s *NetLensService) ExportReport(ctx context.Context, markdown string) (string, error) {
	if markdown == "" {
		s.mu.Lock()
		if s.lastFullReport != nil {
			markdown = s.lastFullReport.Markdown
		}
		s.mu.Unlock()
	}
	if markdown == "" {
		return "", fmt.Errorf("暂无可导出的诊断报告")
	}

	defaultName := fmt.Sprintf("NetLens-诊断报告-%s.md", time.Now().Format("20060102-150405"))
	home, _ := os.UserHomeDir()
	defaultPath := defaultName
	if home != "" {
		defaultPath = filepath.Join(home, "Desktop", defaultName)
	}

	path, err := mygo.Dialog.Save(mygo.SaveDialogOptions{
		Parent:      mygo.CallerWindow(ctx),
		Title:       "导出网络诊断报告",
		DefaultPath: defaultPath,
		Filters: []mygo.FileFilter{
			{Name: "Markdown 文档", Extensions: []string{"md"}},
		},
	})
	if err != nil || path == "" {
		return "", err
	}
	if err := os.WriteFile(path, []byte(markdown), 0644); err != nil {
		return "", err
	}
	return path, nil
}
