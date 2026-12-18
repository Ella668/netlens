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

// NetLensService exposes macOS network diagnostics and Wi-Fi optimization RPCs to the frontend.
type NetLensService struct {
	mu             sync.Mutex
	baseCtx        context.Context
	cancelAll      context.CancelFunc
	trackMu        sync.Mutex
	trackCancel    context.CancelFunc
	trackSeq       uint64
	lastRawScan    *wifi.RawScan
	lastPhysIf     string
	lastGatewayMAC string
	lastFullReport *netdiag.FullReport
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
	if cancel != nil {
		baseCtx, nextCancel := context.WithCancel(context.Background())
		s.baseCtx = baseCtx
		s.cancelAll = nextCancel
	}
	s.mu.Unlock()
	if cancel != nil {
		cancel()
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

	emit("wifi_wait", 88, "正在合并 Wi-Fi 信道分析与链路诊断结果…")
	wifiOut := <-wifiCh
	rawScan := wifiOut.raw

	s.mu.Lock()
	s.lastRawScan = &rawScan
	s.mu.Unlock()

	wifiRep := wifi.Analyze(rawScan, wifi.AnalyzeOptions{
		TargetWidth5G:    opts.TargetWidth5G,
		IncludeDFS:       opts.IncludeDFS,
		MeshRepeaterMode: opts.MeshRepeaterMode,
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
