package netdiag

import (
	"bufio"
	"context"
	"fmt"
	"math"
	"net"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"netlens/internal/wifi"
)

// AWDLInterfaceState captures macOS AirDrop / AWDL kernel and sharingd state.
type AWDLInterfaceState struct {
	Exists           bool   `json:"exists"`
	Up               bool   `json:"up"`
	Running          bool   `json:"running"`
	Active           bool   `json:"active"`
	LLWActive        bool   `json:"llwActive"`
	DiscoverableMode string `json:"discoverableMode"` // "Everyone" | "Contacts Only" | "Off" | "Unknown"
	RealTimeMode     bool   `json:"realTimeMode"`
	AirPlayActive    bool   `json:"airPlayActive"`
	PacketDelta      int64  `json:"packetDelta"`
}

// AWDLPhaseStats summarizes per-packet RTT, jitter, loss, and spike rate for one A/B phase.
type AWDLPhaseStats struct {
	Sent         int       `json:"sent"`
	Received     int       `json:"received"`
	LossPct      float64   `json:"lossPct"`
	MinMs        float64   `json:"minMs"`
	MedianMs     float64   `json:"medianMs"`
	AvgMs        float64   `json:"avgMs"`
	P95Ms        float64   `json:"p95Ms"`
	MaxMs        float64   `json:"maxMs"`
	JitterMs     float64   `json:"jitterMs"`
	SpikeCount   int       `json:"spikeCount"`
	SpikeRatePct float64   `json:"spikeRatePct"`
	SamplesMs    []float64 `json:"samplesMs"` // >=0 RTT ms, -1 = timeout/loss
}

// AWDLReport summarizes whether macOS AirDrop / AWDL off-channel switching degrades Wi-Fi stability.
type AWDLReport struct {
	Timestamp          time.Time          `json:"timestamp"`
	Status             string             `json:"status"`      // "aligned" | "negligible" | "affected" | "not_applicable"
	ImpactLevel        string             `json:"impactLevel"` // "none" | "negligible" | "moderate" | "significant"
	Affected           bool               `json:"affected"`
	WiFiBand           string             `json:"wifiBand"`
	WiFiChannel        int                `json:"wifiChannel"`
	WiFiWidth          int                `json:"wifiWidth"`
	AWDLSocialChannel  int                `json:"awdlSocialChannel"`  // 149 (or 44 if 149 unsupported)
	RecommendedChannel int                `json:"recommendedChannel"` // 149 only when Affected==true, else 0
	ProbeTarget        string             `json:"probeTarget"`
	ProbeMethod        string             `json:"probeMethod"`
	Interface          AWDLInterfaceState `json:"interface"`
	Baseline           AWDLPhaseStats     `json:"baseline"`
	Active             AWDLPhaseStats     `json:"active"`
	DeltaAvgMs         float64            `json:"deltaAvgMs"`
	DeltaP95Ms         float64            `json:"deltaP95Ms"`
	DeltaJitterMs      float64            `json:"deltaJitterMs"`
	DeltaSpikeRatePct  float64            `json:"deltaSpikeRatePct"`
	DeltaLossPct       float64            `json:"deltaLossPct"`
	Title              string             `json:"title"`
	Summary            string             `json:"summary"`
}

// AWDLCheckResult bundles the standalone AWDL interference test with refreshed Wi-Fi channel advice.
type AWDLCheckResult struct {
	AWDL AWDLReport       `json:"awdl"`
	WiFi *wifi.WiFiReport `json:"wifi,omitempty"`
}

const awdlBurstSamples = 25

var (
	rePingSampleSeq = regexp.MustCompile(`icmp_seq=(\d+)\b.*\btime=([\d.]+)\s*ms`)
	reIfconfigFlags = regexp.MustCompile(`flags=\d+<([^>]*)>`)
)

// DetectAWDLInterference empirically measures whether AirDrop/AWDL off-channel switching
// degrades Wi-Fi latency/jitter/packet loss on this Mac without requiring root privileges.
func DetectAWDLInterference(ctx context.Context, proxyState ProxyState, wifiIface wifi.InterfaceInfo) AWDLReport {
	socialCh := awdlSocialChannel(wifiIface)
	rep := AWDLReport{
		Timestamp:         time.Now(),
		WiFiBand:          wifiIface.Band,
		WiFiChannel:       wifiIface.Channel,
		WiFiWidth:         wifiIface.ChannelWidth,
		AWDLSocialChannel: socialCh,
	}

	if !wifiIface.PowerOn || !wifiIface.Connected {
		rep.Status = "not_applicable"
		rep.ImpactLevel = "none"
		rep.Title = "未连接 Wi-Fi，无需检测隔空投送干扰"
		rep.Summary = "当前 Wi-Fi 未开启或未连接热点，隔空投送 (AWDL) 信道冲突检测不适用。"
		return rep
	}

	if proxyState.Routing.PhysicalInterface != "" &&
		wifiIface.InterfaceName != "" &&
		proxyState.Routing.PhysicalInterface != wifiIface.InterfaceName &&
		!strings.Contains(strings.ToLower(proxyState.Routing.PhysicalService), "wi-fi") {
		rep.Status = "not_applicable"
		rep.ImpactLevel = "none"
		rep.Title = "当前使用有线网络，不受隔空投送切频影响"
		rep.Summary = fmt.Sprintf("当前默认物理出口为 %s（%s），隔空投送的无线信道切换不会影响有线链路。",
			proxyState.Routing.PhysicalInterface, proxyState.Routing.PhysicalService)
		return rep
	}

	ifaceState, beforePkts := inspectAWDLState(ctx)
	rep.Interface = ifaceState

	if wifiIface.Band == "5GHz" && wifiIface.Channel == socialCh {
		rep.Status = "aligned"
		rep.ImpactLevel = "none"
		rep.Affected = false
		rep.RecommendedChannel = 0
		rep.Title = fmt.Sprintf("Wi-Fi 与隔空投送已同频运行（信道 %d）", socialCh)
		rep.Summary = fmt.Sprintf("当前 Wi-Fi 已连接在 5GHz 信道 %d（%dMHz），与 macOS 隔空投送 (AWDL) 社交信道完全一致，无需切频。",
			socialCh, maxInt(wifiIface.ChannelWidth, 20))
		return rep
	}

	physIface := proxyState.Routing.PhysicalInterface
	if physIface == "" {
		physIface = wifiIface.InterfaceName
	}
	if physIface == "" {
		physIface = "en0"
	}

	target := strings.TrimSpace(proxyState.Routing.PhysicalGateway)
	method := "ICMP"
	var baseSamples []float64

	if target != "" {
		baseSamples = runBurstICMPProbe(ctx, physIface, target, awdlBurstSamples)
		if countReceived(baseSamples) == 0 {
			if tcpPort := findReachableGatewayTCPPort(ctx, physIface, target); tcpPort > 0 {
				method = fmt.Sprintf("TCP:%d", tcpPort)
				baseSamples = runBurstTCPProbe(ctx, physIface, target, tcpPort, awdlBurstSamples)
			}
		}
	}

	if countReceived(baseSamples) == 0 {
		target = "223.5.5.5"
		method = "ICMP"
		baseSamples = runBurstICMPProbe(ctx, physIface, target, awdlBurstSamples)
	}

	if countReceived(baseSamples) == 0 {
		rep.Status = "not_applicable"
		rep.ImpactLevel = "none"
		rep.ProbeTarget = target
		rep.ProbeMethod = method
		rep.Title = "无法建立基准探测，跳过隔空投送影响检测"
		rep.Summary = "路由器网关与基准目标均无响应，暂无法完成静默 vs 隔空投送活跃的 A/B 对比探测。"
		return rep
	}

	rep.ProbeTarget = target
	rep.ProbeMethod = method

	baselineStats := summarizePhaseSamples(baseSamples, 0)
	baseMed := baselineStats.MedianMs

	activeSamples, afterPkts := runActiveAWDLProbe(ctx, physIface, target, method, awdlBurstSamples)
	if afterPkts >= beforePkts && beforePkts > 0 {
		ifaceState.PacketDelta = int64(afterPkts - beforePkts)
	}
	activeStats := summarizePhaseSamples(activeSamples, baseMed)

	return evaluateAWDLImpact(ifaceState, wifiIface, socialCh, target, method, baselineStats, activeStats)
}

func awdlSocialChannel(wifiIface wifi.InterfaceInfo) int {
	if len(wifiIface.SupportedChannels) == 0 {
		return 149
	}
	has149 := false
	has44 := false
	for _, c := range wifiIface.SupportedChannels {
		if c.Band == "5GHz" {
			if c.Channel == 149 {
				has149 = true
			}
			if c.Channel == 44 {
				has44 = true
			}
		}
	}
	if !has149 && has44 {
		return 44
	}
	return 149
}

func inspectAWDLState(ctx context.Context) (AWDLInterfaceState, uint64) {
	inspectCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	var (
		awdlOut  []byte
		llwOut   []byte
		modeOut  []byte
		scOut    []byte
		netOut   []byte
		wg       sync.WaitGroup
	)
	wg.Add(5)
	go func() {
		defer wg.Done()
		awdlOut, _ = runCmd(inspectCtx, "ifconfig", "awdl0")
	}()
	go func() {
		defer wg.Done()
		llwOut, _ = runCmd(inspectCtx, "ifconfig", "llw0")
	}()
	go func() {
		defer wg.Done()
		modeOut, _ = runCmd(inspectCtx, "defaults", "read", "com.apple.sharingd", "DiscoverableMode")
	}()
	go func() {
		defer wg.Done()
		scOut, _ = runCmdWithInput(inspectCtx, "show State:/Network/Interface/awdl0/AirPort\n", "scutil")
	}()
	go func() {
		defer wg.Done()
		netOut, _ = runCmd(inspectCtx, "netstat", "-I", "awdl0", "-b")
	}()
	wg.Wait()

	state := parseAWDLIfconfig(string(awdlOut))
	llwState := parseAWDLIfconfig(string(llwOut))
	state.LLWActive = llwState.Up && llwState.Running
	state.DiscoverableMode = parseDiscoverableMode(string(modeOut))
	state.RealTimeMode, state.AirPlayActive = parseScutilAWDL(string(scOut))
	inPkts, outPkts := parseNetstatAWDLPackets(string(netOut))
	return state, inPkts + outPkts
}

func runCmdWithInput(ctx context.Context, stdinStr, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdinStr)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 300 * time.Millisecond
	return cmd.CombinedOutput()
}

func parseAWDLIfconfig(out string) AWDLInterfaceState {
	var st AWDLInterfaceState
	if strings.TrimSpace(out) == "" || strings.Contains(out, "does not exist") {
		return st
	}
	st.Exists = true
	if m := reIfconfigFlags.FindStringSubmatch(out); len(m) == 2 {
		flags := strings.Split(m[1], ",")
		for _, f := range flags {
			switch strings.TrimSpace(f) {
			case "UP":
				st.Up = true
			case "RUNNING":
				st.Running = true
			}
		}
	}
	for _, line := range strings.Split(out, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "status:") && strings.Contains(trim, "active") {
			st.Active = true
		}
	}
	return st
}

func parseDiscoverableMode(out string) string {
	s := strings.TrimSpace(out)
	switch {
	case strings.EqualFold(s, "Everyone"):
		return "Everyone"
	case strings.EqualFold(s, "Contacts Only"):
		return "Contacts Only"
	case strings.EqualFold(s, "Off"):
		return "Off"
	default:
		return "Unknown"
	}
}

func parseScutilAWDL(out string) (realTime, airPlay bool) {
	for _, line := range strings.Split(out, "\n") {
		m := reScutilVal.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		key := m[1]
		val := strings.TrimSpace(m[2])
		isTrue := strings.EqualFold(val, "TRUE") || val == "1"
		switch key {
		case "AWDLRealTimeMode":
			realTime = isTrue
		case "AirPlay":
			airPlay = isTrue
		}
	}
	return realTime, airPlay
}

func parseNetstatAWDLPackets(out string) (ipkts, opkts uint64) {
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		// Header: Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll
		if len(fields) < 9 || fields[0] != "awdl0" {
			continue
		}
		if strings.HasPrefix(fields[2], "<Link") {
			ip, err1 := strconv.ParseUint(fields[4], 10, 64)
			op, err2 := strconv.ParseUint(fields[7], 10, 64)
			if err1 == nil && err2 == nil {
				return ip, op
			}
		}
	}
	return 0, 0
}

func runActiveAWDLProbe(ctx context.Context, physIface, target, method string, count int) ([]float64, uint64) {
	browseCtx, cancelBrowse := context.WithTimeout(ctx, 8*time.Second)
	defer cancelBrowse()

	cmd := exec.CommandContext(browseCtx, "dns-sd", "-includeAWDL", "-B", "_airdrop._tcp", "local.")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 200 * time.Millisecond

	if err := cmd.Start(); err == nil {
		defer func() {
			if cmd.Process != nil {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
			_ = cmd.Wait()
		}()
		select {
		case <-ctx.Done():
			return nil, 0
		case <-time.After(250 * time.Millisecond):
		}
	}

	var samples []float64
	if strings.HasPrefix(method, "TCP:") {
		port, _ := strconv.Atoi(strings.TrimPrefix(method, "TCP:"))
		samples = runBurstTCPProbe(ctx, physIface, target, port, count)
	} else {
		samples = runBurstICMPProbe(ctx, physIface, target, count)
	}

	netOut, _ := runCmd(ctx, "netstat", "-I", "awdl0", "-b")
	inPkts, outPkts := parseNetstatAWDLPackets(string(netOut))
	return samples, inPkts + outPkts
}

func runBurstICMPProbe(ctx context.Context, bindIface, target string, count int) []float64 {
	args := []string{}
	if bindIface != "" {
		args = append(args, "-b", bindIface)
	}
	args = append(args, "-c", strconv.Itoa(count), "-i", "0.1", "-W", "800", target)

	pCtx, cancel := context.WithTimeout(ctx, time.Duration(count)*250*time.Millisecond+2*time.Second)
	defer cancel()

	out, _ := runCmd(pCtx, "ping", args...)
	return parseAWDLPingSamples(string(out), count)
}

func parseAWDLPingSamples(out string, count int) []float64 {
	samples := make([]float64, count)
	for i := range samples {
		samples[i] = -1
	}

	maxSeq := -1
	for _, line := range strings.Split(out, "\n") {
		m := rePingSampleSeq.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		seq, err1 := strconv.Atoi(m[1])
		rtt, err2 := strconv.ParseFloat(m[2], 64)
		if err1 != nil || err2 != nil || seq < 0 || seq >= count {
			continue
		}
		samples[seq] = round2(rtt)
		if seq > maxSeq {
			maxSeq = seq
		}
	}

	// If ping exited early without transmitting all packets, parse transmitted count if present.
	if m := rePingLoss.FindStringSubmatch(out); len(m) == 4 {
		if sent, err := strconv.Atoi(m[1]); err == nil && sent > 0 && sent < count {
			samples = samples[:sent]
		}
	} else if maxSeq >= 0 && maxSeq+1 < count {
		// Keep full slice length when transmitted count is unavailable.
	}
	return samples
}

func findReachableGatewayTCPPort(ctx context.Context, physIface, gwIP string) int {
	dialer := PhysicalDialer(physIface, 450*time.Millisecond, "")
	for _, p := range []int{80, 443, 53} {
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(gwIP, strconv.Itoa(p)))
		if err == nil {
			_ = conn.Close()
			return p
		}
	}
	return 0
}

func runBurstTCPProbe(ctx context.Context, physIface, target string, port, count int) []float64 {
	samples := make([]float64, 0, count)
	dialer := PhysicalDialer(physIface, 700*time.Millisecond, "")
	addr := net.JoinHostPort(target, strconv.Itoa(port))

	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		t0 := time.Now()
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		elapsed := float64(time.Since(t0).Microseconds()) / 1000.0
		if err == nil {
			_ = conn.Close()
			samples = append(samples, round2(elapsed))
		} else {
			samples = append(samples, -1)
		}
		if i+1 < count {
			sleepMs := 100*time.Millisecond - time.Since(t0)
			if sleepMs > 0 {
				select {
				case <-ctx.Done():
					return samples
				case <-time.After(sleepMs):
				}
			}
		}
	}
	return samples
}

func countReceived(samples []float64) int {
	n := 0
	for _, v := range samples {
		if v >= 0 {
			n++
		}
	}
	return n
}

func summarizePhaseSamples(samples []float64, spikeBaselineMed float64) AWDLPhaseStats {
	st := AWDLPhaseStats{
		Sent:      len(samples),
		SamplesMs: slices.Clone(samples),
	}
	if len(samples) == 0 {
		st.LossPct = 100
		return st
	}

	var valid []float64
	for _, v := range samples {
		if v >= 0 {
			valid = append(valid, v)
		}
	}
	st.Received = len(valid)
	st.LossPct = round2(float64(st.Sent-st.Received) / float64(st.Sent) * 100.0)
	if len(valid) == 0 {
		st.SpikeCount = st.Sent
		st.SpikeRatePct = 100
		return st
	}

	minV, avgV, maxV, jitterV := calcRTTStats(valid)
	sorted := slices.Clone(valid)
	slices.Sort(sorted)

	med := percentileSorted(sorted, 50)
	p95 := percentileSorted(sorted, 95)

	st.MinMs = round2(minV)
	st.MedianMs = round2(med)
	st.AvgMs = round2(avgV)
	st.P95Ms = round2(p95)
	st.MaxMs = round2(maxV)
	st.JitterMs = round2(jitterV)

	refMed := spikeBaselineMed
	if refMed <= 0 {
		refMed = med
	}
	spikeThreshold := math.Max(refMed*2.5, refMed+15.0)
	spikes := 0
	for _, v := range samples {
		if v < 0 || v >= spikeThreshold {
			spikes++
		}
	}
	st.SpikeCount = spikes
	st.SpikeRatePct = round2(float64(spikes) / float64(st.Sent) * 100.0)
	return st
}

func evaluateAWDLImpact(
	ifaceState AWDLInterfaceState,
	wifiIface wifi.InterfaceInfo,
	socialCh int,
	target, method string,
	baseline, active AWDLPhaseStats,
) AWDLReport {
	baseMed := baseline.MedianMs
	deltaAvg := round2(active.AvgMs - baseline.AvgMs)
	deltaP95 := round2(active.P95Ms - baseline.P95Ms)
	deltaJitter := round2(active.JitterMs - baseline.JitterMs)
	deltaSpikeRate := round2(active.SpikeRatePct - baseline.SpikeRatePct)
	deltaLoss := round2(active.LossPct - baseline.LossPct)

	rep := AWDLReport{
		Timestamp:         time.Now(),
		WiFiBand:          wifiIface.Band,
		WiFiChannel:       wifiIface.Channel,
		WiFiWidth:         wifiIface.ChannelWidth,
		AWDLSocialChannel: socialCh,
		ProbeTarget:       target,
		ProbeMethod:       method,
		Interface:         ifaceState,
		Baseline:          baseline,
		Active:            active,
		DeltaAvgMs:        deltaAvg,
		DeltaP95Ms:        deltaP95,
		DeltaJitterMs:     deltaJitter,
		DeltaSpikeRatePct: deltaSpikeRate,
		DeltaLossPct:      deltaLoss,
	}

	abDegraded := ((deltaAvg >= 6.0 || deltaP95 >= 18.0 || deltaJitter >= 7.0 || deltaLoss >= 5.0) &&
		(active.SpikeRatePct >= 16.0 || active.P95Ms >= baseMed+20.0 || active.LossPct >= 5.0)) ||
		(deltaSpikeRate >= 15.0 && (active.P95Ms-baseMed) >= 15.0)

	alreadySpiking := ifaceState.Active &&
		baseMed > 0 && baseMed <= 15.0 &&
		active.SpikeRatePct >= 24.0 &&
		baseline.SpikeRatePct >= 16.0 &&
		(active.P95Ms-baseMed) >= 25.0 &&
		(active.MaxMs-baseMed) >= 35.0 &&
		(ifaceState.RealTimeMode || ifaceState.AirPlayActive || ifaceState.PacketDelta > 0 || active.SpikeRatePct >= baseline.SpikeRatePct)

	if !abDegraded && !alreadySpiking {
		rep.Status = "negligible"
		rep.ImpactLevel = "negligible"
		rep.Affected = false
		rep.RecommendedChannel = 0
		rep.Title = "隔空投送对本机 Wi-Fi 影响极小，无需调整"
		rep.Summary = fmt.Sprintf(
			"A/B 实测静默基准均值 %.1f ms（P95 %.1f ms），隔空投送活跃时均值 %.1f ms（P95 %.1f ms，抖动变化 %+.1f ms，丢包 %.1f%%），对当前无线连接稳定度几乎无影响，已忽略。",
			baseline.AvgMs, baseline.P95Ms, active.AvgMs, active.P95Ms, deltaJitter, active.LossPct,
		)
		return rep
	}

	rep.Status = "affected"
	rep.Affected = true
	rep.RecommendedChannel = socialCh

	if deltaAvg >= 12.0 || deltaP95 >= 35.0 || deltaLoss >= 8.0 || active.SpikeRatePct >= 32.0 || (deltaSpikeRate >= 20.0 && active.P95Ms >= baseMed+30.0) {
		rep.ImpactLevel = "significant"
		rep.Title = fmt.Sprintf("隔空投送切频正在明显影响本机 Wi-Fi（建议改用信道 %d）", socialCh)
	} else {
		rep.ImpactLevel = "moderate"
		rep.Title = fmt.Sprintf("检测到隔空投送切频引起 Wi-Fi 延迟波动（可考虑信道 %d）", socialCh)
	}

	curBandCh := fmt.Sprintf("%s 信道 %d", fallbackStr(wifiIface.Band, "当前"), wifiIface.Channel)
	if wifiIface.Channel == 0 {
		curBandCh = "当前信道"
	}
	rep.Summary = fmt.Sprintf(
		"本机 Wi-Fi 处于 %s，与隔空投送 (AWDL) 社交信道 %d 不同频。A/B 实测触发隔空投送扫描后，延迟均值从 %.1f ms 升至 %.1f ms，P95 从 %.1f ms 飙升至 %.1f ms，延迟尖峰占比 %.0f%%（丢包 %.1f%%）。建议结合 5GHz 信道分布将路由器调整至信道 %d，让 Wi-Fi 与隔空投送同频运行。",
		curBandCh, socialCh, baseline.AvgMs, active.AvgMs, baseline.P95Ms, active.P95Ms, active.SpikeRatePct, active.LossPct, socialCh,
	)
	return rep
}
