package netdiag

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// JitterSample represents a 1-second slice across gateway, physical ISP, and proxy/system paths.
type JitterSample struct {
	Seq       int       `json:"seq"`
	Timestamp time.Time `json:"timestamp"`
	GatewayMs float64   `json:"gatewayMs"`
	GatewayOK bool      `json:"gatewayOk"`
	PhysISPMs float64   `json:"physIspMs"`
	PhysISPOK bool      `json:"physIspOk"`
	ProxyMs   float64   `json:"proxyMs"`
	ProxyOK   bool      `json:"proxyOk"`
}

// MTRHop summarizes packet loss and RTT distribution for one traceroute hop.
type MTRHop struct {
	Hop      int     `json:"hop"`
	IP       string  `json:"ip"`
	Sent     int     `json:"sent"`
	Received int     `json:"received"`
	LossPct  float64 `json:"lossPct"`
	MinMs    float64 `json:"minMs"`
	AvgMs    float64 `json:"avgMs"`
	MaxMs    float64 `json:"maxMs"`
	JitterMs float64 `json:"jitterMs"`
	Tag      string  `json:"tag"`
}

// MTRReport is the full hop-by-hop path trace result.
type MTRReport struct {
	Timestamp   time.Time `json:"timestamp"`
	Target      string    `json:"target"`
	Interface   string    `json:"interface"`
	BypassProxy bool      `json:"bypassProxy"`
	Hops        []MTRHop  `json:"hops"`
	Summary     string    `json:"summary"`
}

var (
	reTraceHopPrefix = regexp.MustCompile(`^\s*(\d+)\s+(.*)$`)
	reTraceRTT       = regexp.MustCompile(`([\d.]+)\s+ms`)
	reTraceIP        = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})\b`)
)

// StreamJitterMonitor emits 1Hz RTT samples concurrently across gateway, physical ISP, and system/proxy paths.
func StreamJitterMonitor(ctx context.Context, proxyState ProxyState, durationSec int, onSample func(JitterSample)) error {
	if durationSec < 5 {
		durationSec = 30
	}
	if durationSec > 120 {
		durationSec = 120
	}

	physIface := proxyState.Routing.PhysicalInterface
	if physIface == "" {
		physIface = "en0"
	}
	gwIP := proxyState.Routing.PhysicalGateway
	proxyClient := ProxyAwareHTTPClient(proxyState, 1500*time.Millisecond)
	defer closeHTTPClient(proxyClient)
	physClient := PhysicalHTTPClient(physIface, 1500*time.Millisecond, "223.5.5.5")
	defer closeHTTPClient(physClient)

	// Detect whether gateway responds to ICMP; if not, sample via TCP:80/443/53 directly
	gwPort := 0
	if gwIP != "" {
		gProbe := runPing(ctx, physIface, gwIP, "gw", 1)
		if !gProbe.Success {
			d := PhysicalDialer(physIface, 600*time.Millisecond, "")
			for _, p := range []int{80, 443, 53} {
				if conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(gwIP, strconv.Itoa(p))); err == nil {
					_ = conn.Close()
					gwPort = p
					break
				}
			}
		}
	}

	proxyProbeURL := "https://www.gstatic.com/generate_204"
	if proxyState.Mode == ProxyModeNone || proxyState.Mode == ProxyModeEnvOnly {
		proxyProbeURL = "http://connect.rom.miui.com/generate_204"
	}

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for seq := 1; seq <= durationSec; seq++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		sample := sampleOnce(ctx, seq, physIface, gwIP, gwPort, proxyProbeURL, proxyClient, physClient)
		if onSample != nil {
			onSample(sample)
		}

		if seq == durationSec {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
	return nil
}

func sampleOnce(
	ctx context.Context,
	seq int,
	physIface, gwIP string,
	gwPort int,
	proxyURL string,
	proxyClient, physClient *http.Client,
) JitterSample {
	s := JitterSample{
		Seq:       seq,
		Timestamp: time.Now(),
	}

	var wg sync.WaitGroup

	// 1. Gateway RTT
	if gwIP != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if gwPort > 0 {
				d := PhysicalDialer(physIface, 900*time.Millisecond, "")
				t0 := time.Now()
				if conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(gwIP, strconv.Itoa(gwPort))); err == nil {
					_ = conn.Close()
					s.GatewayOK = true
					s.GatewayMs = round2(float64(time.Since(t0).Microseconds()) / 1000.0)
				}
			} else {
				st := runPing(ctx, physIface, gwIP, "gw", 1)
				s.GatewayOK = st.Success
				s.GatewayMs = round2(st.AvgMs)
			}
		}()
	}

	// 2. Physical ISP Direct RTT
	wg.Add(1)
	go func() {
		defer wg.Done()
		st := runPing(ctx, physIface, "223.5.5.5", "isp", 1)
		if st.Success {
			s.PhysISPOK = true
			s.PhysISPMs = round2(st.AvgMs)
			return
		}
		res := probeSingleHTTP(ctx, physClient, "direct", "http://connect.rom.miui.com/generate_204", "physical_direct", "domestic")
		if res.Success {
			s.PhysISPOK = true
			s.PhysISPMs = round2(res.TotalMs)
		}
	}()

	// 3. Proxy / System path RTT
	wg.Add(1)
	go func() {
		defer wg.Done()
		res := probeSingleHTTP(ctx, proxyClient, "proxy", proxyURL, "system_proxy", "global")
		if res.Success {
			s.ProxyOK = true
			s.ProxyMs = round2(res.TotalMs)
		}
	}()

	wg.Wait()
	return s
}

// RunMTRTrace executes multi-process parallel TTL traceroutes (`-f <ttl> -m <ttl>`)
// without requiring root privileges, optionally bypassing utun via `-i <physIface>`.
func RunMTRTrace(ctx context.Context, proxyState ProxyState, target string, bypassProxy bool) MTRReport {
	if strings.TrimSpace(target) == "" {
		target = "223.5.5.5"
	}
	physIface := proxyState.Routing.PhysicalInterface
	if physIface == "" {
		physIface = "en0"
	}
	usedIface := proxyState.Routing.DefaultInterface
	baseArgs := []string{"-n", "-q", "3", "-w", "1"}
	if bypassProxy && physIface != "" {
		baseArgs = append(baseArgs, "-i", physIface)
		usedIface = physIface
	}

	const maxHops = 15
	tCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	perTTL := make([][]MTRHop, maxHops)
	var wg sync.WaitGroup
	for ttl := 1; ttl <= maxHops; ttl++ {
		wg.Add(1)
		go func(idx, hopTTL int) {
			defer wg.Done()
			args := make([]string, 0, len(baseArgs)+5)
			args = append(args, baseArgs...)
			args = append(args, "-f", strconv.Itoa(hopTTL), "-m", strconv.Itoa(hopTTL), target)
			outBytes, _ := runCmd(tCtx, "/usr/sbin/traceroute", args...)
			perTTL[idx] = parseTracerouteOutput(string(outBytes), proxyState.Routing.PhysicalGateway)
		}(ttl-1, ttl)
	}
	wg.Wait()

	hops := make([]MTRHop, 0, maxHops)
	reachedTarget := false
	lastRespondIdx := -1
	for i := 0; i < maxHops; i++ {
		ttl := i + 1
		var hop MTRHop
		if len(perTTL[i]) > 0 {
			hop = perTTL[i][0]
			hop.Hop = ttl
		} else {
			hop = MTRHop{
				Hop:     ttl,
				IP:      "*",
				Sent:    3,
				LossPct: 100,
				Tag:     "节点禁回显 / 超时",
			}
		}
		hops = append(hops, hop)
		if hop.Received > 0 && hop.IP != "*" {
			lastRespondIdx = len(hops) - 1
		}
		if hop.IP == target && hop.Received > 0 {
			reachedTarget = true
			break
		}
	}

	if !reachedTarget && lastRespondIdx >= 0 {
		// Trim trailing unreachable `*` hops (keep at most 1 trailing `*` indicator).
		end := lastRespondIdx + 2
		if end < len(hops) {
			hops = hops[:end]
		}
	}

	summary := summarizeMTRHops(hops, target)
	return MTRReport{
		Timestamp:   time.Now(),
		Target:      target,
		Interface:   usedIface,
		BypassProxy: bypassProxy,
		Hops:        hops,
		Summary:     summary,
	}
}

func parseTracerouteOutput(out, gatewayIP string) []MTRHop {
	var hops []MTRHop
	var current *MTRHop

	flush := func() {
		if current == nil {
			return
		}
		if current.Received > 0 {
			// Cap Sent at max(3, Received + stars), approximate cleanly
			if current.Sent < current.Received {
				current.Sent = current.Received
			}
			current.LossPct = round2(float64(current.Sent-current.Received) / float64(current.Sent) * 100.0)
		} else {
			current.Sent = max(current.Sent, 3)
			current.LossPct = 100
		}
		hops = append(hops, *current)
		current = nil
	}

	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "traceroute to ") {
			continue
		}
		if m := reTraceHopPrefix.FindStringSubmatch(line); len(m) == 3 {
			flush()
			hopNum, _ := strconv.Atoi(m[1])
			body := m[2]
			ip := ""
			if mIP := reTraceIP.FindStringSubmatch(body); len(mIP) == 2 {
				ip = mIP[1]
			}
			rtts := extractRTTValues(body)
			stars := countStars(body)
			sent := len(rtts) + stars
			if sent == 0 {
				sent = 3
			}
			minV, avgV, maxV, jitter := calcRTTStats(rtts)
			current = &MTRHop{
				Hop:      hopNum,
				IP:       fallbackStr(ip, "*"),
				Sent:     sent,
				Received: len(rtts),
				MinMs:    round2(minV),
				AvgMs:    round2(avgV),
				MaxMs:    round2(maxV),
				JitterMs: round2(jitter),
				Tag:      classifyHopTag(hopNum, ip, gatewayIP),
			}
		} else if current != nil {
			// Continuation line when ECMP / secondary probe IP appears on next line
			if current.IP == "*" {
				if mIP := reTraceIP.FindStringSubmatch(trimmed); len(mIP) == 2 {
					current.IP = mIP[1]
					current.Tag = classifyHopTag(current.Hop, current.IP, gatewayIP)
				}
			}
			moreRTTs := extractRTTValues(trimmed)
			moreStars := countStars(trimmed)
			if len(moreRTTs) > 0 || moreStars > 0 {
				// Recompute with combined RTTs if possible; keep simple running average
				prevRecv := current.Received
				current.Received += len(moreRTTs)
				current.Sent += len(moreRTTs) + moreStars
				if len(moreRTTs) > 0 {
					mn, av, mx, jt := calcRTTStats(moreRTTs)
					if prevRecv == 0 {
						current.MinMs = round2(mn)
						current.AvgMs = round2(av)
						current.MaxMs = round2(mx)
						current.JitterMs = round2(jt)
					} else {
						current.MinMs = round2(minFloat(current.MinMs, mn))
						current.MaxMs = round2(maxFloat(current.MaxMs, mx))
						current.AvgMs = round2((current.AvgMs*float64(prevRecv) + av*float64(len(moreRTTs))) / float64(current.Received))
					}
				}
			}
		}
	}
	flush()
	return hops
}

func extractRTTValues(s string) []float64 {
	matches := reTraceRTT.FindAllStringSubmatch(s, -1)
	out := make([]float64, 0, len(matches))
	for _, m := range matches {
		if len(m) == 2 {
			if v, err := strconv.ParseFloat(m[1], 64); err == nil {
				out = append(out, v)
			}
		}
	}
	return out
}

func countStars(s string) int {
	n := 0
	for _, f := range strings.Fields(s) {
		if f == "*" {
			n++
		}
	}
	return n
}

func classifyHopTag(hopNum int, ipStr, gatewayIP string) string {
	if ipStr == "" || ipStr == "*" {
		return "节点禁回显 / 超时"
	}
	if gatewayIP != "" && ipStr == gatewayIP {
		return "本地路由器网关"
	}
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return "公网节点"
	}
	if ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127 {
		return "运营商 CGNAT 内网"
	}
	if ip.IsPrivate() {
		if hopNum <= 2 {
			return "光猫 / 上级内网网关"
		}
		return "运营商内部路由"
	}
	if IsFakeIP(ipStr) {
		return "Fake-IP / 本地 TUN"
	}
	return "公网骨干节点"
}

func summarizeMTRHops(hops []MTRHop, target string) string {
	if len(hops) == 0 {
		return fmt.Sprintf("未能追踪到目标 %s 的路由跳数。", target)
	}
	reached := false
	for _, h := range hops {
		if h.IP == target && h.Received > 0 {
			reached = true
		}
	}
	for _, h := range hops {
		if h.Hop == 1 && h.LossPct > 20 {
			return fmt.Sprintf("第 1 跳（%s）即出现 %.0f%% 丢包，瓶颈位于本机到路由器之间（Wi-Fi 干扰或信号弱）。", h.IP, h.LossPct)
		}
		if h.Received > 0 && h.AvgMs > 120 && h.Hop <= 3 {
			return fmt.Sprintf("第 %d 跳（%s · %s）平均延迟飙升至 %.1f ms，运营商接入段拥塞。", h.Hop, h.IP, h.Tag, h.AvgMs)
		}
	}
	last := hops[len(hops)-1]
	if reached {
		return fmt.Sprintf("共经过 %d 跳成功到达 %s（终点平均延迟 %.1f ms）。", len(hops), target, last.AvgMs)
	}
	return fmt.Sprintf("已完成 %d 跳追踪（中间部分节点禁用了 ICMP TTL 超时回显属正常现象）。", len(hops))
}

func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}
