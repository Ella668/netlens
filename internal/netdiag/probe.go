package netdiag

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ProgressFunc receives live status updates during diagnostic runs.
type ProgressFunc func(step string, percent int, detail string)

var (
	rePingLoss = regexp.MustCompile(`(\d+)\s+packets transmitted,\s+(\d+)\s+(?:packets\s+)?received,\s+([\d.]+)%\s+packet loss`)
	rePingRTT  = regexp.MustCompile(`(?:round-trip|rtt)\s+min/avg/max/(?:stddev|mdev)\s*=\s*([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)\s*ms`)
	rePingTTL  = regexp.MustCompile(`\bttl=(\d+)`)
)

// RunDiagnostics executes the complete proxy-aware network diagnostic suite.
func RunDiagnostics(ctx context.Context, proxyState ProxyState, onProgress ProgressFunc) DiagReport {
	reportProgress := func(step string, pct int, detail string) {
		if onProgress != nil {
			onProgress(step, pct, detail)
		}
	}

	physIface := proxyState.Routing.PhysicalInterface
	if physIface == "" {
		physIface = "en0"
	}
	gwIP := proxyState.Routing.PhysicalGateway
	directDNS := "223.5.5.5"
	if len(proxyState.Routing.DHCPDNS) > 0 && !IsFakeIP(proxyState.Routing.DHCPDNS[0]) {
		// Use AliDNS if DHCP DNS is just router IP (which could be slow), or fallback cleanly
		directDNS = "223.5.5.5"
	}

	reportProgress("probes", 32, fmt.Sprintf("正在并发执行 %s 物理直连、网关延迟、双路径 HTTP 与 DNS 测速…", physIface))

	var (
		gwPing      PingStats
		physPing    PingStats
		defPing     *PingStats
		httpProbes  []HTTPProbeResult
		sysDNSCheck DNSResult
		dnsBench    []DNSResult
	)

	var wg sync.WaitGroup
	wg.Add(5)
	go func() {
		defer wg.Done()
		gwPing = probeGateway(ctx, physIface, gwIP)
	}()
	go func() {
		defer wg.Done()
		physPing = runPing(ctx, physIface, "223.5.5.5", "物理宽带直连 (AliDNS 223.5.5.5)", 4)
	}()
	go func() {
		defer wg.Done()
		httpProbes = runDualPathHTTPProbes(ctx, physIface, directDNS, proxyState)
	}()
	go func() {
		defer wg.Done()
		sysDNSCheck = checkSystemDNS(ctx)
	}()
	go func() {
		defer wg.Done()
		dnsBench = BenchmarkDNS(ctx, physIface, proxyState.Routing.DHCPDNS)
	}()

	if proxyState.TUNActive || proxyState.Mode == ProxyModeVPN {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dp := runPing(ctx, "", "223.5.5.5", "默认路由路径 (经 TUN/VPN)", 2)
			defPing = &dp
		}()
	}

	wg.Wait()

	if defPing != nil && defPing.Success && physPing.Success && defPing.TTL >= 240 && defPing.AvgMs < 2.5 && physPing.AvgMs > 8.0 {
		proxyState.FakeICMPDetected = true
		defPing.Note = fmt.Sprintf("检测到 Fake-ICMP：默认路由 %.2f ms (TTL=%d) 为本地 TUN 虚拟网卡伪造应答，真实物理宽带 RTT 为 %.1f ms",
			defPing.AvgMs, defPing.TTL, physPing.AvgMs)
	}
	if sysDNSCheck.IsFakeIP {
		proxyState.FakeIPDetected = true
	}

	reportProgress("probes_done", 85, "网络链路并发探测完成")

	return DiagReport{
		Timestamp:      time.Now(),
		Proxy:          proxyState,
		GatewayPing:    gwPing,
		PhysISPPing:    physPing,
		DefaultISPPing: defPing,
		HTTPProbes:     httpProbes,
		DNSBenchmarks:  dnsBench,
		SystemDNSCheck: sysDNSCheck,
	}
}

func probeGateway(ctx context.Context, physIface, gwIP string) PingStats {
	if gwIP == "" {
		return PingStats{
			Target:  "未知",
			Label:   "路由器网关",
			Method:  "ICMP",
			Success: false,
			Note:    "未检测到物理接口默认网关，可能尚未分配 DHCP 地址",
		}
	}

	icmp := runPing(ctx, physIface, gwIP, fmt.Sprintf("路由器网关 (%s)", gwIP), 4)
	if icmp.Success {
		return icmp
	}

	// Many ISP ONTs/routers block ICMP echo; probe candidate TCP ports concurrently first.
	dialer := PhysicalDialer(physIface, 450*time.Millisecond, "")
	ports := []int{80, 443, 53}
	portCh := make(chan int, len(ports))
	var pwg sync.WaitGroup
	for _, p := range ports {
		pwg.Add(1)
		go func(port int) {
			defer pwg.Done()
			conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(gwIP, strconv.Itoa(port)))
			if err == nil {
				_ = conn.Close()
				portCh <- port
			}
		}(p)
	}
	pwg.Wait()
	close(portCh)

	openPort := 0
	for p := range portCh {
		openPort = p
		break
	}
	if openPort > 0 {
		addr := net.JoinHostPort(gwIP, strconv.Itoa(openPort))
		var rtts []float64
		for i := 0; i < 3; i++ {
			start := time.Now()
			conn, err := dialer.DialContext(ctx, "tcp", addr)
			elapsed := float64(time.Since(start).Microseconds()) / 1000.0
			if err == nil {
				_ = conn.Close()
				rtts = append(rtts, elapsed)
			}
			select {
			case <-ctx.Done():
				break
			case <-time.After(20 * time.Millisecond):
			}
		}
		if len(rtts) > 0 {
			minV, avgV, maxV, jitter := calcRTTStats(rtts)
			return PingStats{
				Target:   gwIP,
				Label:    fmt.Sprintf("路由器网关 (%s)", gwIP),
				Method:   fmt.Sprintf("TCP:%d", openPort),
				Sent:     3,
				Received: len(rtts),
				LossPct:  float64(3-len(rtts)) / 3.0 * 100.0,
				MinMs:    round2(minV),
				AvgMs:    round2(avgV),
				MaxMs:    round2(maxV),
				JitterMs: round2(jitter),
				Success:  true,
				Note:     fmt.Sprintf("网关禁用了 ICMP Ping，已自动改用物理接口 TCP:%d 握手测得局域网真实延迟", openPort),
			}
		}
	}

	icmp.Note = "网关 ICMP 与常见管理端口均无响应（可能启用了完全禁 Ping 防火墙，但网络仍可转发流量）"
	return icmp
}

func runPing(ctx context.Context, bindIface, target, label string, count int) PingStats {
	args := []string{}
	if bindIface != "" {
		args = append(args, "-b", bindIface)
	}
	args = append(args, "-c", strconv.Itoa(count), "-i", "0.1", "-W", "800", target)

	pCtx, cancel := context.WithTimeout(ctx, time.Duration(count)*900*time.Millisecond+1200*time.Millisecond)
	defer cancel()

	out, _ := runCmd(pCtx, "ping", args...)
	stats := parsePingOutput(string(out), target, label, count)
	return stats
}

func parsePingOutput(out, target, label string, defaultSent int) PingStats {
	st := PingStats{
		Target: target,
		Label:  label,
		Method: "ICMP",
		Sent:   defaultSent,
	}

	if m := rePingLoss.FindStringSubmatch(out); len(m) == 4 {
		st.Sent, _ = strconv.Atoi(m[1])
		st.Received, _ = strconv.Atoi(m[2])
		st.LossPct, _ = strconv.ParseFloat(m[3], 64)
	} else if st.Received == 0 {
		st.LossPct = 100
	}

	if m := rePingRTT.FindStringSubmatch(out); len(m) == 5 {
		st.MinMs, _ = strconv.ParseFloat(m[1], 64)
		st.AvgMs, _ = strconv.ParseFloat(m[2], 64)
		st.MaxMs, _ = strconv.ParseFloat(m[3], 64)
		st.JitterMs, _ = strconv.ParseFloat(m[4], 64)
	}

	if m := rePingTTL.FindStringSubmatch(out); len(m) == 2 {
		st.TTL, _ = strconv.Atoi(m[1])
	}

	st.Success = st.Received > 0
	return st
}

func runDualPathHTTPProbes(ctx context.Context, physIface, directDNS string, proxyState ProxyState) []HTTPProbeResult {
	type targetSpec struct {
		name     string
		url      string
		path     string
		category string
	}

	specs := []targetSpec{
		// Physical direct path (bypassing TUN & system proxy)
		{name: "国内直连 204 (物理直出)", url: "http://connect.rom.miui.com/generate_204", path: "physical_direct", category: "domestic"},
		{name: "百度 HTTPS (物理直出)", url: "https://www.baidu.com", path: "physical_direct", category: "domestic"},
		// System / Proxy path (following user's proxy & TUN rules)
		{name: "百度 HTTPS (系统/代理路径)", url: "https://www.baidu.com", path: "system_proxy", category: "domestic"},
		{name: "Google 204 (系统/代理路径)", url: "https://www.gstatic.com/generate_204", path: "system_proxy", category: "global"},
		{name: "Cloudflare 204 (系统/代理路径)", url: "https://cp.cloudflare.com/generate_204", path: "system_proxy", category: "global"},
		{name: "GitHub (系统/代理路径)", url: "https://github.com", path: "system_proxy", category: "global"},
	}

	physClient := PhysicalHTTPClient(physIface, 3500*time.Millisecond, directDNS)
	defer closeHTTPClient(physClient)
	proxyClient := ProxyAwareHTTPClient(proxyState, 4000*time.Millisecond)
	defer closeHTTPClient(proxyClient)

	results := make([]HTTPProbeResult, len(specs))
	var wg sync.WaitGroup
	for i, sp := range specs {
		wg.Add(1)
		go func(idx int, spec targetSpec) {
			defer wg.Done()
			client := physClient
			if spec.path == "system_proxy" {
				client = proxyClient
			}
			results[idx] = probeSingleHTTP(ctx, client, spec.name, spec.url, spec.path, spec.category)
		}(i, sp)
	}
	wg.Wait()
	return results
}

func probeSingleHTTP(ctx context.Context, client *http.Client, name, targetURL, path, category string) HTTPProbeResult {
	res := HTTPProbeResult{
		Name:     name,
		URL:      targetURL,
		Path:     path,
		Category: category,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("User-Agent", "NetLens/1.0")

	var (
		startAll               = time.Now()
		dnsStart, tcpStart     time.Time
		tlsStart, firstByteAt  time.Time
		dnsMs, tcpMs, tlsMs    float64
		remoteIP               string
	)

	trace := &httptrace.ClientTrace{
		DNSStart: func(_ httptrace.DNSStartInfo) {
			dnsStart = time.Now()
		},
		DNSDone: func(info httptrace.DNSDoneInfo) {
			if !dnsStart.IsZero() {
				dnsMs = float64(time.Since(dnsStart).Microseconds()) / 1000.0
			}
			if len(info.Addrs) > 0 {
				remoteIP = info.Addrs[0].IP.String()
			}
		},
		ConnectStart: func(_, _ string) {
			tcpStart = time.Now()
		},
		ConnectDone: func(_, addr string, err error) {
			if !tcpStart.IsZero() {
				tcpMs = float64(time.Since(tcpStart).Microseconds()) / 1000.0
			}
			if err == nil && remoteIP == "" {
				host, _, splitErr := net.SplitHostPort(addr)
				if splitErr == nil {
					remoteIP = host
				}
			}
		},
		TLSHandshakeStart: func() {
			tlsStart = time.Now()
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, _ error) {
			if !tlsStart.IsZero() {
				tlsMs = float64(time.Since(tlsStart).Microseconds()) / 1000.0
			}
		},
		GotFirstResponseByte: func() {
			firstByteAt = time.Now()
		},
	}

	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	resp, err := client.Do(req)
	totalMs := float64(time.Since(startAll).Microseconds()) / 1000.0
	res.DNSMs = round2(dnsMs)
	res.TCPMs = round2(tcpMs)
	res.TLSMs = round2(tlsMs)
	res.TotalMs = round2(totalMs)
	res.RemoteIP = remoteIP
	if !firstByteAt.IsZero() {
		res.TTFBMs = round2(float64(firstByteAt.Sub(startAll).Microseconds()) / 1000.0)
	} else {
		res.TTFBMs = res.TotalMs
	}

	if err != nil {
		res.Error = simplifyNetErr(err)
		return res
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, 4096)
	res.StatusCode = resp.StatusCode
	res.Success = resp.StatusCode >= 200 && resp.StatusCode < 400
	if !res.Success {
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	return res
}

func checkSystemDNS(ctx context.Context) DNSResult {
	r := DNSResult{
		Name:   "系统当前 DNS",
		Server: "OS Resolver",
		Source: "system",
	}
	dCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	gCtx, gCancel := context.WithTimeout(dCtx, 750*time.Millisecond)
	start := time.Now()
	ips, err := net.DefaultResolver.LookupIP(gCtx, "ip4", "www.google.com")
	gCancel()
	elapsed := float64(time.Since(start).Microseconds()) / 1000.0
	r.LatencyMs = round2(elapsed)
	if err != nil || len(ips) == 0 {
		// Try baidu.com fallback
		bCtx, bCancel := context.WithTimeout(dCtx, 1500*time.Millisecond)
		start = time.Now()
		ips, err = net.DefaultResolver.LookupIP(bCtx, "ip4", "www.baidu.com")
		bCancel()
		r.LatencyMs = round2(float64(time.Since(start).Microseconds()) / 1000.0)
		if err != nil || len(ips) == 0 {
			if err != nil {
				r.Error = simplifyNetErr(err)
			} else {
				r.Error = "未返回 IPv4 记录"
			}
			return r
		}
	}
	r.Success = true
	r.ResolvedIP = ips[0].String()
	r.IsFakeIP = IsFakeIP(r.ResolvedIP)
	return r
}

// BenchmarkDNS tests DHCP DNS and public DNS resolvers directly via IP_BOUND_IF UDP/53.
func BenchmarkDNS(ctx context.Context, physIface string, dhcpDNS []string) []DNSResult {
	if physIface == "" {
		physIface = "en0"
	}
	type dnsSpec struct {
		name   string
		server string
		source string
	}
	var specs []dnsSpec
	seen := make(map[string]bool)
	for i, d := range dhcpDNS {
		if net.ParseIP(d) != nil && !seen[d] {
			seen[d] = true
			label := "路由器 DHCP DNS"
			if i > 0 {
				label = fmt.Sprintf("路由器 DHCP DNS #%d", i+1)
			}
			specs = append(specs, dnsSpec{name: label, server: d, source: "dhcp"})
		}
	}

	publics := []dnsSpec{
		{name: "阿里 AliDNS", server: "223.5.5.5", source: "public_cn"},
		{name: "腾讯 DNSPod", server: "119.29.29.29", source: "public_cn"},
		{name: "114 DNS", server: "114.114.114.114", source: "public_cn"},
		{name: "Cloudflare DNS", server: "1.1.1.1", source: "public_global"},
		{name: "Google DNS", server: "8.8.8.8", source: "public_global"},
	}
	for _, p := range publics {
		if !seen[p.server] {
			seen[p.server] = true
			specs = append(specs, p)
		}
	}

	results := make([]DNSResult, len(specs))
	var wg sync.WaitGroup
	for i, sp := range specs {
		wg.Add(1)
		go func(idx int, s dnsSpec) {
			defer wg.Done()
			results[idx] = probeSingleDNSUDP(ctx, physIface, s.name, s.server, s.source, "www.baidu.com")
		}(i, sp)
	}
	wg.Wait()

	slices.SortFunc(results, func(a, b DNSResult) int {
		if a.Success != b.Success {
			if a.Success {
				return -1
			}
			return 1
		}
		if a.LatencyMs < b.LatencyMs {
			return -1
		}
		if a.LatencyMs > b.LatencyMs {
			return 1
		}
		return 0
	})
	return results
}

func probeSingleDNSUDP(ctx context.Context, physIface, name, server, source, domain string) DNSResult {
	res := DNSResult{
		Name:   name,
		Server: server,
		Source: source,
	}

	dialer := PhysicalDialer(physIface, 1200*time.Millisecond, "")
	dCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()

	conn, err := dialer.DialContext(dCtx, "udp4", net.JoinHostPort(server, "53"))
	if err != nil {
		res.Error = simplifyNetErr(err)
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(1200 * time.Millisecond))

	txID := uint16(0x4E4C)
	pkt := buildDNSQueryPacket(txID, domain)

	start := time.Now()
	if _, err := conn.Write(pkt); err != nil {
		res.Error = simplifyNetErr(err)
		return res
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	elapsed := float64(time.Since(start).Microseconds()) / 1000.0
	res.LatencyMs = round2(elapsed)
	if err != nil {
		res.Error = simplifyNetErr(err)
		return res
	}

	ipStr, parseErr := parseDNSAResponse(buf[:n], txID)
	if parseErr != nil {
		res.Error = parseErr.Error()
		return res
	}
	res.Success = true
	res.ResolvedIP = ipStr
	res.IsFakeIP = IsFakeIP(ipStr)
	return res
}

// buildDNSQueryPacket constructs a minimal RFC 1035 Type-A UDP DNS query.
func buildDNSQueryPacket(txID uint16, domain string) []byte {
	var pkt []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // Standard query with RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	pkt = append(pkt, hdr...)

	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			continue
		}
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, []byte(label)...)
	}
	pkt = append(pkt, 0) // root terminator

	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[0:2], 1) // QTYPE = A
	binary.BigEndian.PutUint16(tail[2:4], 1) // QCLASS = IN
	pkt = append(pkt, tail...)
	return pkt
}

// parseDNSAResponse extracts the first IPv4 A record from a raw RFC 1035 response.
func parseDNSAResponse(pkt []byte, expectedTxID uint16) (string, error) {
	if len(pkt) < 12 {
		return "", fmt.Errorf("DNS 响应包过短")
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != expectedTxID {
		return "", fmt.Errorf("DNS 事务 ID 不匹配")
	}
	rcode := pkt[3] & 0x0F
	if rcode != 0 {
		return "", fmt.Errorf("DNS 返回错误码 %d", rcode)
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))

	offset := 12
	for i := 0; i < qdCount; i++ {
		next, err := skipDNSName(pkt, offset)
		if err != nil || next+4 > len(pkt) {
			return "", fmt.Errorf("DNS 问题段解析失败")
		}
		offset = next + 4
	}

	for i := 0; i < anCount; i++ {
		next, err := skipDNSName(pkt, offset)
		if err != nil || next+10 > len(pkt) {
			return "", fmt.Errorf("DNS 应答段解析失败")
		}
		rtype := binary.BigEndian.Uint16(pkt[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdlen > len(pkt) {
			return "", fmt.Errorf("DNS RDATA 越界")
		}
		if rtype == 1 && rdlen == 4 {
			ip := net.IPv4(pkt[rdataStart], pkt[rdataStart+1], pkt[rdataStart+2], pkt[rdataStart+3])
			return ip.String(), nil
		}
		offset = rdataStart + rdlen
	}
	return "", fmt.Errorf("未返回 IPv4 A 记录")
}

func skipDNSName(pkt []byte, offset int) (int, error) {
	for offset < len(pkt) {
		l := int(pkt[offset])
		if l == 0 {
			return offset + 1, nil
		}
		if l&0xC0 == 0xC0 {
			if offset+2 > len(pkt) {
				return 0, fmt.Errorf("压缩指针越界")
			}
			return offset + 2, nil
		}
		offset += 1 + l
	}
	return 0, fmt.Errorf("域名未正常结束")
}

func calcRTTStats(rtts []float64) (minV, avgV, maxV, stddev float64) {
	if len(rtts) == 0 {
		return
	}
	minV, maxV = rtts[0], rtts[0]
	sum := 0.0
	for _, v := range rtts {
		if v < minV {
			minV = v
		}
		if v > maxV {
			maxV = v
		}
		sum += v
	}
	avgV = sum / float64(len(rtts))
	var sq float64
	for _, v := range rtts {
		d := v - avgV
		sq += d * d
	}
	stddev = math.Sqrt(sq / float64(len(rtts)))
	return
}

func simplifyNetErr(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "i/o timeout") || strings.Contains(s, "DeadlineExceeded"):
		return "连接超时"
	case strings.Contains(s, "connection refused"):
		return "连接被拒绝"
	case strings.Contains(s, "no such host"):
		return "域名无法解析"
	case strings.Contains(s, "network is unreachable"):
		return "网络不可达"
	default:
		if len(s) > 90 {
			return s[:90] + "…"
		}
		return s
	}
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
