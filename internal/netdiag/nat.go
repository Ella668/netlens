package netdiag

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// NATHopInfo describes one early traceroute hop (TTL 1..4) along the physical interface.
type NATHopInfo struct {
	Hop   int     `json:"hop"`
	IP    string  `json:"ip"`
	RTTMs float64 `json:"rttMs"`
	Scope string  `json:"scope"` // "private" | "cgnat" | "public" | "timeout"
	Note  string  `json:"note"`
}

// NATReport summarizes NAT mapping behavior, Double NAT, and Carrier-Grade NAT detection.
type NATReport struct {
	Timestamp       time.Time    `json:"timestamp"`
	Interface       string       `json:"interface"`
	LocalIP         string       `json:"localIp"`
	GatewayIP       string       `json:"gatewayIp"`
	PublicIP        string       `json:"publicIp"`
	PublicPort      int          `json:"publicPort"`
	AlternateIP     string       `json:"alternateIp"`
	AlternatePort   int          `json:"alternatePort"`
	NATType         string       `json:"natType"`      // "open_internet" | "cone_nat" | "symmetric_nat" | "udp_blocked" | "unknown"
	NATTypeLabel    string       `json:"natTypeLabel"`
	NATGrade        string       `json:"natGrade"`     // "good" | "moderate" | "strict" | "blocked"
	DoubleNAT       bool         `json:"doubleNat"`
	CGNATDetected   bool         `json:"cgnatDetected"`
	MappingBehavior string       `json:"mappingBehavior"`
	Hops            []NATHopInfo `json:"hops"`
	Summary         string       `json:"summary"`
	Recommendations []string     `json:"recommendations"`
}

type stunMappingResult struct {
	server string
	srvIP  string
	pubIP  string
	port   int
}

// RunNATTest probes STUN endpoint mapping from a single physical-bound UDP socket and inspects early hops for Double NAT / CGNAT.
func RunNATTest(ctx context.Context, proxyState ProxyState) NATReport {
	physIface := proxyState.Routing.PhysicalInterface
	if physIface == "" {
		physIface = "en0"
	}
	localIP := proxyState.Routing.PhysicalIP
	gwIP := proxyState.Routing.PhysicalGateway

	var (
		hops      []NATHopInfo
		mappings  []stunMappingResult
		wg        sync.WaitGroup
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		hops = probeEarlyPhysicalHops(ctx, physIface, gwIP)
	}()
	go func() {
		defer wg.Done()
		mappings = probeMultiSTUNFromSingleSocket(ctx, physIface)
	}()
	wg.Wait()

	return evaluateNATReport(physIface, localIP, gwIP, hops, mappings)
}

func probeEarlyPhysicalHops(ctx context.Context, physIface, gwIP string) []NATHopInfo {
	const maxTTL = 4
	tCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()

	perTTL := make([]NATHopInfo, maxTTL)
	var wg sync.WaitGroup
	for ttl := 1; ttl <= maxTTL; ttl++ {
		wg.Add(1)
		go func(idx, hopTTL int) {
			defer wg.Done()
			args := []string{"-n", "-q", "1", "-w", "1", "-f", strconv.Itoa(hopTTL), "-m", strconv.Itoa(hopTTL)}
			if physIface != "" {
				args = append(args, "-i", physIface)
			}
			args = append(args, "223.5.5.5")
			out, _ := runCmd(tCtx, "/usr/sbin/traceroute", args...)
			parsed := parseTracerouteOutput(string(out), gwIP)
			if len(parsed) > 0 && parsed[0].IP != "*" && parsed[0].Received > 0 {
				ip := parsed[0].IP
				scope := classifyIPv4Scope(ip)
				note := describeHopScope(hopTTL, ip, scope, gwIP)
				perTTL[idx] = NATHopInfo{
					Hop:   hopTTL,
					IP:    ip,
					RTTMs: parsed[0].AvgMs,
					Scope: scope,
					Note:  note,
				}
				return
			}
			perTTL[idx] = NATHopInfo{
				Hop:   hopTTL,
				IP:    "*",
				Scope: "timeout",
				Note:  "无响应 / 禁回显",
			}
		}(ttl-1, ttl)
	}
	wg.Wait()
	return perTTL
}

func describeHopScope(ttl int, ip, scope, gwIP string) string {
	switch scope {
	case "private":
		if ip == gwIP || ttl == 1 {
			return "本地路由器网关 (私网)"
		}
		return "上级光猫/路由 (私网 NAT)"
	case "cgnat":
		return "运营商级大内网 (CGNAT 100.64/10)"
	case "public":
		return "公网运营商节点"
	default:
		return "节点"
	}
}

func classifyIPv4Scope(ipStr string) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip == nil {
		return "timeout"
	}
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLoopback() {
		return "private"
	}
	// RFC 6598 Shared Address Space (Carrier-Grade NAT): 100.64.0.0/10
	if ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127 {
		return "cgnat"
	}
	return "public"
}

func probeMultiSTUNFromSingleSocket(ctx context.Context, physIface string) []stunMappingResult {
	lc := PhysicalListenConfig(physIface)
	pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	conn, err := lc.ListenPacket(pCtx, "udp4", ":0")
	if err != nil {
		return nil
	}
	defer conn.Close()

	dialer := PhysicalDialer(physIface, 1400*time.Millisecond, "223.5.5.5")
	candidates := []string{
		"stun.miwifi.com:3478",
		"stun.chat.bilibili.com:3478",
		"stun.cloudflare.com:3478",
		"stun.l.google.com:19302",
		"stun1.l.google.com:19302",
	}

	var results []stunMappingResult
	seenServerIP := make(map[string]bool)

	for _, srv := range candidates {
		if len(results) >= 2 || pCtx.Err() != nil {
			break
		}
		host, portStr, err := net.SplitHostPort(srv)
		if err != nil {
			continue
		}
		portNum, err := strconv.Atoi(portStr)
		if err != nil || portNum <= 0 {
			continue
		}

		resCtx, resCancel := context.WithTimeout(pCtx, 1200*time.Millisecond)
		ips, rErr := dialer.Resolver.LookupIP(resCtx, "ip4", host)
		resCancel()
		if rErr != nil || len(ips) == 0 {
			continue
		}

		var targetIP net.IP
		for _, candidateIP := range ips {
			if v4 := candidateIP.To4(); v4 != nil && !seenServerIP[v4.String()] {
				targetIP = v4
				break
			}
		}
		if targetIP == nil {
			continue
		}

		pkt, txID, bErr := buildSTUNBindingRequest()
		if bErr != nil {
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(1200 * time.Millisecond))
		if _, wErr := conn.WriteTo(pkt, &net.UDPAddr{IP: targetIP, Port: portNum}); wErr != nil {
			continue
		}

		buf := make([]byte, 512)
		n, _, rdErr := conn.ReadFrom(buf)
		if rdErr != nil {
			continue
		}
		mappedIP, mappedPort, pErr := parseSTUNBindingAddrPort(buf[:n], txID)
		if pErr != nil || mappedIP == "" {
			continue
		}
		seenServerIP[targetIP.String()] = true
		results = append(results, stunMappingResult{
			server: srv,
			srvIP:  targetIP.String(),
			pubIP:  mappedIP,
			port:   mappedPort,
		})
	}
	return results
}

func evaluateNATReport(physIface, localIP, gwIP string, hops []NATHopInfo, mappings []stunMappingResult) NATReport {
	rep := NATReport{
		Timestamp: time.Now(),
		Interface: physIface,
		LocalIP:   localIP,
		GatewayIP: gwIP,
		Hops:      hops,
	}

	privateIPs := make(map[string]bool)
	for _, h := range hops {
		switch h.Scope {
		case "private":
			privateIPs[h.IP] = true
		case "cgnat":
			rep.CGNATDetected = true
		}
	}
	if len(privateIPs) >= 2 {
		rep.DoubleNAT = true
	}

	if len(mappings) == 0 {
		rep.NATType = "udp_blocked"
		rep.NATTypeLabel = "UDP / STUN 受限"
		rep.NATGrade = "blocked"
		rep.MappingBehavior = "无法从物理接口完成 STUN 端口映射探测"
		rep.Summary = "物理网卡未能收到 STUN 服务器应答，当前网络可能严格限制了 UDP 出口或处于离线状态。"
		rep.Recommendations = []string{"检查路由器防火墙是否拦截了出向 UDP 3478/19302 端口。"}
		return rep
	}

	m1 := mappings[0]
	rep.PublicIP = m1.pubIP
	rep.PublicPort = m1.port

	if len(mappings) >= 2 {
		m2 := mappings[1]
		rep.AlternateIP = m2.pubIP
		rep.AlternatePort = m2.port

		if localIP != "" && m1.pubIP == localIP {
			rep.NATType = "open_internet"
			rep.NATTypeLabel = "公网直连 (Open Internet)"
			rep.NATGrade = "good"
			rep.MappingBehavior = fmt.Sprintf("无 NAT（本机公网 %s:%d）", m1.pubIP, m1.port)
		} else if m1.pubIP == m2.pubIP && m1.port == m2.port {
			rep.NATType = "cone_nat"
			rep.NATTypeLabel = "锥形 NAT (Cone NAT · 易打洞)"
			rep.NATGrade = "good"
			rep.MappingBehavior = fmt.Sprintf("Endpoint-Independent Mapping：%s:%d 与 %s:%d 映射一致", m1.pubIP, m1.port, m2.pubIP, m2.port)
		} else {
			rep.NATType = "symmetric_nat"
			rep.NATTypeLabel = "对称型 NAT (Symmetric NAT · 难打洞)"
			rep.NATGrade = "strict"
			rep.MappingBehavior = fmt.Sprintf("Endpoint-Dependent Mapping：不同目标映射为 %s:%d vs %s:%d", m1.pubIP, m1.port, m2.pubIP, m2.port)
		}
	} else {
		rep.NATType = "unknown"
		rep.NATTypeLabel = "单点 NAT 映射已探测 (仅 1 台 STUN 可达)"
		rep.NATGrade = "moderate"
		rep.MappingBehavior = fmt.Sprintf("经 %s 测得公网映射 %s:%d（缺少第二台对照服务器）", m1.server, m1.pubIP, m1.port)
	}

	if rep.CGNATDetected && rep.NATGrade == "good" {
		rep.NATGrade = "moderate"
	}
	if rep.DoubleNAT && rep.NATGrade == "good" {
		rep.NATGrade = "moderate"
	}

	var recs []string
	if rep.DoubleNAT {
		recs = append(recs, "检测到双重私网 NAT（路由器 + 上级光猫/路由同时开启路由模式）：建议将运营商光猫改桥接，由主路由统一拨号并开启 UPnP / NAT-PMP。")
	}
	if rep.CGNATDetected {
		recs = append(recs, "检测到运营商 CGNAT（100.64.0.0/10 大内网）：没有独立公网 IPv4 时无法直接入站端口转发，可联系运营商申请公网 IPv4 或使用 IPv6 / DERP 中继。")
	}
	if rep.NATType == "symmetric_nat" {
		recs = append(recs, "当前为 Symmetric NAT：游戏联机或 Tailscale/WireGuard P2P 直连容易退化为中继。若路由器支持，建议开启 Full Cone NAT 或避免多级路由叠加。")
	}
	if len(recs) == 0 {
		recs = append(recs, "当前 NAT 映射行为良好且无双重私网 NAT，适合 P2P 直连、远程联机与视频通话。")
	}
	rep.Recommendations = recs

	var notes []string
	notes = append(notes, rep.NATTypeLabel)
	if rep.DoubleNAT {
		notes = append(notes, "存在双重 NAT")
	}
	if rep.CGNATDetected {
		notes = append(notes, "处于运营商 CGNAT")
	}
	rep.Summary = strings.Join(notes, " · ") + "。"
	return rep
}
