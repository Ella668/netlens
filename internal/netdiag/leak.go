package netdiag

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ExitIPInfo describes an observed public egress IP and GeoIP metadata.
type ExitIPInfo struct {
	IP          string  `json:"ip"`
	Country     string  `json:"country"`
	CountryCode string  `json:"countryCode"`
	ISP         string  `json:"isp"`
	ASN         int     `json:"asn"`
	Source      string  `json:"source"`
	LatencyMs   float64 `json:"latencyMs"`
	Success     bool    `json:"success"`
	Error       string  `json:"error,omitempty"`
}

// DNSResolverInfo describes an observed upstream recursive DNS resolver seen by an EDNS reflector.
type DNSResolverInfo struct {
	IP        string  `json:"ip"`
	Geo       string  `json:"geo"`
	Source    string  `json:"source"`
	LatencyMs float64 `json:"latencyMs"`
}

// DNSLeakResult summarizes whether system DNS requests leak outside the proxy path.
type DNSLeakResult struct {
	Status           string            `json:"status"` // "safe" | "leaked" | "warning" | "direct"
	Title            string            `json:"title"`
	Summary          string            `json:"summary"`
	SystemResolvers  []DNSResolverInfo `json:"systemResolvers"`
	PhysicalBaseline *DNSResolverInfo  `json:"physicalBaseline,omitempty"`
	FakeIPActive     bool              `json:"fakeIpActive"`
}

// STUNLeakResult summarizes OS-level UDP STUN (WebRTC media path) IP exposure.
type STUNLeakResult struct {
	Status            string `json:"status"` // "safe" | "leaked" | "blocked" | "direct"
	Title             string `json:"title"`
	Summary           string `json:"summary"`
	SystemSTUNIP      string `json:"systemStunIp"`
	SystemSTUNServer  string `json:"systemStunServer"`
	PhysicalSTUNIP    string `json:"physicalStunIp"`
	SystemSTUNBlocked bool   `json:"systemStunBlocked"`
}

// IPv6LeakResult summarizes whether IPv6 traffic bypasses the IPv4 proxy tunnel.
type IPv6LeakResult struct {
	Status      string `json:"status"` // "safe" | "leaked" | "disabled" | "direct"
	Title       string `json:"title"`
	Summary     string `json:"summary"`
	IPv6Address string `json:"ipv6Address"`
	Country     string `json:"country"`
	ISP         string `json:"isp"`
}

// LeakReport combines DNS leak, native UDP STUN/WebRTC leak, and IPv6 bypass leak checks.
type LeakReport struct {
	Timestamp        time.Time      `json:"timestamp"`
	ProxyActive      bool           `json:"proxyActive"`
	ProxyModeLabel   string         `json:"proxyModeLabel"`
	ProxyExitIPv4    ExitIPInfo     `json:"proxyExitIpv4"`
	ProxyExitIPv6    ExitIPInfo     `json:"proxyExitIpv6"`
	PhysicalExitIPv4 ExitIPInfo     `json:"physicalExitIpv4"`
	DNSLeak          DNSLeakResult  `json:"dnsLeak"`
	STUNLeak         STUNLeakResult `json:"stunLeak"`
	IPv6Leak         IPv6LeakResult `json:"ipv6Leak"`
	OverallStatus    string         `json:"overallStatus"` // "safe" | "leaked" | "warning" | "direct"
	OverallSummary   string         `json:"overallSummary"`
	Recommendations  []string       `json:"recommendations"`
}

type ipSBResponse struct {
	IP              string `json:"ip"`
	Country         string `json:"country"`
	CountryCode     string `json:"country_code"`
	ISP             string `json:"isp"`
	Organization    string `json:"organization"`
	ASNOrganization string `json:"asn_organization"`
	ASN             int    `json:"asn"`
}

type ednsIPAPIResponse struct {
	DNS struct {
		Geo string `json:"geo"`
		IP  string `json:"ip"`
	} `json:"dns"`
}

// RunLeakTest concurrently executes DNS leak, native RFC 5389 UDP STUN leak, and IPv6 bypass leak probes.
func RunLeakTest(ctx context.Context, proxyState ProxyState) LeakReport {
	physIface := proxyState.Routing.PhysicalInterface
	if physIface == "" {
		physIface = "en0"
	}

	proxyActive := proxyState.Mode != ProxyModeNone && proxyState.Mode != ProxyModeEnvOnly
	proxyClient := ProxyAwareHTTPClient(proxyState, 3500*time.Millisecond)
	defer closeHTTPClient(proxyClient)
	physClient := PhysicalHTTPClient(physIface, 3500*time.Millisecond, "223.5.5.5")
	defer closeHTTPClient(physClient)
	proxyRedirectClient := followRedirectsClient(proxyClient)
	physRedirectClient := followRedirectsClient(physClient)

	var (
		proxyIPv4    ExitIPInfo
		proxyIPv6    ExitIPInfo
		physIPv4     ExitIPInfo
		sysDNSRes    []DNSResolverInfo
		physDNSRes   *DNSResolverInfo
		sysSTUNIP    string
		sysSTUNSrv   string
		physSTUNIP   string
	)

	var wg sync.WaitGroup

	// 1. Proxy / System Exit IPv4
	wg.Add(1)
	go func() {
		defer wg.Done()
		proxyIPv4 = fetchExitIP(ctx, proxyClient, "https://api-ipv4.ip.sb/geoip", "https://1.1.1.1/cdn-cgi/trace")
	}()

	// 2. Proxy / System Exit IPv6
	wg.Add(1)
	go func() {
		defer wg.Done()
		v6Ctx, cancel := context.WithTimeout(ctx, 2200*time.Millisecond)
		defer cancel()
		proxyIPv6 = fetchExitIP(v6Ctx, proxyClient, "https://api-ipv6.ip.sb/geoip", "")
	}()

	// 3. Physical Direct Exit IPv4 (via IP_BOUND_IF)
	wg.Add(1)
	go func() {
		defer wg.Done()
		physIPv4 = fetchExitIP(ctx, physClient, "https://api-ipv4.ip.sb/geoip", "https://1.1.1.1/cdn-cgi/trace")
	}()

	// 4. System DNS Egress Leak Probe (2 concurrent probes to catch round-robin resolvers)
	wg.Add(1)
	go func() {
		defer wg.Done()
		var (
			dnsMu sync.Mutex
			dnsWG sync.WaitGroup
		)
		seen := make(map[string]bool)
		for i := 0; i < 2; i++ {
			dnsWG.Add(1)
			go func() {
				defer dnsWG.Done()
				if r, ok := fetchEDNSResolver(ctx, proxyRedirectClient); ok {
					dnsMu.Lock()
					if !seen[r.IP] {
						seen[r.IP] = true
						sysDNSRes = append(sysDNSRes, r)
					}
					dnsMu.Unlock()
				}
			}()
		}
		dnsWG.Wait()
	}()

	// 5. Physical Baseline DNS Egress
	wg.Add(1)
	go func() {
		defer wg.Done()
		if r, ok := fetchEDNSResolver(ctx, physRedirectClient); ok {
			physDNSRes = &r
		}
	}()

	// 6. Native UDP STUN Probe over System/Proxy route
	stunServers := []string{
		"stun.l.google.com:19302",
		"stun1.l.google.com:19302",
		"stun.cloudflare.com:3478",
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		sysDialer := &net.Dialer{Timeout: 1600 * time.Millisecond}
		sysSTUNIP, sysSTUNSrv = probeSTUNServers(ctx, sysDialer, stunServers)
	}()

	// 7. Native UDP STUN Probe over Physical Interface (baseline)
	wg.Add(1)
	go func() {
		defer wg.Done()
		physDialer := PhysicalDialer(physIface, 1600*time.Millisecond, "223.5.5.5")
		physSTUNIP, _ = probeSTUNServers(ctx, physDialer, stunServers)
	}()

	wg.Wait()

	dnsLeak := evaluateDNSLeak(proxyActive, proxyState.FakeIPDNS || proxyState.FakeIPDetected, proxyIPv4, physIPv4, sysDNSRes, physDNSRes)
	stunLeak := evaluateSTUNLeak(proxyActive, proxyIPv4, physIPv4, sysSTUNIP, sysSTUNSrv, physSTUNIP)
	ipv6Leak := evaluateIPv6Leak(proxyActive, proxyIPv4, physIPv4, proxyIPv6)

	overallStatus := "safe"
	if !proxyActive {
		overallStatus = "direct"
	} else if dnsLeak.Status == "leaked" || stunLeak.Status == "leaked" || ipv6Leak.Status == "leaked" {
		overallStatus = "leaked"
	} else if dnsLeak.Status == "warning" {
		overallStatus = "warning"
	}

	var recs []string
	if dnsLeak.Status == "leaked" {
		recs = append(recs, "DNS 泄漏修复：在代理客户端开启 Fake-IP 或 DNS 劫持/远程解析，禁止海外域名回落至本地运营商 DHCP DNS。")
	}
	if stunLeak.Status == "leaked" {
		recs = append(recs, "WebRTC/UDP 泄漏修复：在代理客户端开启 UDP 转发，或在规则中拦截 STUN (UDP 3478/19302) 避免暴露物理公网 IP；浏览器可安装 WebRTC Control 或禁用非代理 UDP。")
	}
	if ipv6Leak.Status == "leaked" {
		recs = append(recs, "IPv6 旁路泄漏修复：代理仅接管了 IPv4 而 IPv6 直出了物理宽带。请在代理客户端开启 IPv6 支持，或在系统「网络 → Wi-Fi → TCP/IP」将 IPv6 设为「仅本地链路」。")
	}

	var summary string
	switch overallStatus {
	case "direct":
		summary = "当前未启用代理（直连模式），已采集物理宽带出口 IPv4、DNS 出口与 STUN 映射基准。"
	case "leaked":
		summary = "检测到代理流量存在旁路泄漏风险，请查看下方红标项与修复建议。"
	case "warning":
		summary = "未确认明显真实 IP 泄漏，但部分探测未能取得完整基线，建议结合具体项核查。"
	default:
		summary = "未检测到 DNS、WebRTC/UDP 或 IPv6 旁路泄漏，代理出口与隐私保护一致。"
	}

	return LeakReport{
		Timestamp:        time.Now(),
		ProxyActive:      proxyActive,
		ProxyModeLabel:   proxyState.ModeLabel,
		ProxyExitIPv4:    proxyIPv4,
		ProxyExitIPv6:    proxyIPv6,
		PhysicalExitIPv4: physIPv4,
		DNSLeak:          dnsLeak,
		STUNLeak:         stunLeak,
		IPv6Leak:         ipv6Leak,
		OverallStatus:    overallStatus,
		OverallSummary:   summary,
		Recommendations:  recs,
	}
}

func evaluateDNSLeak(proxyActive, fakeIPActive bool, proxyExit, physExit ExitIPInfo, sysRes []DNSResolverInfo, physBaseline *DNSResolverInfo) DNSLeakResult {
	res := DNSLeakResult{
		SystemResolvers:  sysRes,
		PhysicalBaseline: physBaseline,
		FakeIPActive:     fakeIPActive,
	}

	if !proxyActive {
		res.Status = "direct"
		res.Title = "直连模式（无代理隐私隔离）"
		if len(sysRes) > 0 {
			res.Summary = fmt.Sprintf("当前出口 DNS 为 %s（%s）。", sysRes[0].IP, sysRes[0].Geo)
		} else {
			res.Summary = "未获取到递归 DNS 出口信息。"
		}
		return res
	}

	if len(sysRes) == 0 {
		res.Status = "warning"
		res.Title = "未能探测到上游递归 DNS"
		res.Summary = "无法连接 EDNS 反射端点，请确认代理网络连通性。"
		return res
	}

	// Detect if any system DNS resolver looks like a local Chinese ISP DNS while proxy exit is overseas
	proxyOverseas := proxyExit.Success && proxyExit.CountryCode != "" && proxyExit.CountryCode != "CN"
	leakedGeo := ""
	leakedIP := ""
	for _, r := range sysRes {
		if isLocalCNISPGeo(r.Geo) && !isTrustedGlobalDNSGeo(r.Geo) {
			if proxyOverseas || (physBaseline != nil && r.IP == physBaseline.IP) {
				leakedGeo = r.Geo
				leakedIP = r.IP
				break
			}
		}
	}

	if leakedIP != "" {
		res.Status = "leaked"
		res.Title = "检测到 DNS 泄漏"
		res.Summary = fmt.Sprintf("代理出口位于 %s，但系统请求仍经本地递归 DNS %s（%s）解析，可能暴露访问域名记录。",
			fallbackStr(proxyExit.Country, proxyExit.CountryCode), leakedIP, leakedGeo)
		return res
	}

	res.Status = "safe"
	res.Title = "DNS 无泄漏"
	r0 := sysRes[0]
	extra := ""
	if fakeIPActive {
		extra = "（已开启 Fake-IP 接管）"
	}
	res.Summary = fmt.Sprintf("所有测试域名均由远端/公共 DNS %s（%s）解析%s，未回落至本地运营商 DNS。", r0.IP, fallbackStr(r0.Geo, "未知位置"), extra)
	return res
}

func evaluateSTUNLeak(proxyActive bool, proxyExit, physExit ExitIPInfo, sysSTUNIP, sysSTUNSrv, physSTUNIP string) STUNLeakResult {
	res := STUNLeakResult{
		SystemSTUNIP:     sysSTUNIP,
		SystemSTUNServer: sysSTUNSrv,
		PhysicalSTUNIP:   physSTUNIP,
	}

	if !proxyActive {
		res.Status = "direct"
		res.Title = "直连模式（STUN 映射基准）"
		if sysSTUNIP != "" {
			res.Summary = fmt.Sprintf("UDP STUN（%s）映射公网 IP 为 %s。", sysSTUNSrv, sysSTUNIP)
		} else {
			res.Summary = "UDP STUN 探测超时（可能运营商或防火墙限制了该 STUN 端口）。"
		}
		return res
	}

	if sysSTUNIP == "" {
		res.Status = "safe"
		res.SystemSTUNBlocked = true
		res.Title = "WebRTC / UDP STUN 已阻断（安全）"
		res.Summary = "系统默认 UDP STUN 请求未直通外网，不会通过原生 UDP STUN 暴露真实物理公网 IP。"
		return res
	}

	// Check if STUN returned our physical ISP IP rather than our proxy IP
	matchesPhys := (physExit.Success && sysSTUNIP == physExit.IP) || (physSTUNIP != "" && sysSTUNIP == physSTUNIP)
	matchesProxy := proxyExit.Success && sysSTUNIP == proxyExit.IP

	if matchesPhys && !matchesProxy {
		res.Status = "leaked"
		res.Title = "检测到 UDP / WebRTC 真实 IP 泄漏"
		res.Summary = fmt.Sprintf("经 %s 测得 UDP 出口 IP 为 %s，与物理宽带直连 IP 一致，已绕过代理节点（%s）暴露真实公网 IP。",
			sysSTUNSrv, sysSTUNIP, fallbackStr(proxyExit.IP, "未知"))
		return res
	}

	res.Status = "safe"
	res.Title = "UDP / WebRTC 无真实 IP 泄漏"
	res.Summary = fmt.Sprintf("经 %s 测得 UDP 映射 IP 为 %s（与代理出口一致或未暴露物理宽带 IP %s）。",
		sysSTUNSrv, sysSTUNIP, fallbackStr(physExit.IP, "-"))
	return res
}

func evaluateIPv6Leak(proxyActive bool, proxyExitV4, physExitV4, proxyExitV6 ExitIPInfo) IPv6LeakResult {
	res := IPv6LeakResult{
		IPv6Address: proxyExitV6.IP,
		Country:     proxyExitV6.Country,
		ISP:         proxyExitV6.ISP,
	}

	if !proxyActive {
		res.Status = "direct"
		if proxyExitV6.Success {
			res.Title = "直连 IPv6 已启用"
			res.Summary = fmt.Sprintf("当前 IPv6 地址为 %s（%s · %s）。", proxyExitV6.IP, proxyExitV6.Country, proxyExitV6.ISP)
		} else {
			res.Title = "当前网络未开启公网 IPv6"
			res.Summary = "仅使用 IPv4 通信。"
		}
		return res
	}

	if !proxyExitV6.Success {
		res.Status = "disabled"
		res.Title = "IPv6 未通 / 已隔离（无旁路泄漏）"
		res.Summary = "代理路径未提供公网 IPv6 出站且未回落物理 IPv6，不存在 IPv6 旁路泄漏。"
		return res
	}

	if proxyExitV4.Success && proxyExitV4.CountryCode != "" && proxyExitV4.CountryCode != "CN" &&
		(proxyExitV6.CountryCode == "CN" || (physExitV4.CountryCode != "" && proxyExitV6.CountryCode == physExitV4.CountryCode)) {
		res.Status = "leaked"
		res.Title = "检测到 IPv6 旁路泄漏"
		res.Summary = fmt.Sprintf("IPv4 走代理节点（%s），但 IPv6 流量直出本地宽带（%s · %s · %s），双栈网站将直接看到你的真实运营商归属。",
			proxyExitV4.Country, proxyExitV6.IP, proxyExitV6.Country, proxyExitV6.ISP)
		return res
	}

	res.Status = "safe"
	res.Title = "IPv6 出口安全"
	res.Summary = fmt.Sprintf("IPv6 出口位于 %s（%s），未回落至本地物理宽带。", fallbackStr(proxyExitV6.Country, proxyExitV6.CountryCode), proxyExitV6.IP)
	return res
}

func isLocalCNISPGeo(geo string) bool {
	low := strings.ToLower(geo)
	if strings.Contains(low, "china") || strings.Contains(low, "中国") {
		return true
	}
	for _, kw := range []string{"chinanet", "telecom", "unicom", "cmcc", "mobile", "cernet", "dr.peng", "broadband"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func isTrustedGlobalDNSGeo(geo string) bool {
	low := strings.ToLower(geo)
	for _, kw := range []string{"cloudflare", "google", "quad9", "opendns", "nextdns", "adguard", "akamai"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func fetchExitIP(ctx context.Context, client *http.Client, primaryURL, fallbackTraceURL string) ExitIPInfo {
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, primaryURL, nil)
	if err == nil {
		req.Header.Set("User-Agent", "NetLens/1.0")
		resp, err := client.Do(req)
		if err == nil {
			defer resp.Body.Close()
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
			if resp.StatusCode == 200 {
				var parsed ipSBResponse
				if json.Unmarshal(body, &parsed) == nil && parsed.IP != "" {
					isp := parsed.ISP
					if isp == "" {
						isp = parsed.ASNOrganization
					}
					if isp == "" {
						isp = parsed.Organization
					}
					return ExitIPInfo{
						IP:          parsed.IP,
						Country:     parsed.Country,
						CountryCode: parsed.CountryCode,
						ISP:         isp,
						ASN:         parsed.ASN,
						Source:      "api.ip.sb",
						LatencyMs:   round2(float64(time.Since(start).Microseconds()) / 1000.0),
						Success:     true,
					}
				}
			}
		}
	}

	if fallbackTraceURL != "" {
		tStart := time.Now()
		req2, err := http.NewRequestWithContext(ctx, http.MethodGet, fallbackTraceURL, nil)
		if err == nil {
			req2.Header.Set("User-Agent", "NetLens/1.0")
			resp2, err := client.Do(req2)
			if err == nil {
				defer resp2.Body.Close()
				body, _ := io.ReadAll(io.LimitReader(resp2.Body, 8192))
				if resp2.StatusCode == 200 {
					kv := parseCFTrace(string(body))
					if kv["ip"] != "" {
						return ExitIPInfo{
							IP:          kv["ip"],
							Country:     kv["loc"],
							CountryCode: kv["loc"],
							ISP:         "Cloudflare Trace",
							Source:      "1.1.1.1/cdn-cgi/trace",
							LatencyMs:   round2(float64(time.Since(tStart).Microseconds()) / 1000.0),
							Success:     true,
						}
					}
				}
			}
		}
	}

	return ExitIPInfo{
		Success:   false,
		LatencyMs: round2(float64(time.Since(start).Microseconds()) / 1000.0),
		Error:     "无法获取公网出口 IP",
	}
}

func parseCFTrace(body string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(body, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			out[k] = v
		}
	}
	return out
}

func followRedirectsClient(base *http.Client) *http.Client {
	return &http.Client{
		Transport: base.Transport,
		Timeout:   base.Timeout,
	}
}

func fetchEDNSResolver(ctx context.Context, client *http.Client) (DNSResolverInfo, bool) {
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://edns.ip-api.com/json", nil)
	if err != nil {
		return DNSResolverInfo{}, false
	}
	req.Header.Set("User-Agent", "NetLens/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return DNSResolverInfo{}, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	var parsed ednsIPAPIResponse
	if json.Unmarshal(body, &parsed) != nil || parsed.DNS.IP == "" {
		return DNSResolverInfo{}, false
	}
	return DNSResolverInfo{
		IP:        parsed.DNS.IP,
		Geo:       parsed.DNS.Geo,
		Source:    "edns.ip-api.com",
		LatencyMs: round2(float64(time.Since(start).Microseconds()) / 1000.0),
	}, true
}

func probeSTUNServers(ctx context.Context, dialer *net.Dialer, servers []string) (ip, server string) {
	if len(servers) == 0 {
		return "", ""
	}
	raceCtx, cancel := context.WithTimeout(ctx, 1600*time.Millisecond)
	defer cancel()

	type stunHit struct {
		ip     string
		server string
	}
	ch := make(chan stunHit, len(servers))
	var wg sync.WaitGroup
	for _, srv := range servers {
		wg.Add(1)
		go func(s string) {
			defer wg.Done()
			if mapped, err := probeSingleSTUN(raceCtx, dialer, s); err == nil && mapped != "" {
				select {
				case ch <- stunHit{ip: mapped, server: s}:
				default:
				}
			}
		}(srv)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case hit := <-ch:
		cancel()
		return hit.ip, hit.server
	case <-done:
		select {
		case hit := <-ch:
			return hit.ip, hit.server
		default:
			return "", ""
		}
	case <-raceCtx.Done():
		return "", ""
	}
}

func probeSingleSTUN(ctx context.Context, dialer *net.Dialer, server string) (string, error) {
	dCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	conn, err := dialer.DialContext(dCtx, "udp4", server)
	if err != nil {
		return "", err
	}
	stop := context.AfterFunc(dCtx, func() { _ = conn.Close() })
	defer func() {
		stop()
		_ = conn.Close()
	}()
	_ = conn.SetDeadline(time.Now().Add(1400 * time.Millisecond))

	pkt, txID, err := buildSTUNBindingRequest()
	if err != nil {
		return "", err
	}
	if _, err := conn.Write(pkt); err != nil {
		return "", err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return "", err
	}
	return parseSTUNBindingResponse(buf[:n], txID)
}

const stunMagicCookie uint32 = 0x2112A442

func buildSTUNBindingRequest() ([]byte, [12]byte, error) {
	var txID [12]byte
	if _, err := rand.Read(txID[:]); err != nil {
		return nil, txID, err
	}
	pkt := make([]byte, 20)
	binary.BigEndian.PutUint16(pkt[0:2], 0x0001) // Binding Request
	binary.BigEndian.PutUint16(pkt[2:4], 0)      // Length 0
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])
	return pkt, txID, nil
}

// parseSTUNBindingResponse decodes XOR-MAPPED-ADDRESS (0x0020) or MAPPED-ADDRESS (0x0001) IP from RFC 5389 responses.
func parseSTUNBindingResponse(pkt []byte, expectedTxID [12]byte) (string, error) {
	ip, _, err := parseSTUNBindingAddrPort(pkt, expectedTxID)
	return ip, err
}

// parseSTUNBindingAddrPort decodes mapped IPv4 address and port from RFC 5389 Binding Success responses.
func parseSTUNBindingAddrPort(pkt []byte, expectedTxID [12]byte) (string, int, error) {
	if len(pkt) < 20 {
		return "", 0, fmt.Errorf("STUN 响应过短")
	}
	msgType := binary.BigEndian.Uint16(pkt[0:2])
	if msgType != 0x0101 {
		return "", 0, fmt.Errorf("非 STUN Binding Success 响应: 0x%04x", msgType)
	}
	if binary.BigEndian.Uint32(pkt[4:8]) != stunMagicCookie {
		return "", 0, fmt.Errorf("STUN Magic Cookie 不匹配")
	}
	for i := 0; i < 12; i++ {
		if pkt[8+i] != expectedTxID[i] {
			return "", 0, fmt.Errorf("STUN Transaction ID 不匹配")
		}
	}

	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	end := minInt(len(pkt), 20+msgLen)
	off := 20
	var fallbackIP string
	var fallbackPort int

	for off+4 <= end {
		attrType := binary.BigEndian.Uint16(pkt[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		valStart := off + 4
		if valStart+attrLen > end {
			break
		}
		val := pkt[valStart : valStart+attrLen]

		switch attrType {
		case 0x0020: // XOR-MAPPED-ADDRESS
			if len(val) >= 8 && val[1] == 0x01 { // IPv4
				cookieBytes := make([]byte, 4)
				binary.BigEndian.PutUint32(cookieBytes, stunMagicCookie)
				port := int(binary.BigEndian.Uint16(val[2:4]) ^ uint16(stunMagicCookie>>16))
				ip := net.IPv4(val[4]^cookieBytes[0], val[5]^cookieBytes[1], val[6]^cookieBytes[2], val[7]^cookieBytes[3])
				return ip.String(), port, nil
			}
		case 0x0001: // MAPPED-ADDRESS
			if len(val) >= 8 && val[1] == 0x01 {
				port := int(binary.BigEndian.Uint16(val[2:4]))
				ip := net.IPv4(val[4], val[5], val[6], val[7])
				fallbackIP = ip.String()
				fallbackPort = port
			}
		}

		// Attributes are padded to 4-byte boundaries
		padded := (attrLen + 3) &^ 3
		off = valStart + padded
	}

	if fallbackIP != "" {
		return fallbackIP, fallbackPort, nil
	}
	return "", 0, fmt.Errorf("STUN 响应未包含 IPv4 地址属性")
}
