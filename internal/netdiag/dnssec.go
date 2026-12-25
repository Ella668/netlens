package netdiag

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// EncryptedDNSResult holds latency and TLS details for one DoH or DoT resolver.
type EncryptedDNSResult struct {
	Name       string  `json:"name"`
	Protocol   string  `json:"protocol"` // "DoH" | "DoT"
	Endpoint   string  `json:"endpoint"`
	Region     string  `json:"region"` // "cn" | "global"
	Success    bool    `json:"success"`
	LatencyMs  float64 `json:"latencyMs"`
	ResolvedIP string  `json:"resolvedIp,omitempty"`
	TLSVersion string  `json:"tlsVersion,omitempty"`
	Error      string  `json:"error,omitempty"`
}

// DNSHijackProbe compares local UDP/53 against encrypted DoH (or tests NXDOMAIN) for hijacking/poisoning.
type DNSHijackProbe struct {
	Domain           string `json:"domain"`
	CheckType        string `json:"checkType"` // "nxdomain" | "consistency"
	LocalUDPResult   string `json:"localUdpResult"`
	TrustedDoHResult string `json:"trustedDohResult"`
	Status           string `json:"status"` // "clean" | "hijacked" | "poisoned" | "inconsistent" | "unknown"
	Detail           string `json:"detail"`
}

// DNSSecurityReport summarizes DNS hijacking/poisoning detection and DoH/DoT benchmark results.
type DNSSecurityReport struct {
	Timestamp        time.Time            `json:"timestamp"`
	Interface        string               `json:"interface"`
	DHCPDNS          []string             `json:"dhcpDns"`
	OverallStatus    string               `json:"overallStatus"` // "clean" | "warning" | "hijacked"
	Summary          string               `json:"summary"`
	EncryptedResults []EncryptedDNSResult `json:"encryptedResults"`
	HijackProbes     []DNSHijackProbe     `json:"hijackProbes"`
	FastestDoH       string               `json:"fastestDoh,omitempty"`
	FastestDoT       string               `json:"fastestDot,omitempty"`
	Recommendations  []string             `json:"recommendations"`
}

// RunDNSSecurityCheck runs encrypted DoH/DoT benchmarks and compares local UDP/53 vs DoH for hijacking/poisoning.
func RunDNSSecurityCheck(ctx context.Context, proxyState ProxyState) DNSSecurityReport {
	physIface := proxyState.Routing.PhysicalInterface
	if physIface == "" {
		physIface = "en0"
	}

	localDNS := "223.5.5.5"
	for _, d := range proxyState.Routing.DHCPDNS {
		if ip := net.ParseIP(d); ip != nil && !IsFakeIP(d) {
			localDNS = d
			break
		}
	}

	type encSpec struct {
		name     string
		proto    string
		endpoint string
		sni      string
		region   string
	}
	specs := []encSpec{
		{name: "阿里 AliDNS (DoH)", proto: "DoH", endpoint: "https://223.5.5.5/dns-query", region: "cn"},
		{name: "腾讯 DNSPod (DoH)", proto: "DoH", endpoint: "https://1.12.12.12/dns-query", region: "cn"},
		{name: "Cloudflare (DoH)", proto: "DoH", endpoint: "https://1.1.1.1/dns-query", region: "global"},
		{name: "Google (DoH)", proto: "DoH", endpoint: "https://8.8.8.8/dns-query", region: "global"},
		{name: "Quad9 (DoH)", proto: "DoH", endpoint: "https://9.9.9.9/dns-query", region: "global"},
		{name: "阿里 AliDNS (DoT)", proto: "DoT", endpoint: "223.5.5.5:853", sni: "dns.alidns.com", region: "cn"},
		{name: "腾讯 DNSPod (DoT)", proto: "DoT", endpoint: "1.12.12.12:853", sni: "dot.pub", region: "cn"},
		{name: "Cloudflare (DoT)", proto: "DoT", endpoint: "1.1.1.1:853", sni: "cloudflare-dns.com", region: "global"},
		{name: "Google (DoT)", proto: "DoT", endpoint: "8.8.8.8:853", sni: "dns.google", region: "global"},
	}

	physClient := PhysicalHTTPClient(physIface, 2400*time.Millisecond, "223.5.5.5")
	defer closeHTTPClient(physClient)
	proxyClient := ProxyAwareHTTPClient(proxyState, 2800*time.Millisecond)
	defer closeHTTPClient(proxyClient)

	encResults := make([]EncryptedDNSResult, len(specs))
	var wg sync.WaitGroup
	for i, sp := range specs {
		wg.Add(1)
		go func(idx int, s encSpec) {
			defer wg.Done()
			if s.proto == "DoH" {
				encResults[idx] = probeDoHResolver(ctx, physClient, s.name, s.endpoint, s.region, "www.baidu.com")
			} else {
				encResults[idx] = probeDoTResolver(ctx, physIface, s.name, s.endpoint, s.sni, s.region, "www.baidu.com")
			}
		}(i, sp)
	}

	// Hijack & poisoning probes
	nxRand := make([]byte, 4)
	_, _ = rand.Read(nxRand)
	nxDomain := fmt.Sprintf("netlens-nx-%s.com", hex.EncodeToString(nxRand))

	consistencyDomains := []struct {
		domain    string
		dohURL    string
		useProxy  bool
	}{
		{domain: "www.baidu.com", dohURL: "https://223.5.5.5/dns-query", useProxy: false},
		{domain: "github.com", dohURL: "https://1.1.1.1/dns-query", useProxy: proxyState.Mode != ProxyModeNone && proxyState.Mode != ProxyModeEnvOnly},
		{domain: "www.google.com", dohURL: "https://1.1.1.1/dns-query", useProxy: proxyState.Mode != ProxyModeNone && proxyState.Mode != ProxyModeEnvOnly},
	}

	probes := make([]DNSHijackProbe, 1+len(consistencyDomains))
	wg.Add(1)
	go func() {
		defer wg.Done()
		r := probeSingleDNSUDP(ctx, physIface, "local", localDNS, "dhcp", nxDomain)
		probes[0] = evaluateDNSHijackProbe(nxDomain, "nxdomain", r.ResolvedIP, r.Error, "", "")
	}()

	for i, cd := range consistencyDomains {
		wg.Add(1)
		go func(idx int, domain, dohURL string, useProxy bool) {
			defer wg.Done()
			var udpRes DNSResult
			var dohRes EncryptedDNSResult
			var pwg sync.WaitGroup
			pwg.Add(2)
			go func() {
				defer pwg.Done()
				udpRes = probeSingleDNSUDP(ctx, physIface, "local", localDNS, "dhcp", domain)
			}()
			go func() {
				defer pwg.Done()
				c := physClient
				if useProxy {
					c = proxyClient
				}
				dohRes = probeDoHResolver(ctx, c, "DoH", dohURL, "global", domain)
			}()
			pwg.Wait()
			probes[idx] = evaluateDNSHijackProbe(domain, "consistency", udpRes.ResolvedIP, udpRes.Error, dohRes.ResolvedIP, dohRes.Error)
		}(i+1, cd.domain, cd.dohURL, cd.useProxy)
	}

	wg.Wait()

	slices.SortFunc(encResults, func(a, b EncryptedDNSResult) int {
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

	fastestDoH, fastestDoT := "", ""
	for _, r := range encResults {
		if !r.Success {
			continue
		}
		if r.Protocol == "DoH" && fastestDoH == "" {
			fastestDoH = fmt.Sprintf("%s (%.1f ms)", r.Name, r.LatencyMs)
		}
		if r.Protocol == "DoT" && fastestDoT == "" {
			fastestDoT = fmt.Sprintf("%s (%.1f ms)", r.Name, r.LatencyMs)
		}
	}

	overall := "clean"
	hijackCount := 0
	poisonCount := 0
	for _, p := range probes {
		switch p.Status {
		case "hijacked":
			hijackCount++
			overall = "hijacked"
		case "poisoned", "inconsistent":
			poisonCount++
			if overall == "clean" {
				overall = "warning"
			}
		}
	}

	var recs []string
	var summary string
	switch overall {
	case "hijacked":
		summary = fmt.Sprintf("检测到本地 UDP/53 存在 DNS 劫持行为（%d 项异常），建议立即切换为 DoH / DoT 加密解析。", hijackCount)
		recs = append(recs, "检测到本地 DHCP DNS 对不存在域名或公网域名返回异常地址，请在路由器或 macOS 中改用 DoH/DoT 加密 DNS。")
	case "warning":
		summary = fmt.Sprintf("本地 UDP/53 与加密 DoH 解析存在 %d 项差异（可能为 CDN 就近调度或海外域名污染），已列出最快 DoH/DoT 节点。", poisonCount)
		recs = append(recs, "若海外域名在本地 UDP/53 解析与加密 DoH 不一致，请确保代理开启 Fake-IP 或远程 DNS 解析避免污染。")
	default:
		summary = "本地 DNS 未检测到 NXDOMAIN 劫持或异常响应；可参考下方 DoH / DoT 实测延迟启用加密解析。"
		recs = append(recs, "当前本地 DNS 未见劫持；如需防止运营商窥探，可在系统描述文件或代理客户端启用下方最快 DoH/DoT 节点。")
	}

	return DNSSecurityReport{
		Timestamp:        time.Now(),
		Interface:        physIface,
		DHCPDNS:          proxyState.Routing.DHCPDNS,
		OverallStatus:    overall,
		Summary:          summary,
		EncryptedResults: encResults,
		HijackProbes:     probes,
		FastestDoH:       fastestDoH,
		FastestDoT:       fastestDoT,
		Recommendations:  recs,
	}
}

func probeDoHResolver(ctx context.Context, client *http.Client, name, endpoint, region, domain string) EncryptedDNSResult {
	res := EncryptedDNSResult{
		Name:     name,
		Protocol: "DoH",
		Endpoint: endpoint,
		Region:   region,
	}

	txID := uint16(0x4E44)
	pkt := buildDNSQueryPacket(txID, domain)
	reqCtx, cancel := context.WithTimeout(ctx, 2400*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(pkt))
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	start := time.Now()
	resp, err := client.Do(req)
	res.LatencyMs = round2(float64(time.Since(start).Microseconds()) / 1000.0)
	if err != nil {
		res.Error = simplifyNetErr(err)
		return res
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != 200 {
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return res
	}
	ipStr, pErr := parseDNSAResponse(body, txID)
	if pErr != nil {
		res.Error = pErr.Error()
		return res
	}
	res.Success = true
	res.ResolvedIP = ipStr
	if resp.TLS != nil {
		res.TLSVersion = tlsVersionString(resp.TLS.Version)
	}
	return res
}

func probeDoTResolver(ctx context.Context, physIface, name, endpoint, sni, region, domain string) EncryptedDNSResult {
	res := EncryptedDNSResult{
		Name:     name,
		Protocol: "DoT",
		Endpoint: endpoint,
		Region:   region,
	}

	dialer := PhysicalDialer(physIface, 2200*time.Millisecond, "")
	dCtx, cancel := context.WithTimeout(ctx, 2400*time.Millisecond)
	defer cancel()

	start := time.Now()
	rawConn, err := dialer.DialContext(dCtx, "tcp4", endpoint)
	if err != nil {
		res.LatencyMs = round2(float64(time.Since(start).Microseconds()) / 1000.0)
		res.Error = simplifyNetErr(err)
		return res
	}

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName: sni,
		MinVersion: tls.VersionTLS12,
	})
	defer tlsConn.Close()
	_ = tlsConn.SetDeadline(time.Now().Add(2200 * time.Millisecond))

	if err := tlsConn.HandshakeContext(dCtx); err != nil {
		res.LatencyMs = round2(float64(time.Since(start).Microseconds()) / 1000.0)
		res.Error = simplifyNetErr(err)
		return res
	}

	txID := uint16(0x4E54)
	dnsPkt := buildDNSQueryPacket(txID, domain)
	framed := make([]byte, 2+len(dnsPkt))
	binary.BigEndian.PutUint16(framed[0:2], uint16(len(dnsPkt)))
	copy(framed[2:], dnsPkt)

	queryStart := time.Now()
	if _, err := tlsConn.Write(framed); err != nil {
		res.Error = simplifyNetErr(err)
		return res
	}

	lenBuf := make([]byte, 2)
	if _, err := io.ReadFull(tlsConn, lenBuf); err != nil {
		res.Error = simplifyNetErr(err)
		return res
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf))
	if msgLen < 12 || msgLen > 4096 {
		res.Error = fmt.Sprintf("DoT 响应长度异常 (%d)", msgLen)
		return res
	}
	respBuf := make([]byte, msgLen)
	if _, err := io.ReadFull(tlsConn, respBuf); err != nil {
		res.Error = simplifyNetErr(err)
		return res
	}
	res.LatencyMs = round2(float64(time.Since(queryStart).Microseconds()) / 1000.0)

	ipStr, pErr := parseDNSAResponse(respBuf, txID)
	if pErr != nil {
		res.Error = pErr.Error()
		return res
	}
	res.Success = true
	res.ResolvedIP = ipStr
	res.TLSVersion = tlsVersionString(tlsConn.ConnectionState().Version)
	return res
}

func evaluateDNSHijackProbe(domain, checkType, udpIP, udpErr, dohIP, dohErr string) DNSHijackProbe {
	p := DNSHijackProbe{
		Domain:           domain,
		CheckType:        checkType,
		LocalUDPResult:   fallbackStr(udpIP, fallbackStr(udpErr, "-")),
		TrustedDoHResult: fallbackStr(dohIP, fallbackStr(dohErr, "-")),
	}

	if checkType == "nxdomain" {
		p.TrustedDoHResult = "应返回 NXDOMAIN"
		if udpIP != "" {
			p.Status = "hijacked"
			p.Detail = fmt.Sprintf("随机不存在域名却被本地 DNS 强行解析至 %s（典型运营商纠错/广告劫持）", udpIP)
			return p
		}
		p.Status = "clean"
		p.Detail = "未返回虚假 A 记录（符合 NXDOMAIN 预期）"
		return p
	}

	if udpIP == "" && dohIP == "" {
		p.Status = "unknown"
		p.Detail = "本地 UDP 与 DoH 均未返回记录（可能被阻断或超时）"
		return p
	}

	if udpIP != "" {
		if ip := net.ParseIP(udpIP); ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() || IsFakeIP(udpIP)) {
			p.Status = "hijacked"
			p.Detail = fmt.Sprintf("本地 UDP/53 对公网域名返回了私网/保留地址 %s", udpIP)
			return p
		}
	}

	if udpIP == "" && dohIP != "" {
		p.Status = "inconsistent"
		p.Detail = fmt.Sprintf("本地 UDP/53 解析失败，而可信 DoH 解析为 %s", dohIP)
		return p
	}
	if udpIP != "" && dohIP == "" {
		p.Status = "unknown"
		p.Detail = "DoH 对照请求超时，无法完成比对"
		return p
	}

	if sameSlash16(udpIP, dohIP) {
		p.Status = "clean"
		p.Detail = "本地 UDP 与加密 DoH 解析网段一致"
		return p
	}

	if strings.Contains(domain, "google") || strings.Contains(domain, "github") {
		p.Status = "poisoned"
		p.Detail = fmt.Sprintf("本地 UDP/53 返回 %s，与加密 DoH (%s) 网段差异巨大（疑似 DNS 污染或 CDN 跨区）", udpIP, dohIP)
		return p
	}

	p.Status = "inconsistent"
	p.Detail = fmt.Sprintf("本地 UDP (%s) 与加密 DoH (%s) 返回不同 CDN 节点 IP", udpIP, dohIP)
	return p
}

func sameSlash16(a, b string) bool {
	ipA := net.ParseIP(a).To4()
	ipB := net.ParseIP(b).To4()
	if ipA == nil || ipB == nil {
		return a == b
	}
	return ipA[0] == ipB[0] && ipA[1] == ipB[1]
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return ""
	}
}
