package netdiag

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DomainDNSRecords holds full DNS resolution records collected for an inspected hostname.
type DomainDNSRecords struct {
	A        []string `json:"a"`
	AAAA     []string `json:"aaaa"`
	CNAME    string   `json:"cname,omitempty"`
	MX       []string `json:"mx,omitempty"`
	NS       []string `json:"ns,omitempty"`
	TXT      []string `json:"txt,omitempty"`
	LookupMs float64  `json:"lookupMs"`
	IsFakeIP bool     `json:"isFakeIp"`
	Error    string   `json:"error,omitempty"`
}

// DomainTLSInfo summarizes negotiated TLS parameters, certificate chain validity, and MITM hints.
type DomainTLSInfo struct {
	Enabled       bool   `json:"enabled"`
	Version       string `json:"version"`
	CipherSuite   string `json:"cipherSuite"`
	ALPN          string `json:"alpn,omitempty"`
	SubjectCN     string `json:"subjectCn"`
	IssuerOrg     string `json:"issuerOrg"`
	NotBefore     string `json:"notBefore"`
	NotAfter      string `json:"notAfter"`
	DaysRemaining int    `json:"daysRemaining"`
	SANCount      int    `json:"sanCount"`
	Verified      bool   `json:"verified"`
	MITMHint      string `json:"mitmHint,omitempty"`
	Error         string `json:"error,omitempty"`
}

// DomainPathProbe captures HTTP timings, protocol, and Alt-Svc HTTP/3 advertisement for one path.
type DomainPathProbe struct {
	Path       string  `json:"path"` // "system_proxy" | "physical_direct"
	Label      string  `json:"label"`
	Success    bool    `json:"success"`
	StatusCode int     `json:"statusCode"`
	Protocol   string  `json:"protocol"`
	AltSvc     string  `json:"altSvc,omitempty"`
	SupportsH3 bool    `json:"supportsH3"`
	RemoteIP   string  `json:"remoteIp,omitempty"`
	DNSMs      float64 `json:"dnsMs"`
	TCPMs      float64 `json:"tcpMs"`
	TLSMs      float64 `json:"tlsMs"`
	TTFBMs     float64 `json:"ttfbMs"`
	TotalMs    float64 `json:"totalMs"`
	Error      string  `json:"error,omitempty"`
}

// DomainInspectReport combines DNS, TLS certificate, and dual-path HTTP timing diagnostics for one target domain/URL.
type DomainInspectReport struct {
	Timestamp time.Time         `json:"timestamp"`
	Input     string            `json:"input"`
	Host      string            `json:"host"`
	Port      int               `json:"port"`
	URL       string            `json:"url"`
	DNS       DomainDNSRecords  `json:"dns"`
	TLS       DomainTLSInfo     `json:"tls"`
	Probes    []DomainPathProbe `json:"probes"`
	Summary   string            `json:"summary"`
}

// InspectDomain performs deep single-domain diagnostics across DNS records, TLS certs, and dual-path HTTP.
func InspectDomain(ctx context.Context, proxyState ProxyState, rawInput string) DomainInspectReport {
	host, port, fullURL, useHTTPS := normalizeInspectTarget(rawInput)
	rep := DomainInspectReport{
		Timestamp: time.Now(),
		Input:     strings.TrimSpace(rawInput),
		Host:      host,
		Port:      port,
		URL:       fullURL,
	}
	if host == "" {
		rep.Summary = "请输入有效的域名或 URL（例如 github.com 或 https://api.openai.com）"
		return rep
	}

	var (
		dnsRec   DomainDNSRecords
		tlsInfo  DomainTLSInfo
		probes   []DomainPathProbe
		wg       sync.WaitGroup
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		dnsRec = inspectDomainDNS(ctx, host)
	}()

	go func() {
		defer wg.Done()
		proxyActive := proxyState.Mode != ProxyModeNone && proxyState.Mode != ProxyModeEnvOnly
		physIface := proxyState.Routing.PhysicalInterface
		if physIface == "" {
			physIface = "en0"
		}

		sysClient := ProxyAwareHTTPClient(proxyState, 4500*time.Millisecond)
		defer closeHTTPClient(sysClient)

		if proxyActive {
			physClient := PhysicalHTTPClient(physIface, 4500*time.Millisecond, "223.5.5.5")
			defer closeHTTPClient(physClient)
			probes = make([]DomainPathProbe, 2)
			var pwg sync.WaitGroup
			pwg.Add(2)
			go func() {
				defer pwg.Done()
				probes[0] = probeDomainHTTP(ctx, sysClient, fullURL, "system_proxy", "系统 / 代理路径")
			}()
			go func() {
				defer pwg.Done()
				probes[1] = probeDomainHTTP(ctx, physClient, fullURL, "physical_direct", "物理网卡直连")
			}()
			pwg.Wait()
		} else {
			probes = []DomainPathProbe{
				probeDomainHTTP(ctx, sysClient, fullURL, "system_proxy", "当前直连路径"),
			}
		}
	}()

	if useHTTPS {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tlsInfo = inspectDomainTLS(ctx, proxyState, host, port)
		}()
	}

	wg.Wait()
	rep.DNS = dnsRec
	rep.TLS = tlsInfo
	rep.Probes = probes
	rep.Summary = summarizeDomainInspect(rep)
	return rep
}

func normalizeInspectTarget(raw string) (host string, port int, fullURL string, useHTTPS bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, "", false
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return "", 0, "", false
	}
	host = u.Hostname()
	useHTTPS = strings.EqualFold(u.Scheme, "https")
	if pStr := u.Port(); pStr != "" {
		port, _ = strconv.Atoi(pStr)
	}
	if port == 0 {
		if useHTTPS {
			port = 443
		} else {
			port = 80
		}
	}
	return host, port, u.String(), useHTTPS
}

func inspectDomainDNS(ctx context.Context, host string) DomainDNSRecords {
	rec := DomainDNSRecords{}
	dCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()

	start := time.Now()
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	wg.Add(6)
	go func() {
		defer wg.Done()
		if ips, err := net.DefaultResolver.LookupIP(dCtx, "ip4", host); err == nil {
			mu.Lock()
			for _, ip := range ips {
				rec.A = append(rec.A, ip.String())
				if IsFakeIP(ip.String()) {
					rec.IsFakeIP = true
				}
			}
			mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		if ips, err := net.DefaultResolver.LookupIP(dCtx, "ip6", host); err == nil {
			mu.Lock()
			for _, ip := range ips {
				rec.AAAA = append(rec.AAAA, ip.String())
			}
			mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		if c, err := net.DefaultResolver.LookupCNAME(dCtx, host); err == nil {
			c = strings.TrimSuffix(c, ".")
			if !strings.EqualFold(c, host) {
				mu.Lock()
				rec.CNAME = c
				mu.Unlock()
			}
		}
	}()
	go func() {
		defer wg.Done()
		if mxs, err := net.DefaultResolver.LookupMX(dCtx, host); err == nil {
			mu.Lock()
			for i, mx := range mxs {
				if i >= 3 {
					break
				}
				rec.MX = append(rec.MX, fmt.Sprintf("%s (%d)", strings.TrimSuffix(mx.Host, "."), mx.Pref))
			}
			mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		if nss, err := net.DefaultResolver.LookupNS(dCtx, host); err == nil {
			mu.Lock()
			for i, ns := range nss {
				if i >= 4 {
					break
				}
				rec.NS = append(rec.NS, strings.TrimSuffix(ns.Host, "."))
			}
			mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		if txts, err := net.DefaultResolver.LookupTXT(dCtx, host); err == nil {
			mu.Lock()
			for i, t := range txts {
				if i >= 3 {
					break
				}
				if len(t) > 100 {
					t = t[:100] + "…"
				}
				rec.TXT = append(rec.TXT, t)
			}
			mu.Unlock()
		}
	}()
	wg.Wait()
	rec.LookupMs = round2(float64(time.Since(start).Microseconds()) / 1000.0)
	if len(rec.A) == 0 && len(rec.AAAA) == 0 {
		rec.Error = "未解析到 A / AAAA 记录"
	}
	return rec
}

func inspectDomainTLS(ctx context.Context, proxyState ProxyState, host string, port int) DomainTLSInfo {
	info := DomainTLSInfo{Enabled: true}
	tCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()

	// Use ProxyAwareHTTPClient via a HEAD/GET request so system proxy / TUN paths work transparently
	client := ProxyAwareHTTPClient(proxyState, 3500*time.Millisecond)
	defer closeHTTPClient(client)

	target := fmt.Sprintf("https://%s", net.JoinHostPort(host, strconv.Itoa(port)))
	req, err := http.NewRequestWithContext(tCtx, http.MethodHead, target, nil)
	if err == nil {
		req.Header.Set("User-Agent", "NetLens/1.0")
		resp, doErr := client.Do(req)
		if doErr == nil {
			defer resp.Body.Close()
			if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
				fillTLSState(&info, resp.TLS, true)
				return info
			}
		} else {
			info.Error = simplifyNetErr(doErr)
		}
	}

	// Fallback: direct TLS dial (unverified peek only to diagnose self-signed / MITM / expired certs)
	d := &net.Dialer{Timeout: 2500 * time.Millisecond}
	rawConn, err := d.DialContext(tCtx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		if info.Error == "" {
			info.Error = simplifyNetErr(err)
		}
		return info
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // Diagnostic peek only when verified HTTP handshake failed
	})
	defer tlsConn.Close()
	_ = tlsConn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	if err := tlsConn.HandshakeContext(tCtx); err != nil {
		if info.Error == "" {
			info.Error = simplifyNetErr(err)
		}
		return info
	}
	cs := tlsConn.ConnectionState()
	fillTLSState(&info, &cs, false)
	if info.MITMHint == "" && info.Error != "" {
		info.MITMHint = "系统信任校验未通过（可能存在自签名证书、过期证书或抓包/企业代理拦截）"
	}
	return info
}

func fillTLSState(info *DomainTLSInfo, cs *tls.ConnectionState, verified bool) {
	info.Verified = verified
	info.Version = tlsVersionString(cs.Version)
	info.CipherSuite = tls.CipherSuiteName(cs.CipherSuite)
	info.ALPN = cs.NegotiatedProtocol
	if len(cs.PeerCertificates) > 0 {
		cert := cs.PeerCertificates[0]
		info.SubjectCN = cert.Subject.CommonName
		if len(cert.Issuer.Organization) > 0 {
			info.IssuerOrg = cert.Issuer.Organization[0]
		} else {
			info.IssuerOrg = cert.Issuer.CommonName
		}
		info.NotBefore = cert.NotBefore.Format("2006-01-02")
		info.NotAfter = cert.NotAfter.Format("2006-01-02")
		info.DaysRemaining = int(time.Until(cert.NotAfter).Hours() / 24)
		info.SANCount = len(cert.DNSNames) + len(cert.IPAddresses)
		if hint := detectMITMIssuer(info.IssuerOrg, cert.Issuer.CommonName); hint != "" {
			info.MITMHint = hint
		}
	}
}

func detectMITMIssuer(issuerOrg, commonName string) string {
	combined := strings.ToLower(issuerOrg + " " + commonName)
	for _, kw := range []string{"charles", "mitmproxy", "fiddler", "portswigger", "burp", "proxyman", "zscaler", "netskope", "fortinet", "sangfor"} {
		if strings.Contains(combined, kw) {
			return fmt.Sprintf("检测到代理/抓包中间人根证书 (%s)", fallbackStr(issuerOrg, commonName))
		}
	}
	return ""
}

func probeDomainHTTP(ctx context.Context, client *http.Client, targetURL, path, label string) DomainPathProbe {
	res := DomainPathProbe{
		Path:  path,
		Label: label,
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
		DNSStart: func(_ httptrace.DNSStartInfo) { dnsStart = time.Now() },
		DNSDone: func(info httptrace.DNSDoneInfo) {
			if !dnsStart.IsZero() {
				dnsMs = float64(time.Since(dnsStart).Microseconds()) / 1000.0
			}
			if len(info.Addrs) > 0 {
				remoteIP = info.Addrs[0].IP.String()
			}
		},
		ConnectStart: func(_, _ string) { tcpStart = time.Now() },
		ConnectDone: func(_, addr string, err error) {
			if !tcpStart.IsZero() {
				tcpMs = float64(time.Since(tcpStart).Microseconds()) / 1000.0
			}
			if err == nil && remoteIP == "" {
				if h, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
					remoteIP = h
				}
			}
		},
		TLSHandshakeStart: func() { tlsStart = time.Now() },
		TLSHandshakeDone: func(_ tls.ConnectionState, _ error) {
			if !tlsStart.IsZero() {
				tlsMs = float64(time.Since(tlsStart).Microseconds()) / 1000.0
			}
		},
		GotFirstResponseByte: func() { firstByteAt = time.Now() },
	}

	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	resp, err := client.Do(req)
	res.TotalMs = round2(float64(time.Since(startAll).Microseconds()) / 1000.0)
	res.DNSMs = round2(dnsMs)
	res.TCPMs = round2(tcpMs)
	res.TLSMs = round2(tlsMs)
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
	res.Protocol = resp.Proto
	res.AltSvc = resp.Header.Get("Alt-Svc")
	res.SupportsH3 = strings.Contains(strings.ToLower(res.AltSvc), "h3")
	res.Success = resp.StatusCode >= 200 && resp.StatusCode < 500
	return res
}

func summarizeDomainInspect(rep DomainInspectReport) string {
	var parts []string
	if len(rep.DNS.A) > 0 {
		parts = append(parts, fmt.Sprintf("A 记录 %d 条（耗时 %.0f ms）", len(rep.DNS.A), rep.DNS.LookupMs))
	} else if rep.DNS.Error != "" {
		parts = append(parts, rep.DNS.Error)
	}
	if rep.TLS.Enabled {
		if rep.TLS.Verified {
			parts = append(parts, fmt.Sprintf("%s 证书有效（剩余 %d 天）", rep.TLS.Version, rep.TLS.DaysRemaining))
		} else {
			parts = append(parts, "TLS 证书校验异常")
		}
	}
	if len(rep.Probes) > 0 && rep.Probes[0].Success {
		parts = append(parts, fmt.Sprintf("%s HTTP %d (%.0f ms)", rep.Probes[0].Label, rep.Probes[0].StatusCode, rep.Probes[0].TotalMs))
	}
	return strings.Join(parts, " · ")
}
