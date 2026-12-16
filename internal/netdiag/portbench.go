package netdiag

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DiscoveredProxyPort describes a listening local HTTP/SOCKS proxy port detected on this Mac.
type DiscoveredProxyPort struct {
	Address string `json:"address"`
	Scheme  string `json:"scheme"` // "http" | "socks5"
	Port    int    `json:"port"`
	Process string `json:"process"`
	Source  string `json:"source"` // "system_proxy" | "lsof" | "common_port"
}

// ProxyPortSpec defines one target path or proxy endpoint to benchmark.
type ProxyPortSpec struct {
	Label string `json:"label"`
	URL   string `json:"url"` // "direct" | "system" | "http://127.0.0.1:7890" | "socks5://127.0.0.1:7891"
}

// ProxyPortBenchResult records the HTTP handshake & TTFB timing through one proxy port/path.
type ProxyPortBenchResult struct {
	Label      string  `json:"label"`
	URL        string  `json:"url"`
	Success    bool    `json:"success"`
	StatusCode int     `json:"statusCode"`
	TCPMs      float64 `json:"tcpMs"`
	TLSMs      float64 `json:"tlsMs"`
	TTFBMs     float64 `json:"ttfbMs"`
	TotalMs    float64 `json:"totalMs"`
	Error      string  `json:"error,omitempty"`
}

// ProxyPortBenchReport summarizes a concurrent benchmark across direct, system/TUN, and local proxy ports.
type ProxyPortBenchReport struct {
	Timestamp    time.Time              `json:"timestamp"`
	TargetURL    string                 `json:"targetUrl"`
	Results      []ProxyPortBenchResult `json:"results"`
	FastestLabel string                 `json:"fastestLabel"`
	Summary      string                 `json:"summary"`
}

// DiscoverProxyPorts inspects system proxy config, listening localhost TCP sockets (`lsof`),
// and well-known macOS proxy client ports (Clash/Mihomo/Loon/Surge/V2Ray/Sing-box).
func DiscoverProxyPorts(ctx context.Context, proxyState ProxyState) []DiscoveredProxyPort {
	lsofCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	lsofOut, _ := runCmd(lsofCtx, "lsof", "-nP", "-iTCP", "-sTCP:LISTEN")
	cancel()
	portProc := parseLsofListeningPorts(string(lsofOut))

	found := make(map[int]DiscoveredProxyPort)
	add := func(port int, scheme, proc, source string) {
		if port <= 0 {
			return
		}
		if existing, ok := found[port]; ok {
			if existing.Process == "" && proc != "" {
				existing.Process = proc
				found[port] = existing
			}
			return
		}
		if proc == "" {
			proc = portProc[port]
		}
		found[port] = DiscoveredProxyPort{
			Address: fmt.Sprintf("127.0.0.1:%d", port),
			Scheme:  scheme,
			Port:    port,
			Process: fallbackStr(proc, "本地监听端口"),
			Source:  source,
		}
	}

	sp := proxyState.SystemProxy
	if sp.HTTPSEnable && sp.HTTPSPort > 0 {
		add(sp.HTTPSPort, "http", "", "system_proxy")
	}
	if sp.HTTPEnable && sp.HTTPPort > 0 {
		add(sp.HTTPPort, "http", "", "system_proxy")
	}
	if sp.SOCKSEnable && sp.SOCKSPort > 0 {
		add(sp.SOCKSPort, "socks5", "", "system_proxy")
	}

	knownPorts := []struct {
		port   int
		scheme string
		hint   string
	}{
		{7890, "http", "Clash / Mihomo"},
		{7891, "socks5", "Clash SOCKS5"},
		{7897, "http", "Clash Verge"},
		{6152, "http", "Surge HTTP"},
		{6153, "socks5", "Surge SOCKS5"},
		{7222, "http", "Loon HTTP"},
		{7221, "socks5", "Loon SOCKS5"},
		{1080, "socks5", "SOCKS5 代理"},
		{1081, "http", "HTTP 代理"},
		{1086, "socks5", "Shadowsocks"},
		{1087, "http", "Shadowsocks/V2Ray"},
		{10808, "socks5", "v2rayN / Xray"},
		{10809, "http", "v2rayN / Xray"},
		{20170, "socks5", "v2rayA"},
		{20171, "http", "v2rayA"},
		{8080, "http", "本地 HTTP 代理"},
		{8118, "http", "Privoxy"},
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, kp := range knownPorts {
		wg.Add(1)
		go func(p int, scheme, hint string) {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p), 180*time.Millisecond)
			if err != nil {
				return
			}
			_ = conn.Close()
			mu.Lock()
			proc := portProc[p]
			if proc == "" {
				proc = hint
			}
			add(p, scheme, proc, "common_port")
			mu.Unlock()
		}(kp.port, kp.scheme, kp.hint)
	}
	wg.Wait()

	// Also include any listening port owned by known proxy processes discovered in lsof
	for port, proc := range portProc {
		low := strings.ToLower(proc)
		if strings.Contains(low, "clash") || strings.Contains(low, "mihomo") ||
			strings.Contains(low, "loon") || strings.Contains(low, "surge") ||
			strings.Contains(low, "stash") || strings.Contains(low, "sing-box") ||
			strings.Contains(low, "xray") || strings.Contains(low, "v2ray") {
			add(port, "http", proc, "lsof")
		}
	}

	out := make([]DiscoveredProxyPort, 0, len(found))
	for _, v := range found {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Port < out[j].Port
	})
	return out
}

func parseLsofListeningPorts(out string) map[int]string {
	res := make(map[int]string)
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 9 || fields[0] == "COMMAND" {
			continue
		}
		proc := fields[0]
		// Find field containing ":" before "(LISTEN)"
		nameField := ""
		for _, f := range fields {
			if strings.Contains(f, ":") && !strings.HasPrefix(f, "0x") {
				nameField = f
			}
		}
		if nameField == "" {
			continue
		}
		idx := strings.LastIndex(nameField, ":")
		if idx < 0 {
			continue
		}
		port, err := strconv.Atoi(nameField[idx+1:])
		if err != nil || port <= 0 {
			continue
		}
		if _, exists := res[port]; !exists {
			res[port] = proc
		}
	}
	return res
}

// BenchmarkProxyPorts concurrently tests targetURL across physical direct, system/TUN, and arbitrary proxy URLs.
func BenchmarkProxyPorts(ctx context.Context, proxyState ProxyState, targetURL string, specs []ProxyPortSpec) ProxyPortBenchReport {
	if strings.TrimSpace(targetURL) == "" {
		targetURL = "https://www.gstatic.com/generate_204"
	}
	physIface := proxyState.Routing.PhysicalInterface
	if physIface == "" {
		physIface = "en0"
	}

	if len(specs) == 0 {
		specs = []ProxyPortSpec{
			{Label: "物理宽带直连 (绕过代理)", URL: "direct"},
			{Label: "系统默认 / TUN 路径", URL: "system"},
		}
		for _, p := range DiscoverProxyPorts(ctx, proxyState) {
			specs = append(specs, ProxyPortSpec{
				Label: fmt.Sprintf("%s (%s://%s)", p.Process, p.Scheme, p.Address),
				URL:   fmt.Sprintf("%s://%s", p.Scheme, p.Address),
			})
		}
	}

	results := make([]ProxyPortBenchResult, len(specs))
	var wg sync.WaitGroup
	for i, sp := range specs {
		wg.Add(1)
		go func(idx int, s ProxyPortSpec) {
			defer wg.Done()
			results[idx] = benchSinglePort(ctx, proxyState, physIface, targetURL, s)
		}(i, sp)
	}
	wg.Wait()

	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Success != results[j].Success {
			return results[i].Success
		}
		return results[i].TotalMs < results[j].TotalMs
	})

	fastest := ""
	summary := "所有对比端口均未能访问目标地址，请检查网络或代理节点状态。"
	for _, r := range results {
		if r.Success {
			fastest = r.Label
			summary = fmt.Sprintf("在 %d 项对比中，最快路径为「%s」（总耗时 %.0f ms，TTFB %.0f ms）。",
				len(results), r.Label, r.TotalMs, r.TTFBMs)
			break
		}
	}

	return ProxyPortBenchReport{
		Timestamp:    time.Now(),
		TargetURL:    targetURL,
		Results:      results,
		FastestLabel: fastest,
		Summary:      summary,
	}
}

func benchSinglePort(ctx context.Context, proxyState ProxyState, physIface, targetURL string, spec ProxyPortSpec) ProxyPortBenchResult {
	var client *http.Client
	switch spec.URL {
	case "", "direct":
		client = PhysicalHTTPClient(physIface, 4*time.Second, "223.5.5.5")
	case "system":
		client = ProxyAwareHTTPClient(proxyState, 4*time.Second)
	default:
		parsed, err := url.Parse(strings.TrimSpace(spec.URL))
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https" && parsed.Scheme != "socks5" && parsed.Scheme != "socks5h") || parsed.Host == "" {
			return ProxyPortBenchResult{
				Label: spec.Label,
				URL:   spec.URL,
				Error: "代理 URL 格式无效（支持 http:// 或 socks5://）",
			}
		}
		tr := &http.Transport{
			Proxy:               http.ProxyURL(parsed),
			ForceAttemptHTTP2:   true,
			DisableKeepAlives:   true,
			MaxIdleConns:        0,
			IdleConnTimeout:     1 * time.Second,
			TLSHandshakeTimeout: 4 * time.Second,
		}
		client = &http.Client{
			Transport: tr,
			Timeout:   4 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	defer closeHTTPClient(client)

	probe := probeSingleHTTP(ctx, client, spec.Label, targetURL, spec.URL, "bench")
	return ProxyPortBenchResult{
		Label:      spec.Label,
		URL:        spec.URL,
		Success:    probe.Success,
		StatusCode: probe.StatusCode,
		TCPMs:      probe.TCPMs,
		TLSMs:      probe.TLSMs,
		TTFBMs:     probe.TTFBMs,
		TotalMs:    probe.TotalMs,
		Error:      probe.Error,
	}
}
