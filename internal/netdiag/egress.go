package netdiag

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ServiceProbeItem summarizes availability and latency of a key online service over the active route.
type ServiceProbeItem struct {
	Name       string  `json:"name"`
	Category   string  `json:"category"` // "core" | "dev" | "ai" | "media"
	URL        string  `json:"url"`
	Status     string  `json:"status"` // "reachable" | "restricted" | "unreachable"
	StatusCode int     `json:"statusCode"`
	LatencyMs  float64 `json:"latencyMs"`
	Detail     string  `json:"detail"`
}

// EgressQualityReport summarizes active exit IP type (ISP vs datacenter) and service reachability matrix.
type EgressQualityReport struct {
	Timestamp       time.Time          `json:"timestamp"`
	ProxyModeLabel  string             `json:"proxyModeLabel"`
	ExitIP          ExitIPInfo         `json:"exitIp"`
	IPType          string             `json:"ipType"` // "residential" | "datacenter" | "cdn" | "unknown"
	IPTypeLabel     string             `json:"ipTypeLabel"`
	CloudflareColo  string             `json:"cloudflareColo,omitempty"`
	CloudflareLoc   string             `json:"cloudflareLoc,omitempty"`
	Services        []ServiceProbeItem `json:"services"`
	ReachableCount  int                `json:"reachableCount"`
	RestrictedCount int                `json:"restrictedCount"`
	Summary         string             `json:"summary"`
}

// RunEgressQualityCheck inspects the active route's exit IP type and tests reachability across key AI/dev/media services.
func RunEgressQualityCheck(ctx context.Context, proxyState ProxyState) EgressQualityReport {
	client := ProxyAwareHTTPClient(proxyState, 3800*time.Millisecond)
	defer closeHTTPClient(client)

	type svcSpec struct {
		name     string
		category string
		url      string
	}
	specs := []svcSpec{
		{name: "Cloudflare Edge", category: "core", url: "https://www.cloudflare.com/cdn-cgi/trace"},
		{name: "Google", category: "core", url: "https://www.gstatic.com/generate_204"},
		{name: "GitHub", category: "dev", url: "https://github.com"},
		{name: "YouTube", category: "media", url: "https://www.youtube.com/generate_204"},
		{name: "OpenAI API", category: "ai", url: "https://api.openai.com/v1/models"},
		{name: "Anthropic Claude", category: "ai", url: "https://api.anthropic.com/v1/messages"},
		{name: "Netflix", category: "media", url: "https://www.netflix.com/title/80018499"},
	}

	var (
		exitIP   ExitIPInfo
		cfColo   string
		cfLoc    string
		services = make([]ServiceProbeItem, len(specs))
		wg       sync.WaitGroup
	)

	wg.Add(1)
	go func() {
		defer wg.Done()
		exitIP = fetchExitIP(ctx, client, "https://api-ipv4.ip.sb/geoip", "https://1.1.1.1/cdn-cgi/trace")
	}()

	for i, sp := range specs {
		wg.Add(1)
		go func(idx int, s svcSpec) {
			defer wg.Done()
			pCtx, cancel := context.WithTimeout(ctx, 3800*time.Millisecond)
			defer cancel()

			req, err := http.NewRequestWithContext(pCtx, http.MethodGet, s.url, nil)
			if err != nil {
				services[idx] = ServiceProbeItem{Name: s.name, Category: s.category, URL: s.url, Status: "unreachable", Detail: err.Error()}
				return
			}
			req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36")

			start := time.Now()
			resp, doErr := client.Do(req)
			latMs := round2(float64(time.Since(start).Microseconds()) / 1000.0)
			if doErr != nil {
				status, detail := classifyServiceResponse(s.name, 0, "", doErr)
				services[idx] = ServiceProbeItem{
					Name:      s.name,
					Category:  s.category,
					URL:       s.url,
					Status:    status,
					LatencyMs: latMs,
					Detail:    detail,
				}
				return
			}
			defer resp.Body.Close()
			bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			bodyStr := string(bodyBytes)

			if s.name == "Cloudflare Edge" && resp.StatusCode == 200 {
				for _, line := range strings.Split(bodyStr, "\n") {
					if strings.HasPrefix(line, "colo=") {
						cfColo = strings.TrimSpace(strings.TrimPrefix(line, "colo="))
					} else if strings.HasPrefix(line, "loc=") {
						cfLoc = strings.TrimSpace(strings.TrimPrefix(line, "loc="))
					}
				}
			}

			status, detail := classifyServiceResponse(s.name, resp.StatusCode, bodyStr, nil)
			services[idx] = ServiceProbeItem{
				Name:       s.name,
				Category:   s.category,
				URL:        s.url,
				Status:     status,
				StatusCode: resp.StatusCode,
				LatencyMs:  latMs,
				Detail:     detail,
			}
		}(i, sp)
	}
	wg.Wait()

	ipType, ipTypeLabel := classifyISPType(exitIP.ISP)
	reach, restrict := 0, 0
	for _, s := range services {
		switch s.Status {
		case "reachable":
			reach++
		case "restricted":
			restrict++
		}
	}

	summary := fmt.Sprintf("当前出口 %s（%s · %s），测试 %d 项常用服务：%d 项可用，%d 项受风控/地区限制。",
		fallbackStr(exitIP.IP, "-"), fallbackStr(exitIP.Country, "未知"), ipTypeLabel, len(services), reach, restrict)

	return EgressQualityReport{
		Timestamp:       time.Now(),
		ProxyModeLabel:  proxyState.ModeLabel,
		ExitIP:          exitIP,
		IPType:          ipType,
		IPTypeLabel:     ipTypeLabel,
		CloudflareColo:  cfColo,
		CloudflareLoc:   cfLoc,
		Services:        services,
		ReachableCount:  reach,
		RestrictedCount: restrict,
		Summary:         summary,
	}
}

func classifyISPType(isp string) (ipType, label string) {
	low := strings.ToLower(strings.TrimSpace(isp))
	if low == "" {
		return "unknown", "未知网络类型"
	}
	for _, kw := range []string{
		"cloudflare", "akamai", "fastly", "cdn",
	} {
		if strings.Contains(low, kw) {
			return "cdn", "CDN / 边缘网络"
		}
	}
	for _, kw := range []string{
		"amazon", "aws", "google cloud", "microsoft", "azure", "digitalocean",
		"vultr", "linode", "hetzner", "ovh", "oracle", "alibaba", "tencent",
		"choopa", "m247", "leaseweb", "datacamp", "xtom", "misaka", "zenlayer",
		"dmit", "bandwagon", "racknerd", "server", "hosting", "cloud", "vps", "datacenter",
	} {
		if strings.Contains(low, kw) {
			return "datacenter", "机房 / 云主机 IP（易触发风控）"
		}
	}
	for _, kw := range []string{
		"telecom", "unicom", "mobile", "cmcc", "comcast", "verizon", "at&t",
		"ntt", "kddi", "softbank", "hinet", "chunghwa", "pccw", "hkbn", "singtel",
		"starhub", "broadband", "fiber", "communications", "residential",
	} {
		if strings.Contains(low, kw) {
			return "residential", "家宽 / 运营商原生 IP"
		}
	}
	return "unknown", "普通商业 / 运营商 ASN"
}

func classifyServiceResponse(name string, statusCode int, bodySnippet string, err error) (status, detail string) {
	if err != nil {
		return "unreachable", simplifyNetErr(err)
	}
	lowBody := strings.ToLower(bodySnippet)

	if strings.Contains(name, "OpenAI") {
		if statusCode == 200 || statusCode == 401 {
			return "reachable", fmt.Sprintf("地区放行（HTTP %d）", statusCode)
		}
		if statusCode == 403 || statusCode == 451 || strings.Contains(lowBody, "unsupported_country") || strings.Contains(lowBody, "cf-mitigated") {
			return "restricted", fmt.Sprintf("受地区或风控限制（HTTP %d）", statusCode)
		}
	}
	if strings.Contains(name, "Claude") {
		if statusCode == 200 || statusCode == 400 || statusCode == 401 || statusCode == 405 {
			return "reachable", fmt.Sprintf("地区放行（HTTP %d）", statusCode)
		}
		if statusCode == 403 || statusCode == 451 {
			return "restricted", fmt.Sprintf("受地区或风控限制（HTTP %d）", statusCode)
		}
	}
	if strings.Contains(name, "Netflix") {
		if statusCode >= 200 && statusCode < 400 {
			return "reachable", "非自制剧/服务可访问"
		}
		if statusCode == 403 || statusCode == 404 {
			return "restricted", fmt.Sprintf("版权区限制或仅限自制剧（HTTP %d）", statusCode)
		}
	}

	if statusCode >= 200 && statusCode < 400 {
		return "reachable", fmt.Sprintf("正常连通（HTTP %d）", statusCode)
	}
	if statusCode == 403 || statusCode == 429 || statusCode == 451 {
		return "restricted", fmt.Sprintf("被目标站点限流/风控（HTTP %d）", statusCode)
	}
	return "unreachable", fmt.Sprintf("HTTP %d", statusCode)
}
