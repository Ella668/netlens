package netdiag

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"netlens/internal/wifi"
)

// PortMatrixItem represents an outbound firewall reachability test for one common protocol port.
type PortMatrixItem struct {
	Name      string  `json:"name"`
	Proto     string  `json:"proto"`
	Port      int     `json:"port"`
	Target    string  `json:"target"`
	Reachable bool    `json:"reachable"`
	LatencyMs float64 `json:"latencyMs"`
	Note      string  `json:"note"`
}

// PublicWiFiReport summarizes Captive Portal, Wi-Fi encryption, TLS interception, and firewall port matrix checks.
type PublicWiFiReport struct {
	Timestamp       time.Time        `json:"timestamp"`
	Interface       string           `json:"interface"`
	SSID            string           `json:"ssid"`
	Security        string           `json:"security"`
	SecurityGrade   string           `json:"securityGrade"` // "safe" | "warn" | "danger"
	CaptivePortal   bool             `json:"captivePortal"`
	PortalURL       string           `json:"portalUrl,omitempty"`
	PortalDetail    string           `json:"portalDetail"`
	TLSIntercepted  bool             `json:"tlsIntercepted"`
	TLSDetail       string           `json:"tlsDetail"`
	PortMatrix      []PortMatrixItem `json:"portMatrix"`
	OverallGrade    string           `json:"overallGrade"` // "safe" | "caution" | "risk"
	Summary         string           `json:"summary"`
	Recommendations []string         `json:"recommendations"`
}

// RunPublicWiFiCheck inspects public Wi-Fi security directly over the physical interface.
func RunPublicWiFiCheck(ctx context.Context, proxyState ProxyState, wifiIface wifi.InterfaceInfo) PublicWiFiReport {
	physIface := proxyState.Routing.PhysicalInterface
	if physIface == "" {
		physIface = wifiIface.InterfaceName
	}
	if physIface == "" {
		physIface = "en0"
	}

	var (
		captive       bool
		portalURL     string
		portalDetail  string
		tlsBad        bool
		tlsDetail     string
		matrix        []PortMatrixItem
		wg            sync.WaitGroup
	)

	wg.Add(3)
	go func() {
		defer wg.Done()
		captive, portalURL, portalDetail = checkCaptivePortal(ctx, physIface)
	}()
	go func() {
		defer wg.Done()
		tlsBad, tlsDetail = checkPhysicalTLSInterception(ctx, physIface)
	}()
	go func() {
		defer wg.Done()
		matrix = probeOutboundPortMatrix(ctx, physIface)
	}()
	wg.Wait()

	return evaluatePublicWiFi(physIface, wifiIface, captive, portalURL, portalDetail, tlsBad, tlsDetail, matrix)
}

func checkCaptivePortal(ctx context.Context, physIface string) (bool, string, string) {
	client := PhysicalHTTPClient(physIface, 2800*time.Millisecond, "223.5.5.5")
	defer closeHTTPClient(client)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://captive.apple.com/hotspot-detect.html", nil)
	if err != nil {
		return false, "", "门户探测构造失败"
	}
	req.Header.Set("User-Agent", "CaptiveNetworkSupport/1.0 wispr")

	resp, err := client.Do(req)
	if err != nil {
		// Fallback check using MIUI 204
		req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://connect.rom.miui.com/generate_204", nil)
		resp2, err2 := client.Do(req2)
		if err2 != nil {
			return false, "", "无法连接门户探测点（可能处于离线或受限内网）"
		}
		defer resp2.Body.Close()
		if resp2.StatusCode >= 300 && resp2.StatusCode < 400 {
			loc := resp2.Header.Get("Location")
			return true, loc, "检测到 HTTP 门户重定向（需先登录认证）"
		}
		return false, "", "未检测到强制登录门户（HTTP 204 放行）"
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	bodyStr := string(bodyBytes)

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := resp.Header.Get("Location")
		return true, loc, "检测到 Captive Portal 重定向，需在认证页登录后才可上网"
	}
	if resp.StatusCode == 200 && strings.Contains(bodyStr, "Success") {
		return false, "", "无需网页认证，已直接放行外网 HTTP"
	}
	return true, "http://captive.apple.com", fmt.Sprintf("HTTP 响应被替换为自定义内容（状态 %d），可能存在门户认证页", resp.StatusCode)
}

func checkPhysicalTLSInterception(ctx context.Context, physIface string) (bool, string) {
	dialer := PhysicalDialer(physIface, 2400*time.Millisecond, "223.5.5.5")
	tCtx, cancel := context.WithTimeout(ctx, 2600*time.Millisecond)
	defer cancel()

	rawConn, err := dialer.DialContext(tCtx, "tcp4", "www.baidu.com:443")
	if err != nil {
		return false, "HTTPS 443 直连不可达，暂无法校验 TLS 证书链"
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName: "www.baidu.com",
		MinVersion: tls.VersionTLS12,
	})
	defer tlsConn.Close()
	_ = tlsConn.SetDeadline(time.Now().Add(2200 * time.Millisecond))
	if err := tlsConn.HandshakeContext(tCtx); err != nil {
		return true, fmt.Sprintf("物理直连 TLS 证书校验失败（疑似企业审计/中间人拦截）: %s", simplifyNetErr(err))
	}
	cs := tlsConn.ConnectionState()
	if len(cs.PeerCertificates) > 0 && len(cs.PeerCertificates[0].Issuer.Organization) > 0 {
		issuer := cs.PeerCertificates[0].Issuer.Organization[0]
		if hint := detectMITMIssuer(issuer, cs.PeerCertificates[0].Issuer.CommonName); hint != "" {
			return true, hint
		}
		return false, fmt.Sprintf("TLS 证书链完整受信任（签发机构：%s）", issuer)
	}
	return false, "TLS 证书链完整受信任"
}

func probeOutboundPortMatrix(ctx context.Context, physIface string) []PortMatrixItem {
	type spec struct {
		name   string
		proto  string
		port   int
		target string
	}
	specs := []spec{
		{name: "HTTP 明文网页", proto: "TCP", port: 80, target: "captive.apple.com:80"},
		{name: "HTTPS 加密网页", proto: "TCP", port: 443, target: "223.5.5.5:443"},
		{name: "DoT 加密 DNS", proto: "TCP", port: 853, target: "223.5.5.5:853"},
		{name: "SSH 远程终端", proto: "TCP", port: 22, target: "github.com:22"},
		{name: "UDP STUN / P2P", proto: "UDP", port: 3478, target: "stun.miwifi.com:3478"},
		{name: "NTP 网络校时", proto: "UDP", port: 123, target: "ntp.aliyun.com:123"},
	}

	dialer := PhysicalDialer(physIface, 1600*time.Millisecond, "223.5.5.5")
	out := make([]PortMatrixItem, len(specs))
	var wg sync.WaitGroup

	for i, sp := range specs {
		wg.Add(1)
		go func(idx int, s spec) {
			defer wg.Done()
			item := PortMatrixItem{
				Name:   s.name,
				Proto:  s.proto,
				Port:   s.port,
				Target: s.target,
			}
			pCtx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
			defer cancel()

			start := time.Now()
			if s.proto == "TCP" {
				conn, err := dialer.DialContext(pCtx, "tcp4", s.target)
				item.LatencyMs = round2(float64(time.Since(start).Microseconds()) / 1000.0)
				if err == nil {
					_ = conn.Close()
					item.Reachable = true
					item.Note = "放行"
				} else {
					item.Note = "被拦截或超时 (" + simplifyNetErr(err) + ")"
				}
				out[idx] = item
				return
			}

			if s.port == 3478 {
				ip, err := probeSingleSTUN(pCtx, dialer, s.target)
				item.LatencyMs = round2(float64(time.Since(start).Microseconds()) / 1000.0)
				if err == nil && ip != "" {
					item.Reachable = true
					item.Note = "UDP 放行"
				} else {
					item.Note = "UDP 可能受限"
				}
				out[idx] = item
				return
			}

			// Minimal 48-byte NTP v3 client query
			conn, err := dialer.DialContext(pCtx, "udp4", s.target)
			if err != nil {
				item.Note = simplifyNetErr(err)
				out[idx] = item
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
			req := make([]byte, 48)
			req[0] = 0x1B
			if _, wErr := conn.Write(req); wErr == nil {
				buf := make([]byte, 48)
				if n, rErr := conn.Read(buf); rErr == nil && n >= 48 {
					item.Reachable = true
					item.LatencyMs = round2(float64(time.Since(start).Microseconds()) / 1000.0)
					item.Note = "UDP 放行"
				} else {
					item.Note = "UDP 无响应"
				}
			}
			out[idx] = item
		}(i, sp)
	}
	wg.Wait()
	return out
}

func gradeWiFiSecurity(sec string) (grade, desc string) {
	low := strings.ToLower(strings.TrimSpace(sec))
	switch {
	case low == "" || low == "unknown":
		return "warn", "未能读取加密协议"
	case strings.Contains(low, "open") || low == "none":
		return "danger", "开放无加密 Wi-Fi（空口明文风险）"
	case strings.Contains(low, "wep"):
		return "danger", "老旧 WEP 弱加密（极易被破解）"
	case strings.Contains(low, "wpa3"):
		return "safe", "WPA3 高强度加密"
	case strings.Contains(low, "wpa2"):
		return "safe", "WPA2 安全加密"
	default:
		return "warn", sec
	}
}

func evaluatePublicWiFi(
	physIface string,
	wifiIface wifi.InterfaceInfo,
	captive bool,
	portalURL, portalDetail string,
	tlsBad bool,
	tlsDetail string,
	matrix []PortMatrixItem,
) PublicWiFiReport {
	secGrade, secNote := gradeWiFiSecurity(wifiIface.Security)
	overall := "safe"
	var recs []string

	if secGrade == "danger" || tlsBad {
		overall = "risk"
	} else if secGrade == "warn" || captive {
		overall = "caution"
	}

	blockedCount := 0
	for _, m := range matrix {
		if !m.Reachable {
			blockedCount++
		}
	}
	if blockedCount >= 3 && overall == "safe" {
		overall = "caution"
	}

	if secGrade == "danger" {
		recs = append(recs, fmt.Sprintf("当前热点加密状态为「%s」，请勿在未开启 VPN/代理加密隧道时登录网银或传输敏感密码。", secNote))
	}
	if captive {
		recs = append(recs, "当前 Wi-Fi 存在 Captive Portal 认证页：请先在浏览器完成门户登录，再开启代理/VPN 隧道。")
	}
	if tlsBad {
		recs = append(recs, "检测到物理直连 TLS 证书校验异常，当前网络可能存在 HTTPS 审计或中间人劫持，建议立即断开或全程走可信加密隧道。")
	}
	if blockedCount > 0 {
		recs = append(recs, fmt.Sprintf("当前热点屏蔽或限制了 %d 个常见出向端口（如 SSH 22 / DoT 853 / UDP 3478），若远程开发或代理连不上可改走 TCP 443。", blockedCount))
	}
	if len(recs) == 0 {
		recs = append(recs, "当前无线加密、外网直连放行与 TLS 证书链均正常，未发现门户劫持或中间人特征。")
	}

	summary := fmt.Sprintf("加密：%s · 门户：%s · 出向放行 %d/%d 端口",
		secNote,
		func() string {
			if captive {
				return "需登录认证"
			}
			return "无拦截"
		}(),
		len(matrix)-blockedCount, len(matrix),
	)

	return PublicWiFiReport{
		Timestamp:       time.Now(),
		Interface:       physIface,
		SSID:            wifiIface.SSID,
		Security:        fallbackStr(wifiIface.Security, secNote),
		SecurityGrade:   secGrade,
		CaptivePortal:   captive,
		PortalURL:       portalURL,
		PortalDetail:    portalDetail,
		TLSIntercepted:  tlsBad,
		TLSDetail:       tlsDetail,
		PortMatrix:      matrix,
		OverallGrade:    overall,
		Summary:         summary,
		Recommendations: recs,
	}
}
