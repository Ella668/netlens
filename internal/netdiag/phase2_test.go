package netdiag

import (
	"context"
	"fmt"
	"testing"
	"time"

	"netlens/internal/wifi"
)

func TestDNSHijackEvaluation(t *testing.T) {
	// NXDOMAIN hijacked by ISP advertising page
	nxBad := evaluateDNSHijackProbe("netlens-nx-1234.com", "nxdomain", "114.115.116.117", "", "", "")
	if nxBad.Status != "hijacked" {
		t.Fatalf("expected hijacked NXDOMAIN, got %+v", nxBad)
	}

	nxClean := evaluateDNSHijackProbe("netlens-nx-1234.com", "nxdomain", "", "DNS 返回错误码 3", "", "")
	if nxClean.Status != "clean" {
		t.Fatalf("expected clean NXDOMAIN, got %+v", nxClean)
	}

	// Private IP returned for public domain -> hijacked
	privBad := evaluateDNSHijackProbe("www.baidu.com", "consistency", "192.168.1.1", "", "110.242.68.66", "")
	if privBad.Status != "hijacked" {
		t.Fatalf("expected hijacked private IP, got %+v", privBad)
	}

	// Poisoned global domain
	poisoned := evaluateDNSHijackProbe("www.google.com", "consistency", "1.2.3.4", "", "142.250.190.4", "")
	if poisoned.Status != "poisoned" {
		t.Fatalf("expected poisoned google.com, got %+v", poisoned)
	}

	// Matching /16 subnet -> clean
	clean := evaluateDNSHijackProbe("www.baidu.com", "consistency", "110.242.68.3", "", "110.242.68.66", "")
	if clean.Status != "clean" {
		t.Fatalf("expected clean same /16, got %+v", clean)
	}
}

func TestDomainNormalizeAndMITM(t *testing.T) {
	h, p, u, tlsOn := normalizeInspectTarget("github.com")
	if h != "github.com" || p != 443 || u != "https://github.com" || !tlsOn {
		t.Fatalf("unexpected normalize for github.com: host=%s port=%d url=%s tls=%v", h, p, u, tlsOn)
	}

	h2, p2, _, tls2 := normalizeInspectTarget("http://192.168.1.1:8080/status")
	if h2 != "192.168.1.1" || p2 != 8080 || tls2 {
		t.Fatalf("unexpected normalize for http URL: host=%s port=%d tls=%v", h2, p2, tls2)
	}

	if hint := detectMITMIssuer("Charles Proxy CA", ""); hint == "" {
		t.Fatalf("expected Charles Proxy MITM detection")
	}
	if hint := detectMITMIssuer("DigiCert Inc", "DigiCert Global G2 TLS RSA SHA256 2020 CA1"); hint != "" {
		t.Fatalf("unexpected MITM hint for DigiCert: %q", hint)
	}
}

func TestPublicWiFiEvaluation(t *testing.T) {
	matrixAllOK := []PortMatrixItem{
		{Name: "HTTP", Proto: "TCP", Port: 80, Reachable: true},
		{Name: "HTTPS", Proto: "TCP", Port: 443, Reachable: true},
	}
	safe := evaluatePublicWiFi("en0", wifi.InterfaceInfo{SSID: "Home5G", Security: "WPA3 Personal"}, false, "", "放行", false, "可信", matrixAllOK)
	if safe.OverallGrade != "safe" || safe.SecurityGrade != "safe" {
		t.Fatalf("expected safe grade, got %+v", safe)
	}

	matrixBlocked := []PortMatrixItem{
		{Name: "HTTP", Proto: "TCP", Port: 80, Reachable: true},
		{Name: "SSH", Proto: "TCP", Port: 22, Reachable: false},
		{Name: "DoT", Proto: "TCP", Port: 853, Reachable: false},
		{Name: "STUN", Proto: "UDP", Port: 3478, Reachable: false},
	}
	risk := evaluatePublicWiFi("en0", wifi.InterfaceInfo{SSID: "Airport_Free", Security: "Open"}, true, "http://login.local", "需要门户登录", false, "", matrixBlocked)
	if risk.OverallGrade != "risk" || !risk.CaptivePortal || risk.SecurityGrade != "danger" {
		t.Fatalf("expected risk grade for Open+Captive, got %+v", risk)
	}
}

func TestEgressClassification(t *testing.T) {
	ipType, _ := classifyISPType("DigitalOcean, LLC")
	if ipType != "datacenter" {
		t.Fatalf("expected datacenter for DigitalOcean, got %q", ipType)
	}
	ipType2, _ := classifyISPType("Chunghwa Telecom Co., Ltd.")
	if ipType2 != "residential" {
		t.Fatalf("expected residential for Chunghwa Telecom, got %q", ipType2)
	}

	stOpenAI, _ := classifyServiceResponse("OpenAI API", 401, "", nil)
	if stOpenAI != "reachable" {
		t.Fatalf("expected OpenAI 401 to be reachable, got %q", stOpenAI)
	}
	stOpenAIBlocked, _ := classifyServiceResponse("OpenAI API", 403, `{"error":"unsupported_country_region_territory"}`, nil)
	if stOpenAIBlocked != "restricted" {
		t.Fatalf("expected OpenAI 403 to be restricted, got %q", stOpenAIBlocked)
	}
}

func TestLANSpeedServerAndLoopbackClient(t *testing.T) {
	srv := &LANSpeedServer{}
	info := srv.Start(0) // ephemeral port via fallback? wait: port <= 0 defaults to 18999; verify clean stop
	if !info.Running || info.Port <= 0 {
		t.Fatalf("expected LANSpeedServer to start cleanly, got %+v", info)
	}
	defer srv.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	proxyState := ProxyState{
		Routing: RoutingInfo{PhysicalInterface: "en0"},
	}
	wifiIface := wifi.InterfaceInfo{Connected: true, TxRate: 1200}

	rep := RunLANSpeedTest(ctx, proxyState, wifiIface, LANSpeedOptions{
		Mode:        "netlens",
		Target:      fmt.Sprintf("127.0.0.1:%d", info.Port),
		DurationSec: 2,
		Streams:     2,
	})
	if rep.Error != "" {
		t.Fatalf("LAN loopback speed test failed: %s", rep.Error)
	}
	if rep.DownloadMbps <= 0 || rep.UploadMbps <= 0 || rep.RTTMs <= 0 {
		t.Fatalf("expected positive Download/Upload/RTT, got %+v", rep)
	}
	t.Logf("Loopback LAN Speed: DL=%.1f Mbps UL=%.1f Mbps RTT=%.2f ms", rep.DownloadMbps, rep.UploadMbps, rep.RTTMs)
}
