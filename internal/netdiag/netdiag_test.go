package netdiag

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"netlens/internal/wifi"
)

func TestParseScutilProxy(t *testing.T) {
	sample := `<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
    1 : 169.254/16
  }
  FTPPassive : 1
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
  SOCKSEnable : 1
  SOCKSPort : 7891
  SOCKSProxy : 127.0.0.1
}`
	got := parseScutilProxy(sample)
	if !got.HTTPEnable || got.HTTPProxy != "127.0.0.1" || got.HTTPPort != 7890 {
		t.Fatalf("unexpected HTTP proxy parse: %+v", got)
	}
	if !got.SOCKSEnable || got.SOCKSPort != 7891 {
		t.Fatalf("unexpected SOCKS proxy parse: %+v", got)
	}
	if len(got.Exceptions) != 2 || got.Exceptions[0] != "*.local" {
		t.Fatalf("unexpected exceptions: %+v", got.Exceptions)
	}
}

func TestParseScutilNCAndDNS(t *testing.T) {
	ncOut := `Available network connection services in the current set (*=enabled):
* (Disconnected)   00000000-0000-4000-8000-000000000001 VPN (com.example.vpn) "Example VPN"                   [VPN:com.example.vpn]
* (Connected)      00000000-0000-4000-8000-000000000002 VPN (com.loon.Loon) "Loon for Mac"                   [VPN:com.loon.Loon]
`
	vpns := parseScutilNC(ncOut)
	if len(vpns) != 2 || !vpns[1].Connected || vpns[1].BundleID != "com.loon.Loon" || vpns[1].Name != "Loon for Mac" {
		t.Fatalf("unexpected scutil --nc parse: %+v", vpns)
	}

	dnsOut := `DNS configuration

resolver #1
  nameserver[0] : 198.19.0.3
  if_index : 25 (utun4)
  flags    : Request A records

resolver #2
  domain   : local
`
	servers, iface := parseScutilDNS(dnsOut)
	if len(servers) != 1 || servers[0] != "198.19.0.3" || iface != "utun4" {
		t.Fatalf("unexpected scutil --dns parse: servers=%v iface=%q", servers, iface)
	}
	if !IsFakeIP(servers[0]) {
		t.Fatalf("expected 198.19.0.3 to be identified as Fake-IP")
	}
}

func TestParseIPConfigAndNetstat(t *testing.T) {
	pktOut := `op = BOOTREPLY
yiaddr = 192.168.1.11
subnet_mask (ip): 255.255.255.0
router (ip_mult): {192.168.1.1}
domain_name_server (ip_mult): {192.168.1.1, 223.5.5.5}
`
	ip, mask, gw, dns := parseIPConfigPacket(pktOut)
	if ip != "192.168.1.11" || mask != "255.255.255.0" || gw != "192.168.1.1" || len(dns) != 2 {
		t.Fatalf("unexpected ipconfig parse: ip=%s mask=%s gw=%s dns=%v", ip, mask, gw, dns)
	}

	netstatOut := `Routing tables
Internet:
Destination        Gateway            Flags               Netif Expire
default            link#25            UCSg                utun4
default            192.168.1.1        UGScIg              en0
`
	physIf, physGW := parseNetstatPhysicalDefault(netstatOut, "en0")
	if physIf != "en0" || physGW != "192.168.1.1" {
		t.Fatalf("unexpected netstat parse: %s %s", physIf, physGW)
	}
}

func TestParsePingAndDNSWireFormat(t *testing.T) {
	pingOut := `PING 223.5.5.5 (223.5.5.5): 56 data bytes
64 bytes from 223.5.5.5: icmp_seq=0 ttl=50 time=39.740 ms
64 bytes from 223.5.5.5: icmp_seq=1 ttl=50 time=39.727 ms

--- 223.5.5.5 ping statistics ---
2 packets transmitted, 2 packets received, 0.0% packet loss
round-trip min/avg/max/stddev = 39.727/39.733/39.740/0.007 ms`
	st := parsePingOutput(pingOut, "223.5.5.5", "ISP", 2)
	if !st.Success || st.Received != 2 || st.TTL != 50 || st.AvgMs != 39.733 {
		t.Fatalf("unexpected ping parse: %+v", st)
	}

	// Build query and synthesize matching response
	q := buildDNSQueryPacket(0x1234, "www.baidu.com")
	if len(q) < 17 {
		t.Fatalf("query packet too short: %d", len(q))
	}
	resp := append([]byte{}, q...)
	resp[2] = 0x81
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT = 1
	// Answer RR using name compression pointer 0xC00C
	ans := []byte{
		0xC0, 0x0C,
		0x00, 0x01, // A
		0x00, 0x01, // IN
		0x00, 0x00, 0x00, 0x3C, // TTL 60
		0x00, 0x04, // RDLEN 4
		110, 242, 68, 66,
	}
	resp = append(resp, ans...)
	ip, err := parseDNSAResponse(resp, 0x1234)
	if err != nil || ip != "110.242.68.66" {
		t.Fatalf("DNS parse failed: ip=%q err=%v", ip, err)
	}
}

func TestAdvisorRootCauses(t *testing.T) {
	baseWiFi := wifi.WiFiReport{
		Interface: wifi.InterfaceInfo{Connected: true, PowerOn: true, Band: "5GHz", Channel: 36, RSSI: -52, Noise: -94},
		Band5:     wifi.BandAnalysis{CurrentChannel: 36, CurrentScore: 95, BestChannel: 36, BestScore: 95},
	}

	// Scenario 1: Dead leftover system proxy
	deadProxyDiag := DiagReport{
		Proxy: ProxyState{
			Mode: ProxyModeSystem,
			Routing: RoutingInfo{
				PhysicalInterface: "en0",
				PhysicalService:   "Wi-Fi",
				PhysicalGateway:   "192.168.1.1",
			},
			SystemProxy: SystemProxyInfo{
				HTTPEnable:    true,
				HTTPProxy:     "127.0.0.1",
				HTTPPort:      7890,
				Reachable:     false,
				DeadProxyHint: "系统 HTTP 代理指向 127.0.0.1:7890，但该端口当前无程序监听",
			},
		},
		GatewayPing: PingStats{Success: true, AvgMs: 2.1},
		PhysISPPing: PingStats{Success: true, AvgMs: 18.0},
	}
	scores, root, advice := Evaluate(baseWiFi, deadProxyDiag)
	if root.Severity != "critical" || root.Category != "proxy" || scores.Proxy > 30 {
		t.Fatalf("expected critical proxy root cause, got %+v scores=%+v", root, scores)
	}
	if len(advice) == 0 || advice[0].ActionID != "disable_dead_proxy" {
		t.Fatalf("expected disable_dead_proxy action, got %+v", advice)
	}

	// Scenario 2: Domestic traffic mistakenly proxied (slow proxy vs fast physical)
	slowDomDiag := DiagReport{
		Proxy: ProxyState{
			Mode: ProxyModeTUN,
			Routing: RoutingInfo{
				PhysicalInterface: "en0",
				PhysicalGateway:   "192.168.1.1",
			},
		},
		GatewayPing:    PingStats{Success: true, AvgMs: 2.0},
		PhysISPPing:    PingStats{Success: true, AvgMs: 20.0},
		SystemDNSCheck: DNSResult{Success: true, LatencyMs: 12.0},
		HTTPProbes: []HTTPProbeResult{
			{URL: "https://www.baidu.com", Path: "physical_direct", Category: "domestic", Success: true, TotalMs: 45},
			{URL: "https://www.baidu.com", Path: "system_proxy", Category: "domestic", Success: true, TotalMs: 410},
			{URL: "https://www.gstatic.com/generate_204", Path: "system_proxy", Category: "global", Success: true, TotalMs: 220},
		},
	}
	_, root2, _ := Evaluate(baseWiFi, slowDomDiag)
	if root2.Category != "proxy" || root2.Severity != "warning" {
		t.Fatalf("expected warning proxy split-route issue, got %+v", root2)
	}
}

func TestParseNetworkQualityJSON(t *testing.T) {
	raw := []byte(`{
		"base_rtt": 45.2,
		"dl_throughput": 325000000,
		"ul_throughput": 48000000,
		"responsiveness": 920.5,
		"interface_name": "en0"
	}`)
	res, ok := parseNetworkQualityJSON(raw, "default")
	if !ok {
		t.Fatal("expected valid parse")
	}
	if res.DownloadMbps != 325 || res.UploadMbps != 48 || res.ResponsivenessRPM != 920.5 {
		t.Fatalf("unexpected speed result: %+v", res)
	}
}

func TestLiveDarwinPhysicalBypassSmoke(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	state := InspectProxy(ctx)
	if state.Routing.PhysicalInterface == "" {
		t.Fatalf("expected non-empty PhysicalInterface on macOS")
	}

	// Verify PhysicalDialer binds to physical interface and reaches 223.5.5.5:53 directly
	dialer := PhysicalDialer(state.Routing.PhysicalInterface, 3*time.Second, "")
	conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort("223.5.5.5", "53"))
	if err != nil {
		t.Logf("live physical TCP dial skipped/errored (offline?): %v", err)
		return
	}
	_ = conn.Close()
}

func TestDedupeClientLabels(t *testing.T) {
	got := dedupeClientLabels([]string{"Loon for Mac", "Loon", "Loon for Mac", "Clash"})
	if len(got) != 2 || got[0] != "Loon for Mac" || got[1] != "Clash" {
		t.Fatalf("unexpected dedupeClientLabels result: %v", got)
	}
}

func TestParseSTUNBindingResponse(t *testing.T) {
	req, txID, err := buildSTUNBindingRequest()
	if err != nil || len(req) != 20 {
		t.Fatalf("buildSTUNBindingRequest failed: %v", err)
	}

	// Synthesize RFC 5389 Binding Success Response with XOR-MAPPED-ADDRESS for 203.0.113.42
	resp := make([]byte, 32)
	binary.BigEndian.PutUint16(resp[0:2], 0x0101)
	binary.BigEndian.PutUint16(resp[2:4], 12)
	binary.BigEndian.PutUint32(resp[4:8], stunMagicCookie)
	copy(resp[8:20], txID[:])

	// Attribute header: type 0x0020, len 8
	binary.BigEndian.PutUint16(resp[20:22], 0x0020)
	binary.BigEndian.PutUint16(resp[22:24], 8)
	resp[24] = 0x00
	resp[25] = 0x01 // IPv4
	binary.BigEndian.PutUint16(resp[26:28], 12345^uint16(stunMagicCookie>>16))
	cookie := make([]byte, 4)
	binary.BigEndian.PutUint32(cookie, stunMagicCookie)
	rawIP := []byte{203, 0, 113, 42}
	for i := 0; i < 4; i++ {
		resp[28+i] = rawIP[i] ^ cookie[i]
	}

	ip, err := parseSTUNBindingResponse(resp, txID)
	if err != nil || ip != "203.0.113.42" {
		t.Fatalf("expected 203.0.113.42, got %q err=%v", ip, err)
	}
}

func TestLeakEvaluations(t *testing.T) {
	proxyExit := ExitIPInfo{Success: true, IP: "203.0.113.10", Country: "Hong Kong", CountryCode: "HK", ISP: "Example Cloud"}
	physExit := ExitIPInfo{Success: true, IP: "198.51.100.2", Country: "China", CountryCode: "CN", ISP: "China Telecom"}

	// DNS Leak: China Telecom DNS while proxy is HK
	dnsLeaked := evaluateDNSLeak(true, false, proxyExit, physExit, []DNSResolverInfo{
		{IP: "198.51.100.53", Geo: "China - China Telecom"},
	}, &DNSResolverInfo{IP: "198.51.100.53", Geo: "China - China Telecom"})
	if dnsLeaked.Status != "leaked" {
		t.Fatalf("expected DNS leak, got %+v", dnsLeaked)
	}

	// DNS Safe: Cloudflare resolver
	dnsSafe := evaluateDNSLeak(true, true, proxyExit, physExit, []DNSResolverInfo{
		{IP: "192.0.2.53", Geo: "United States - Cloudflare, Inc."},
	}, &DNSResolverInfo{IP: "198.51.100.53", Geo: "China - China Telecom"})
	if dnsSafe.Status != "safe" {
		t.Fatalf("expected DNS safe, got %+v", dnsSafe)
	}

	// STUN Leak: STUN returns physical IP
	stunLeaked := evaluateSTUNLeak(true, proxyExit, physExit, "198.51.100.2", "stun.l.google.com:19302", "198.51.100.2")
	if stunLeaked.Status != "leaked" {
		t.Fatalf("expected STUN leak, got %+v", stunLeaked)
	}

	// STUN Blocked -> safe
	stunBlocked := evaluateSTUNLeak(true, proxyExit, physExit, "", "", "198.51.100.2")
	if stunBlocked.Status != "safe" || !stunBlocked.SystemSTUNBlocked {
		t.Fatalf("expected blocked STUN to be safe, got %+v", stunBlocked)
	}

	// IPv6 Bypass Leak: IPv6 shows CN while IPv4 is HK
	ipv6Leaked := evaluateIPv6Leak(true, proxyExit, physExit, ExitIPInfo{
		Success: true, IP: "2001:db8:123::1", Country: "China", CountryCode: "CN", ISP: "China Telecom",
	})
	if ipv6Leaked.Status != "leaked" {
		t.Fatalf("expected IPv6 leak, got %+v", ipv6Leaked)
	}
}

func TestGatewayJitterThresholdsHomeWiFi(t *testing.T) {
	baseWiFi := wifi.WiFiReport{
		Interface: wifi.InterfaceInfo{Connected: true, PowerOn: true, Band: "5GHz", Channel: 165, ChannelWidth: 20, RSSI: -58, Noise: -95},
		Band5:     wifi.BandAnalysis{CurrentChannel: 165, CurrentWidth: 20, TargetWidth: 20, CurrentScore: 95, BestChannel: 165, BestScore: 95},
	}
	hasAdvice := func(advice []AdviceItem, id string) bool {
		for _, a := range advice {
			if a.ID == id {
				return true
			}
		}
		return false
	}
	makeDiag := func(avg, jitter, loss float64) DiagReport {
		return DiagReport{
			Proxy: ProxyState{
				Mode:    ProxyModeNone,
				Routing: RoutingInfo{PhysicalInterface: "en0", PhysicalGateway: "192.168.1.1"},
			},
			GatewayPing:    PingStats{Success: true, Target: "192.168.1.1", AvgMs: avg, JitterMs: jitter, LossPct: loss},
			PhysISPPing:    PingStats{Success: true, AvgMs: 22.0, LossPct: 0},
			SystemDNSCheck: DNSResult{Success: true, LatencyMs: 12.0},
		}
	}

	// Normal home Wi-Fi / repeater values should NOT warn or penalize LAN score
	for _, tc := range []struct {
		avg, jitter, loss float64
	}{
		{13.3, 18.9, 0},
		{22.0, 22.0, 0},
	} {
		scores, _, advice := Evaluate(baseWiFi, makeDiag(tc.avg, tc.jitter, tc.loss))
		if hasAdvice(advice, "gateway_jitter") {
			t.Fatalf("unexpected gateway_jitter warning for normal home Wi-Fi (avg=%.1f, jitter=%.1f): %+v", tc.avg, tc.jitter, advice)
		}
		if scores.LANAndISP != 100 {
			t.Fatalf("expected LANAndISP=100 for avg=%.1f jitter=%.1f, got %d", tc.avg, tc.jitter, scores.LANAndISP)
		}
	}

	// Cases that SHOULD trigger gateway_jitter warning
	for _, tc := range []struct {
		name              string
		avg, jitter, loss float64
	}{
		{"highAvg", 36.0, 5.0, 0},
		{"midAvgHighJitter", 18.0, 28.0, 0},
		{"veryHighJitter", 12.0, 38.0, 0},
		{"gatewayLoss", 8.0, 3.0, 20.0},
	} {
		_, _, advice := Evaluate(baseWiFi, makeDiag(tc.avg, tc.jitter, tc.loss))
		if !hasAdvice(advice, "gateway_jitter") {
			t.Fatalf("%s: expected gateway_jitter warning for avg=%.1f jitter=%.1f loss=%.1f", tc.name, tc.avg, tc.jitter, tc.loss)
		}
	}
}
