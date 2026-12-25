package netdiag

import (
	"encoding/binary"
	"testing"
	"time"

	"netlens/internal/wifi"
)

func TestParseNettopAndLsof(t *testing.T) {
	csv := `,bytes_in,bytes_out,
com.loon.Loon.L.4816,52442942,4836226,
OneDrive.4848,49551,114298786,
Google Chrome H.1365,17501337,607800,
`
	prev := parseNettopCSV(csv)
	if len(prev) != 3 {
		t.Fatalf("expected 3 processes, got %d", len(prev))
	}
	if prev[4816].Name != "com.loon.Loon.L" || prev[4816].BytesIn != 52442942 {
		t.Fatalf("unexpected multi-dot parse for 4816: %+v", prev[4816])
	}

	csv2 := `,bytes_in,bytes_out,
com.loon.Loon.L.4816,54442942,5036226,
OneDrive.4848,40000,114298786,
Google Chrome H.1365,17501337,607800,
`
	cur := parseNettopCSV(csv2)

	lsofOut := "p4816\ncLoon\nn192.168.50.117:51000->1.1.1.1:443\nn192.168.50.117:51001->1.1.1.1:443\nn192.168.50.117:51002->8.8.8.8:443\np4848\ncOneDrive\nn192.168.50.117:52000->13.107.42.14:443\n"
	conns := parseLsofFieldOutput(lsofOut)
	if conns[4816].Count != 3 || len(conns[4816].Remotes) != 2 {
		t.Fatalf("unexpected lsof parse for 4816: %+v", conns[4816])
	}

	snap := buildTrafficSnapshot(1, prev, cur, 2.0, conns)
	if snap.TotalRxPerSec != 1000000 || snap.TotalTxPerSec != 100000 {
		t.Fatalf("unexpected total rates (and negative delta must clamp to 0): rx=%v tx=%v", snap.TotalRxPerSec, snap.TotalTxPerSec)
	}
	if len(snap.Processes) == 0 || snap.Processes[0].PID != 4816 || !snap.Processes[0].IsProxyProcess {
		t.Fatalf("expected Loon (4816) ranked #1 and marked IsProxyProcess: %+v", snap.Processes)
	}
}

func TestNATParsingAndEvaluation(t *testing.T) {
	req, txID, err := buildSTUNBindingRequest()
	if err != nil || len(req) != 20 {
		t.Fatalf("buildSTUNBindingRequest failed: %v", err)
	}

	resp := make([]byte, 32)
	binary.BigEndian.PutUint16(resp[0:2], 0x0101)
	binary.BigEndian.PutUint16(resp[2:4], 12)
	binary.BigEndian.PutUint32(resp[4:8], stunMagicCookie)
	copy(resp[8:20], txID[:])
	binary.BigEndian.PutUint16(resp[20:22], 0x0020)
	binary.BigEndian.PutUint16(resp[22:24], 8)
	resp[25] = 0x01
	const mappedPort = 54321
	binary.BigEndian.PutUint16(resp[26:28], uint16(mappedPort)^uint16(stunMagicCookie>>16))
	cookie := make([]byte, 4)
	binary.BigEndian.PutUint32(cookie, stunMagicCookie)
	rawIP := []byte{203, 0, 113, 99}
	for i := 0; i < 4; i++ {
		resp[28+i] = rawIP[i] ^ cookie[i]
	}

	ip, port, err := parseSTUNBindingAddrPort(resp, txID)
	if err != nil || ip != "203.0.113.99" || port != mappedPort {
		t.Fatalf("expected 203.0.113.99:%d, got %s:%d err=%v", mappedPort, ip, port, err)
	}

	// Cone NAT + Double NAT + CGNAT hops
	hopsDoubleCG := []NATHopInfo{
		{Hop: 1, IP: "192.168.50.1", Scope: "private"},
		{Hop: 2, IP: "192.168.1.1", Scope: "private"},
		{Hop: 3, IP: "100.64.12.1", Scope: "cgnat"},
		{Hop: 4, IP: "202.96.1.1", Scope: "public"},
	}
	cone := evaluateNATReport("en0", "192.168.50.117", "192.168.50.1", hopsDoubleCG, []stunMappingResult{
		{server: "s1", srvIP: "1.1.1.1", pubIP: "203.0.113.99", port: 54321},
		{server: "s2", srvIP: "8.8.8.8", pubIP: "203.0.113.99", port: 54321},
	})
	if cone.NATType != "cone_nat" || !cone.DoubleNAT || !cone.CGNATDetected || cone.NATGrade != "moderate" {
		t.Fatalf("unexpected Cone+DoubleNAT+CGNAT report: %+v", cone)
	}

	// Symmetric NAT
	sym := evaluateNATReport("en0", "192.168.50.117", "192.168.50.1", hopsDoubleCG[:1], []stunMappingResult{
		{server: "s1", srvIP: "1.1.1.1", pubIP: "203.0.113.99", port: 54321},
		{server: "s2", srvIP: "8.8.8.8", pubIP: "203.0.113.99", port: 54999},
	})
	if sym.NATType != "symmetric_nat" || sym.NATGrade != "strict" || sym.DoubleNAT {
		t.Fatalf("unexpected Symmetric NAT report: %+v", sym)
	}
}

func TestWiFiRoamEventDetection(t *testing.T) {
	now := time.Now()
	s1 := WiFiRoamSample{Seq: 1, Timestamp: now, Connected: true, BSSID: "aa:bb:cc:dd:ee:01", Band: "5GHz", Channel: 149, RSSI: -58}
	ev, streak, emitted := detectRoamEvent(1, nil, &s1, 0, false)
	if ev != nil || streak != 0 || emitted {
		t.Fatalf("expected no event on initial strong sample")
	}

	// 4 consecutive weak ticks -> sticky_client
	prev := &s1
	for seq := 2; seq <= 5; seq++ {
		cur := WiFiRoamSample{Seq: seq, Timestamp: now, Connected: true, BSSID: "aa:bb:cc:dd:ee:01", Band: "5GHz", Channel: 149, RSSI: -79}
		ev, streak, emitted = detectRoamEvent(seq, prev, &cur, streak, emitted)
		prev = &cur
		if seq < 5 && ev != nil {
			t.Fatalf("did not expect sticky event before 4th weak tick (seq=%d)", seq)
		}
		if seq == 5 {
			if ev == nil || ev.Type != "sticky_client" || !cur.StickyWarn || !emitted {
				t.Fatalf("expected sticky_client event on 4th weak tick, got ev=%+v sticky=%v", ev, cur.StickyWarn)
			}
		}
	}

	// Roaming to closer BSSID resets streak & emits roam_bssid
	roamed := WiFiRoamSample{Seq: 6, Timestamp: now, Connected: true, BSSID: "aa:bb:cc:dd:ee:02", Band: "5GHz", Channel: 36, RSSI: -50}
	ev, streak, emitted = detectRoamEvent(6, prev, &roamed, streak, emitted)
	if ev == nil || ev.Type != "roam_bssid" || streak != 0 || emitted {
		t.Fatalf("expected roam_bssid event, got %+v", ev)
	}

	// Dropping from 5GHz to 2.4GHz on same BSSID -> band_drop_24g
	dropped := WiFiRoamSample{Seq: 7, Timestamp: now, Connected: true, BSSID: "aa:bb:cc:dd:ee:02", Band: "2.4GHz", Channel: 6, RSSI: -62}
	ev, _, _ = detectRoamEvent(7, &roamed, &dropped, 0, false)
	if ev == nil || ev.Type != "band_drop_24g" {
		t.Fatalf("expected band_drop_24g event, got %+v", ev)
	}
}

func TestRFCoexistenceEvaluation(t *testing.T) {
	scActive := scutilRFState{USBDesenseSupported: true, USBDesenseActive: true, BluetoothAudioInUse: true}

	// 5GHz is immune -> clear
	rep5 := evaluateRFCoexistence(
		wifi.InterfaceInfo{Connected: true, PowerOn: true, Band: "5GHz", Noise: -95, RSSI: -55, SNR: 40},
		scActive,
		[]string{"USB3.0 Hub"},
	)
	if rep5.Affected || rep5.Status != "clear" {
		t.Fatalf("expected 5GHz clear, got %+v", rep5)
	}

	// 2.4GHz with high noise floor + USB3 -> warning & advisor integration
	rep24Warn := evaluateRFCoexistence(
		wifi.InterfaceInfo{Connected: true, PowerOn: true, Band: "2.4GHz", Noise: -78, RSSI: -64, SNR: 14},
		scActive,
		[]string{"USB3.0 Hub"},
	)
	if !rep24Warn.Affected || rep24Warn.Status != "warning" {
		t.Fatalf("expected 2.4GHz warning, got %+v", rep24Warn)
	}

	// 2.4GHz with clean noise floor -> advisory, not affected
	rep24Adv := evaluateRFCoexistence(
		wifi.InterfaceInfo{Connected: true, PowerOn: true, Band: "2.4GHz", Noise: -92, RSSI: -55, SNR: 37},
		scActive,
		nil,
	)
	if rep24Adv.Affected || rep24Adv.Status != "advisory" {
		t.Fatalf("expected 2.4GHz advisory only, got %+v", rep24Adv)
	}

	// Verify Advisor deducts score & adds advice when RFCoex.Affected=true
	w := wifi.WiFiReport{
		Interface: wifi.InterfaceInfo{Connected: true, PowerOn: true, Band: "2.4GHz", Channel: 6, RSSI: -64, Noise: -78, SNR: 14},
		Band24:    wifi.BandAnalysis{CurrentChannel: 6, CurrentScore: 85, BestChannel: 6, BestScore: 85},
	}
	dClean := DiagReport{
		Proxy:          ProxyState{Mode: ProxyModeNone, Routing: RoutingInfo{PhysicalInterface: "en0", PhysicalGateway: "192.168.1.1"}},
		GatewayPing:    PingStats{Success: true, AvgMs: 4},
		PhysISPPing:    PingStats{Success: true, AvgMs: 18},
		SystemDNSCheck: DNSResult{Success: true, LatencyMs: 10},
	}
	sBase, _, _ := Evaluate(w, dClean)
	dRF := dClean
	dRF.RFCoex = &rep24Warn
	sRF, _, advRF := Evaluate(w, dRF)
	if sRF.WiFi >= sBase.WiFi {
		t.Fatalf("expected RFCoex warning to lower WiFi score (%d vs %d)", sRF.WiFi, sBase.WiFi)
	}
	foundRFAdvice := false
	for _, a := range advRF {
		if a.ID == "rf_coex_24g" {
			foundRFAdvice = true
		}
	}
	if !foundRFAdvice {
		t.Fatalf("expected rf_coex_24g advice item, got %+v", advRF)
	}
}
