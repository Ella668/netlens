package netdiag

import (
	"testing"

	"netlens/internal/wifi"
)

func TestParseAWDLInspectors(t *testing.T) {
	ifOut := `awdl0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	ether be:f3:d6:dd:18:4d
	status: active`
	st := parseAWDLIfconfig(ifOut)
	if !st.Exists || !st.Up || !st.Running || !st.Active {
		t.Fatalf("expected active awdl0 state, got %+v", st)
	}

	ifMissing := `ifconfig: interface awdl0 does not exist`
	stMissing := parseAWDLIfconfig(ifMissing)
	if stMissing.Exists || stMissing.Active {
		t.Fatalf("expected missing awdl0 state, got %+v", stMissing)
	}

	if mode := parseDiscoverableMode("Everyone\n"); mode != "Everyone" {
		t.Fatalf("expected Everyone, got %q", mode)
	}
	if mode := parseDiscoverableMode("Contacts Only"); mode != "Contacts Only" {
		t.Fatalf("expected Contacts Only, got %q", mode)
	}
	if mode := parseDiscoverableMode("Error: Domain not found"); mode != "Unknown" {
		t.Fatalf("expected Unknown, got %q", mode)
	}

	scOut := `<dictionary> {
  AWDLRealTimeMode : TRUE
  AirPlay : FALSE
  BluetoothAudioInUse : FALSE
}`
	rt, ap := parseScutilAWDL(scOut)
	if !rt || ap {
		t.Fatalf("expected realTime=true airPlay=false, got rt=%v ap=%v", rt, ap)
	}

	netOut := `Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll
awdl0      1500  <Link#13>   be:f3:d6:dd:18:4d     5689     0    1081820   336562     0  500119256     0
awdl0      1500  fe80::bcf3: fe80:d::bcf3:d6ff     5689     -    1081820   336562     -  500119256     -`
	inP, outP := parseNetstatAWDLPackets(netOut)
	if inP != 5689 || outP != 336562 {
		t.Fatalf("expected 5689/336562 packets, got %d/%d", inP, outP)
	}
}

func TestParseAWDLPingSamples(t *testing.T) {
	pingOut := `PING 192.168.50.1 (192.168.50.1): 56 data bytes
64 bytes from 192.168.50.1: icmp_seq=0 ttl=64 time=4.222 ms
64 bytes from 192.168.50.1: icmp_seq=1 ttl=64 time=15.628 ms
Request timeout for icmp_seq 2
64 bytes from 192.168.50.1: icmp_seq=3 ttl=64 time=42.886 ms
64 bytes from 192.168.50.1: icmp_seq=4 ttl=64 time=4.100 ms

--- 192.168.50.1 ping statistics ---
5 packets transmitted, 4 packets received, 20.0% packet loss`

	samples := parseAWDLPingSamples(pingOut, 5)
	if len(samples) != 5 {
		t.Fatalf("expected 5 samples, got %d", len(samples))
	}
	if samples[0] != 4.22 || samples[2] != -1 || samples[3] != 42.89 {
		t.Fatalf("unexpected parsed samples: %v", samples)
	}
}

func TestEvaluateAWDLImpactScenarios(t *testing.T) {
	ifaceState := AWDLInterfaceState{Exists: true, Up: true, Running: true, Active: true, DiscoverableMode: "Everyone"}
	wifiIface := wifi.InterfaceInfo{Connected: true, PowerOn: true, Band: "5GHz", Channel: 165, ChannelWidth: 20}

	// 1. Negligible impact: baseline ~4ms, active ~4.5ms with zero spikes -> ignored
	baseClean := make([]float64, 25)
	actClean := make([]float64, 25)
	for i := 0; i < 25; i++ {
		baseClean[i] = 4.2
		actClean[i] = 4.6
	}
	bStats := summarizePhaseSamples(baseClean, 0)
	aStats := summarizePhaseSamples(actClean, bStats.MedianMs)
	repNeg := evaluateAWDLImpact(ifaceState, wifiIface, 149, "192.168.50.1", "ICMP", bStats, aStats)
	if repNeg.Affected || repNeg.Status != "negligible" || repNeg.RecommendedChannel != 0 {
		t.Fatalf("expected negligible/unaffected, got %+v", repNeg)
	}

	// 2. Significant periodic off-channel spikes during active AWDL browse
	actSpiky := []float64{
		4.6, 15.6, 4.2, 4.1, 30.0,
		4.3, 20.9, 4.9, 4.3, 39.7,
		4.4, 29.9, 4.2, 4.3, 42.9,
		4.2, 31.6, 4.3, 4.2, 51.1,
		4.1, 42.1, 4.0, 4.4, 62.3,
	}
	aSpikyStats := summarizePhaseSamples(actSpiky, bStats.MedianMs)
	repSig := evaluateAWDLImpact(ifaceState, wifiIface, 149, "192.168.50.1", "ICMP", bStats, aSpikyStats)
	if !repSig.Affected || repSig.Status != "affected" || repSig.RecommendedChannel != 149 {
		t.Fatalf("expected affected with ch 149, got %+v", repSig)
	}
	if repSig.ImpactLevel != "significant" {
		t.Fatalf("expected significant impact level, got %q", repSig.ImpactLevel)
	}

	// 3. Already continuously spiking during both Phase 1 & Phase 2 (e.g. active AirPlay/Sidecar)
	baseAlreadySpiking := []float64{
		4.2, 4.9, 4.4, 4.3, 32.0,
		4.1, 4.2, 4.8, 35.1, 4.5,
		4.2, 4.1, 4.7, 38.2, 4.3,
		4.1, 4.4, 4.2, 44.0, 4.2,
		4.2, 4.8, 4.1, 48.0, 4.3,
	}
	bAlready := summarizePhaseSamples(baseAlreadySpiking, 0)
	actAlready := summarizePhaseSamples(actSpiky, bAlready.MedianMs)
	ifaceRT := ifaceState
	ifaceRT.RealTimeMode = true
	repRT := evaluateAWDLImpact(ifaceRT, wifiIface, 149, "192.168.50.1", "ICMP", bAlready, actAlready)
	if !repRT.Affected || repRT.RecommendedChannel != 149 {
		t.Fatalf("expected already-spiking AWDL to be detected, got %+v", repRT)
	}

	// 4. Consistently slow/noisy network with NO AWDL delta (60ms -> 62ms) must NOT false-positive
	baseSlow := make([]float64, 25)
	actSlow := make([]float64, 25)
	for i := 0; i < 25; i++ {
		baseSlow[i] = 60.0 + float64(i%3)
		actSlow[i] = 61.5 + float64(i%3)
	}
	bSlow := summarizePhaseSamples(baseSlow, 0)
	aSlow := summarizePhaseSamples(actSlow, bSlow.MedianMs)
	repSlow := evaluateAWDLImpact(ifaceState, wifiIface, 149, "192.168.50.1", "ICMP", bSlow, aSlow)
	if repSlow.Affected {
		t.Fatalf("expected noisy network with no delta not to false-positive, got %+v", repSlow)
	}
}

func TestAdvisorAWDLIntegration(t *testing.T) {
	hasAdvice := func(advice []AdviceItem, id string) bool {
		for _, a := range advice {
			if a.ID == id {
				return true
			}
		}
		return false
	}

	baseWiFi := wifi.WiFiReport{
		Interface: wifi.InterfaceInfo{Connected: true, PowerOn: true, Band: "5GHz", Channel: 36, ChannelWidth: 80, RSSI: -52, Noise: -94},
		Band5: wifi.BandAnalysis{
			CurrentChannel:       36,
			CurrentWidth:         80,
			TargetWidth:          80,
			CurrentScore:         92,
			BestChannel:          36,
			BestScore:            92,
			AWDLRecommended:      false,
			AWDLRecommendedWidth: 80,
		},
	}

	baseDiag := DiagReport{
		Proxy:          ProxyState{Mode: ProxyModeNone, Routing: RoutingInfo{PhysicalInterface: "en0", PhysicalGateway: "192.168.1.1"}},
		GatewayPing:    PingStats{Success: true, AvgMs: 4.5},
		PhysISPPing:    PingStats{Success: true, AvgMs: 18.0},
		SystemDNSCheck: DNSResult{Success: true, LatencyMs: 10.0},
		AWDL: &AWDLReport{
			Status:             "negligible",
			ImpactLevel:        "negligible",
			Affected:           false,
			AWDLSocialChannel:  149,
			RecommendedChannel: 0,
			Title:              "隔空投送对本机 Wi-Fi 影响极小，无需调整",
		},
	}

	// Negligible AWDL -> zero penalty & zero advice
	scoresNeg, _, adviceNeg := Evaluate(baseWiFi, baseDiag)
	if hasAdvice(adviceNeg, "awdl_channel_conflict") {
		t.Fatalf("expected no awdl_channel_conflict advice when negligible, got %+v", adviceNeg)
	}

	// Affected AWDL -> deducts WiFi score & emits awdl_channel_conflict without duplicate switch_5g_channel
	wifiWith149 := baseWiFi
	wifiWith149.Band5.BestChannel = 149
	wifiWith149.Band5.BestScore = 88
	wifiWith149.Band5.ShouldSwitch = true
	wifiWith149.Band5.AWDLRecommended = true
	wifiWith149.Band5.AWDLRecommendedWidth = 80
	wifiWith149.Band5.AWDLCoChannelNote = "建议将路由器 5GHz 切换至信道 149（80MHz）"

	diagAff := baseDiag
	diagAff.AWDL = &AWDLReport{
		Status:             "affected",
		ImpactLevel:        "significant",
		Affected:           true,
		AWDLSocialChannel:  149,
		RecommendedChannel: 149,
		Baseline:           AWDLPhaseStats{AvgMs: 4.3, P95Ms: 6.0},
		Active:             AWDLPhaseStats{AvgMs: 22.1, P95Ms: 55.0, SpikeRatePct: 36},
		Title:              "隔空投送切频正在明显影响本机 Wi-Fi（建议改用信道 149）",
		Summary:            "建议改用 149",
	}

	scoresAff, _, adviceAff := Evaluate(wifiWith149, diagAff)
	if scoresAff.WiFi >= scoresNeg.WiFi {
		t.Fatalf("expected lower WiFi score when AWDL affected (%d vs %d)", scoresAff.WiFi, scoresNeg.WiFi)
	}
	if !hasAdvice(adviceAff, "awdl_channel_conflict") {
		t.Fatalf("expected awdl_channel_conflict advice, got %+v", adviceAff)
	}
	if hasAdvice(adviceAff, "switch_5g_channel") {
		t.Fatalf("expected switch_5g_channel to be suppressed when awdl_channel_conflict recommends Ch 149")
	}
}
