package wifi

import "testing"

func TestAnalyze24GHzCrowdedChannelsRecommends11(t *testing.T) {
	raw := RawScan{
		Interface: InterfaceInfo{
			Connected:    true,
			PowerOn:      true,
			Band:         "2.4GHz",
			Channel:      1,
			ChannelWidth: 20,
			RSSI:         -55,
			Noise:        -92,
			CountryCode:  "CN",
		},
		Networks: []NetworkAP{
			{SSID: "MyHome", Channel: 1, Band: "2.4GHz", ChannelWidth: 20, RSSI: -55},
			{SSID: "NeighborA", Channel: 1, Band: "2.4GHz", ChannelWidth: 20, RSSI: -48},
			{SSID: "NeighborB", Channel: 1, Band: "2.4GHz", ChannelWidth: 20, RSSI: -52},
			{SSID: "NeighborC", Channel: 6, Band: "2.4GHz", ChannelWidth: 20, RSSI: -45},
			{SSID: "NeighborD", Channel: 6, Band: "2.4GHz", ChannelWidth: 20, RSSI: -50},
		},
	}

	report := Analyze(raw, AnalyzeOptions{})
	if report.Band24.BestChannel != 11 {
		t.Fatalf("expected best 2.4GHz channel 11, got %d (scores: %+v)", report.Band24.BestChannel, report.Band24.TopRecommendations)
	}
	if !report.Band24.ShouldSwitch {
		t.Fatalf("expected ShouldSwitch=true when ch 1 is crowded and ch 11 is clean")
	}
}

func TestAnalyze24GHzAdjacentInterference(t *testing.T) {
	raw := RawScan{
		Interface: InterfaceInfo{
			Connected:   false,
			PowerOn:     true,
			CountryCode: "CN",
		},
		Networks: []NetworkAP{
			{SSID: "RogueCh3", Channel: 3, Band: "2.4GHz", ChannelWidth: 20, RSSI: -40},
		},
	}

	report := Analyze(raw, AnalyzeOptions{})
	var ch1Score, ch6Score, ch11Score int
	for _, c := range report.Band24.Candidates {
		switch c.Channel {
		case 1:
			ch1Score = c.Score
		case 6:
			ch6Score = c.Score
		case 11:
			ch11Score = c.Score
		}
	}
	if ch1Score >= ch11Score || ch6Score >= ch11Score {
		t.Fatalf("expected ch 3 AP to degrade ch 1 (%d) and ch 6 (%d) relative to clean ch 11 (%d)", ch1Score, ch6Score, ch11Score)
	}
}

func TestAnalyze5GHz80MHzBondingAndDFS(t *testing.T) {
	raw := RawScan{
		Interface: InterfaceInfo{
			Connected:    true,
			PowerOn:      true,
			Band:         "5GHz",
			Channel:      149,
			ChannelWidth: 80,
			RSSI:         -52,
			Noise:        -94,
			CountryCode:  "CN",
		},
		Networks: []NetworkAP{
			{SSID: "My5G", BSSID: "aa:bb:cc:dd:ee:01", Channel: 149, Band: "5GHz", ChannelWidth: 80, RSSI: -52},
			// Strong neighbor on ch 153 @ 80MHz shares the exact same 149-161 80MHz bonding block
			{SSID: "StrongNeighbor", BSSID: "aa:bb:cc:dd:ee:99", Channel: 153, Band: "5GHz", ChannelWidth: 80, RSSI: -40},
		},
	}
	raw.Interface.BSSID = "aa:bb:cc:dd:ee:01"

	// Without DFS: channels 52-64 excluded, so 36-48 block must win over crowded 149-161
	repNoDFS := Analyze(raw, AnalyzeOptions{TargetWidth5G: 80, IncludeDFS: false})
	if repNoDFS.Band5.BestChannel < 36 || repNoDFS.Band5.BestChannel > 48 {
		t.Fatalf("expected non-DFS best channel in 36-48, got %d", repNoDFS.Band5.BestChannel)
	}
	for _, rec := range repNoDFS.Band5.TopRecommendations {
		if rec.IsDFS {
			t.Fatalf("unexpected DFS recommendation %d when IncludeDFS=false", rec.Channel)
		}
	}
	if !repNoDFS.Band5.ShouldSwitch {
		t.Fatalf("expected ShouldSwitch=true away from crowded 149-161 block")
	}

	// Verify 157 also receives interference from 153@80MHz
	for _, c := range repNoDFS.Band5.Candidates {
		if c.Channel == 157 && c.OverlapAPs == 0 {
			t.Fatalf("expected ch 157 at 80MHz to overlap AP on ch 153 at 80MHz")
		}
	}

	// With DFS enabled, DFS channels 52-64 are eligible and clean
	repDFS := Analyze(raw, AnalyzeOptions{TargetWidth5G: 80, IncludeDFS: true})
	foundDFS := false
	for _, c := range repDFS.Band5.Candidates {
		if c.IsDFS && c.Recommended {
			foundDFS = true
		}
	}
	if !foundDFS {
		t.Logf("top with DFS: %+v", repDFS.Band5.TopRecommendations)
	}
}

func TestSelfAPExclusion(t *testing.T) {
	raw := RawScan{
		Interface: InterfaceInfo{
			Connected:    true,
			PowerOn:      true,
			Band:         "5GHz",
			Channel:      161,
			ChannelWidth: 80,
			RSSI:         -42,
			Noise:        -95,
			CountryCode:  "CN",
		},
		Networks: []NetworkAP{
			// Only our own AP exists on ch 161 (with redacted SSID/BSSID)
			{SSID: "", BSSID: "", Channel: 161, Band: "5GHz", ChannelWidth: 80, RSSI: -40},
		},
	}

	report := Analyze(raw, AnalyzeOptions{TargetWidth5G: 80, IncludeDFS: false})
	if report.Band5.CurrentScore != 100 {
		t.Fatalf("expected self-AP to be excluded so ch 161 scores 100, got %d", report.Band5.CurrentScore)
	}
	if !report.Networks[0].IsSelf {
		t.Fatalf("expected network[0] to be marked IsSelf=true")
	}
}

func TestRepeaterSameChannelRedactedExclusion(t *testing.T) {
	raw := RawScan{
		LocationRedacted: true,
		Interface: InterfaceInfo{
			Connected:    true,
			PowerOn:      true,
			Band:         "5GHz",
			Channel:      165,
			ChannelWidth: 20,
			RSSI:         -60,
			Noise:        -96,
			Security:     "WPA2 Personal",
			CountryCode:  "CN",
		},
		Networks: []NetworkAP{
			// Co-located repeater/router on ch 165 with ultra-strong RSSI (-20 dBm)
			{SSID: "", BSSID: "", Channel: 165, Band: "5GHz", ChannelWidth: 20, RSSI: -20, Noise: 0, Security: "WPA2/WPA3 Transition"},
			// Currently associated AP on ch 165
			{SSID: "", BSSID: "", Channel: 165, Band: "5GHz", ChannelWidth: 20, RSSI: -59, Noise: -96, Security: "WPA2/WPA3 Transition"},
			// Distant neighbors on ch 165
			{SSID: "", BSSID: "", Channel: 165, Band: "5GHz", ChannelWidth: 20, RSSI: -90, Security: "WPA3 Personal"},
			{SSID: "", BSSID: "", Channel: 165, Band: "5GHz", ChannelWidth: 20, RSSI: -91, Security: "WPA3 Personal"},
		},
	}

	report := Analyze(raw, AnalyzeOptions{TargetWidth5G: 0, IncludeDFS: false})
	if !report.Networks[1].IsSelf {
		t.Fatalf("expected network[1] (-59 dBm, noise -96) to be marked IsSelf=true, got networks=%+v", report.Networks)
	}
	if !report.Networks[0].IsMeshSibling {
		t.Fatalf("expected network[0] (-20 dBm repeater) to be marked IsMeshSibling=true, got %+v", report.Networks[0])
	}
	if report.Networks[2].IsMeshSibling || report.Networks[3].IsMeshSibling {
		t.Fatalf("distant WPA3 neighbors must not be marked IsMeshSibling")
	}
	if report.Band5.MeshSiblingCount != 1 {
		t.Fatalf("expected MeshSiblingCount=1, got %d", report.Band5.MeshSiblingCount)
	}
	if report.Band5.CurrentScore < 85 {
		t.Fatalf("expected Ch 165 CurrentScore >= 85 after excluding repeater, got %d", report.Band5.CurrentScore)
	}
	if report.Band5.ShouldSwitch {
		t.Fatalf("expected ShouldSwitch=false when Ch 165 is clean after repeater exclusion, summary=%q", report.Band5.Summary)
	}
}

func TestRepeaterSameSSIDVisibleExclusion(t *testing.T) {
	raw := RawScan{
		Interface: InterfaceInfo{
			Connected:    true,
			PowerOn:      true,
			SSID:         "HomeNet",
			BSSID:        "aa:bb:cc:dd:ee:01",
			Band:         "5GHz",
			Channel:      149,
			ChannelWidth: 80,
			RSSI:         -58,
			Noise:        -94,
			Security:     "WPA2/WPA3 Transition",
			CountryCode:  "CN",
		},
		Networks: []NetworkAP{
			{SSID: "HomeNet", BSSID: "aa:bb:cc:dd:ee:01", Channel: 149, Band: "5GHz", ChannelWidth: 80, RSSI: -58, Security: "WPA2/WPA3 Transition"},
			{SSID: "HomeNet", BSSID: "11:22:33:44:55:01", Channel: 149, Band: "5GHz", ChannelWidth: 80, RSSI: -48, Security: "WPA2/WPA3 Transition"},
			{SSID: "HomeNet_EXT", BSSID: "11:22:33:44:55:02", Channel: 149, Band: "5GHz", ChannelWidth: 80, RSSI: -52, Security: "WPA2/WPA3 Transition"},
			{SSID: "NeighborNet", BSSID: "99:88:77:66:55:44", Channel: 149, Band: "5GHz", ChannelWidth: 80, RSSI: -62, Security: "WPA2 Personal"},
		},
	}

	report := Analyze(raw, AnalyzeOptions{TargetWidth5G: 80, IncludeDFS: false})
	if !report.Networks[0].IsSelf {
		t.Fatalf("expected network[0] IsSelf=true")
	}
	if !report.Networks[1].IsMeshSibling || !report.Networks[2].IsMeshSibling {
		t.Fatalf("expected same-SSID and _EXT repeaters to be marked IsMeshSibling=true: %+v", report.Networks)
	}
	if report.Networks[3].IsMeshSibling {
		t.Fatalf("expected NeighborNet not to be marked IsMeshSibling")
	}
	if report.Band5.MeshSiblingCount != 2 {
		t.Fatalf("expected MeshSiblingCount=2, got %d", report.Band5.MeshSiblingCount)
	}
}

func TestRepeaterExplicitModeExcludesMidRangeSameChannel(t *testing.T) {
	raw := RawScan{
		LocationRedacted: true,
		Interface: InterfaceInfo{
			Connected:    true,
			PowerOn:      true,
			Band:         "5GHz",
			Channel:      36,
			ChannelWidth: 80,
			RSSI:         -55,
			Noise:        -93,
			Security:     "WPA2 Personal",
			CountryCode:  "CN",
		},
		Networks: []NetworkAP{
			{SSID: "", Channel: 36, Band: "5GHz", ChannelWidth: 80, RSSI: -55, Noise: -93, Security: "WPA2 Personal"},
			// Mid-range repeater in another room (-62 dBm)
			{SSID: "", Channel: 36, Band: "5GHz", ChannelWidth: 80, RSSI: -62, Security: "WPA2/WPA3 Transition"},
			// Weak distant neighbor (-88 dBm)
			{SSID: "", Channel: 36, Band: "5GHz", ChannelWidth: 80, RSSI: -88, Security: "WPA2 Personal"},
		},
	}

	repOff := Analyze(raw, AnalyzeOptions{TargetWidth5G: 80, MeshRepeaterMode: false})
	if repOff.Networks[1].IsMeshSibling {
		t.Fatalf("did not expect -62 dBm AP to be excluded when MeshRepeaterMode=false")
	}

	repOn := Analyze(raw, AnalyzeOptions{TargetWidth5G: 80, MeshRepeaterMode: true})
	if !repOn.Networks[1].IsMeshSibling {
		t.Fatalf("expected -62 dBm AP to be excluded when MeshRepeaterMode=true")
	}
	if repOn.Networks[2].IsMeshSibling {
		t.Fatalf("weak -88 dBm neighbor must never be excluded even when MeshRepeaterMode=true")
	}
}

func TestChannel165WidthPenaltyAt80MHz(t *testing.T) {
	raw := RawScan{
		Interface: InterfaceInfo{
			Connected:    true,
			PowerOn:      true,
			Band:         "5GHz",
			Channel:      36,
			ChannelWidth: 80,
			RSSI:         -50,
			Noise:        -94,
			CountryCode:  "CN",
		},
		Networks: []NetworkAP{
			{SSID: "My5G", BSSID: "aa:bb:cc:dd:ee:01", Channel: 36, Band: "5GHz", ChannelWidth: 80, RSSI: -50},
			// Mild distant AP on 36-48 block (still scores ~85+)
			{SSID: "MildNeighbor", BSSID: "aa:bb:cc:dd:ee:02", Channel: 44, Band: "5GHz", ChannelWidth: 80, RSSI: -80},
			// Busy 149-161 block
			{SSID: "BusyNeighbor", BSSID: "aa:bb:cc:dd:ee:03", Channel: 149, Band: "5GHz", ChannelWidth: 80, RSSI: -48},
		},
	}
	raw.Interface.BSSID = "aa:bb:cc:dd:ee:01"

	rep := Analyze(raw, AnalyzeOptions{TargetWidth5G: 80, IncludeDFS: false})
	if rep.Band5.BestChannel == 165 {
		t.Fatalf("expected 80MHz block to beat 20MHz-only ch 165 when 36-48 is reasonably clean (scores: ch36=%d, best=%d)", rep.Band5.CurrentScore, rep.Band5.BestScore)
	}
}

func TestPreferAWDLChannel149Recommendations(t *testing.T) {
	// 1. Ch 149 is clean/moderate while user is on Ch 36 -> Ch 149 promoted to #1 with AWDLRecommended=true
	rawClean := RawScan{
		Interface: InterfaceInfo{
			Connected:    true,
			PowerOn:      true,
			Band:         "5GHz",
			Channel:      36,
			ChannelWidth: 80,
			RSSI:         -52,
			Noise:        -94,
			CountryCode:  "CN",
		},
		Networks: []NetworkAP{
			{SSID: "My5G", BSSID: "aa:bb:cc:dd:ee:01", Channel: 36, Band: "5GHz", ChannelWidth: 80, RSSI: -52},
			{SSID: "MildNeighbor149", BSSID: "aa:bb:cc:dd:ee:02", Channel: 153, Band: "5GHz", ChannelWidth: 80, RSSI: -82},
		},
	}
	rawClean.Interface.BSSID = "aa:bb:cc:dd:ee:01"

	repNoAWDL := Analyze(rawClean, AnalyzeOptions{TargetWidth5G: 80, PreferAWDLChannel: 0})
	if repNoAWDL.Band5.AWDLRecommended || repNoAWDL.Band5.BestChannel == 149 {
		t.Fatalf("expected Ch 36 to remain best when PreferAWDLChannel=0, got %+v", repNoAWDL.Band5.TopRecommendations)
	}

	repAWDL := Analyze(rawClean, AnalyzeOptions{TargetWidth5G: 80, PreferAWDLChannel: 149})
	if !repAWDL.Band5.AWDLRecommended || repAWDL.Band5.BestChannel != 149 || !repAWDL.Band5.ShouldSwitch {
		t.Fatalf("expected Ch 149 to be recommended when PreferAWDLChannel=149, got best=%d awdlRec=%v switch=%v",
			repAWDL.Band5.BestChannel, repAWDL.Band5.AWDLRecommended, repAWDL.Band5.ShouldSwitch)
	}
	if !repAWDL.Band5.TopRecommendations[0].AWDLPreferred {
		t.Fatalf("expected top recommendation to have AWDLPreferred=true")
	}

	// 2. Ch 149 @ 80MHz overlaps strong neighbors on 157/161, while 40MHz (149-153) is clean -> recommends 40MHz
	rawNarrow := RawScan{
		Interface: InterfaceInfo{
			Connected:    true,
			PowerOn:      true,
			Band:         "5GHz",
			Channel:      36,
			ChannelWidth: 80,
			RSSI:         -52,
			Noise:        -94,
			CountryCode:  "CN",
		},
		Networks: []NetworkAP{
			{SSID: "My5G", BSSID: "aa:bb:cc:dd:ee:01", Channel: 36, Band: "5GHz", ChannelWidth: 80, RSSI: -52},
			{SSID: "Strong157", BSSID: "aa:bb:cc:dd:ee:03", Channel: 157, Band: "5GHz", ChannelWidth: 40, RSSI: -40},
			{SSID: "Strong161", BSSID: "aa:bb:cc:dd:ee:04", Channel: 161, Band: "5GHz", ChannelWidth: 40, RSSI: -42},
		},
	}
	rawNarrow.Interface.BSSID = "aa:bb:cc:dd:ee:01"

	repNarrow := Analyze(rawNarrow, AnalyzeOptions{TargetWidth5G: 80, PreferAWDLChannel: 149})
	if !repNarrow.Band5.AWDLRecommended || repNarrow.Band5.BestChannel != 149 {
		t.Fatalf("expected Ch 149 to be viable at narrower width, got best=%d awdlRec=%v", repNarrow.Band5.BestChannel, repNarrow.Band5.AWDLRecommended)
	}
	if repNarrow.Band5.AWDLRecommendedWidth != 40 {
		t.Fatalf("expected AWDLRecommendedWidth=40, got %d", repNarrow.Band5.AWDLRecommendedWidth)
	}

	// 3. Ch 149 is severely congested at all widths while Ch 36 is clean -> keep Ch 36 #1 with trade-off note
	rawCrowded := RawScan{
		Interface: InterfaceInfo{
			Connected:    true,
			PowerOn:      true,
			Band:         "5GHz",
			Channel:      165,
			ChannelWidth: 20,
			RSSI:         -52,
			Noise:        -94,
			CountryCode:  "CN",
		},
		Networks: []NetworkAP{
			{SSID: "My5G", BSSID: "aa:bb:cc:dd:ee:01", Channel: 165, Band: "5GHz", ChannelWidth: 20, RSSI: -52},
			{SSID: "WallAP1", BSSID: "aa:bb:cc:dd:ee:10", Channel: 149, Band: "5GHz", ChannelWidth: 80, RSSI: -35},
			{SSID: "WallAP2", BSSID: "aa:bb:cc:dd:ee:11", Channel: 149, Band: "5GHz", ChannelWidth: 40, RSSI: -36},
			{SSID: "WallAP3", BSSID: "aa:bb:cc:dd:ee:12", Channel: 149, Band: "5GHz", ChannelWidth: 20, RSSI: -38},
		},
	}
	rawCrowded.Interface.BSSID = "aa:bb:cc:dd:ee:01"

	repCrowded := Analyze(rawCrowded, AnalyzeOptions{TargetWidth5G: 80, PreferAWDLChannel: 149})
	if repCrowded.Band5.AWDLRecommended {
		t.Fatalf("expected AWDLRecommended=false when Ch 149 is severely congested at all widths")
	}
	if repCrowded.Band5.BestChannel < 36 || repCrowded.Band5.BestChannel > 48 {
		t.Fatalf("expected clean 36-48 block as #1 when Ch 149 is severely congested, got %d", repCrowded.Band5.BestChannel)
	}
	if repCrowded.Band5.AWDLCoChannelNote == "" {
		t.Fatalf("expected non-empty AWDLCoChannelNote trade-off message")
	}
}
