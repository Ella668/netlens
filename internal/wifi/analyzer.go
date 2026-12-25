package wifi

import (
	"fmt"
	"math"
	"net"
	"slices"
	"strings"
)

// Analyze evaluates RF interference across 2.4GHz, 5GHz, and 6GHz bands and produces channel recommendations.
func Analyze(raw RawScan, opts AnalyzeOptions) WiFiReport {
	if opts.TargetWidth5G == 0 {
		if raw.Interface.Band == "5GHz" && raw.Interface.ChannelWidth >= 20 {
			opts.TargetWidth5G = raw.Interface.ChannelWidth
		} else {
			opts.TargetWidth5G = 80
		}
	}

	networks := slices.Clone(raw.Networks)
	markSelfAndMeshAPs(&raw.Interface, networks, opts)

	band24 := analyze24GHz(raw.Interface, networks)
	band5 := analyze5GHz(raw.Interface, networks, opts)
	var band6 *BandAnalysis
	if has6GHzActivity(raw.Interface, networks) {
		b6 := analyze6GHz(raw.Interface, networks)
		band6 = &b6
	}

	linkRating, linkSummary := rateLinkQuality(raw.Interface)

	var activeBest *ChannelScore
	switch raw.Interface.Band {
	case "2.4GHz":
		if len(band24.TopRecommendations) > 0 {
			best := band24.TopRecommendations[0]
			activeBest = &best
		}
	case "5GHz":
		if len(band5.TopRecommendations) > 0 {
			best := band5.TopRecommendations[0]
			activeBest = &best
		}
	case "6GHz":
		if band6 != nil && len(band6.TopRecommendations) > 0 {
			best := band6.TopRecommendations[0]
			activeBest = &best
		}
	}

	overallAdvice := buildOverallAdvice(raw.Interface, band24, band5, band6)

	return WiFiReport{
		Timestamp:        raw.Timestamp,
		Source:           raw.Source,
		LocationStatus:   raw.LocationStatus,
		LocationRedacted: raw.LocationRedacted,
		Interface:        raw.Interface,
		Networks:         networks,
		LinkRating:       linkRating,
		LinkSummary:      linkSummary,
		Band24:           band24,
		Band5:            band5,
		Band6:            band6,
		ActiveBandBest:   activeBest,
		OverallAdvice:    overallAdvice,
		ScanError:        raw.ScanError,
	}
}

// markSelfAndMeshAPs identifies the user's currently connected AP and own-network repeater/mesh siblings
// so they do not penalize the current channel.
func markSelfAndMeshAPs(iface *InterfaceInfo, networks []NetworkAP, opts AnalyzeOptions) {
	if !iface.Connected || len(networks) == 0 {
		return
	}

	selfIdx := -1

	// Phase 1: Select a single IsSelf AP.
	// 1. Exact BSSID match when Location permission allows reading BSSID.
	if iface.BSSID != "" {
		for i := range networks {
			if strings.EqualFold(networks[i].BSSID, iface.BSSID) {
				selfIdx = i
				break
			}
		}
	}

	// 2. Match by non-empty SSID + Channel + Band, preferring matching width, closest RSSI, and matching noise.
	if selfIdx < 0 && iface.SSID != "" && iface.SSID != "<redacted>" {
		bestCost := math.MaxInt
		for i := range networks {
			ap := &networks[i]
			if ap.Channel != iface.Channel || ap.Band != iface.Band || ap.SSID != iface.SSID {
				continue
			}
			cost := absInt(ap.RSSI - iface.RSSI)
			if iface.ChannelWidth > 0 && ap.ChannelWidth != iface.ChannelWidth {
				cost += 20
			}
			if ap.Noise != 0 && iface.Noise != 0 && absInt(ap.Noise-iface.Noise) <= 4 {
				cost -= 8
			}
			if cost < bestCost {
				bestCost = cost
				selfIdx = i
			}
		}
	}

	// 3. Redacted fallback: match same channel/band with lowest mismatch cost across RSSI, width, security, and noise.
	if selfIdx < 0 {
		bestCost := math.MaxInt
		for i := range networks {
			ap := &networks[i]
			if ap.Channel != iface.Channel || ap.Band != iface.Band {
				continue
			}
			cost := absInt(ap.RSSI - iface.RSSI)
			if iface.ChannelWidth > 0 && ap.ChannelWidth != iface.ChannelWidth {
				cost += 30
			}
			if iface.Security != "" && ap.Security != "" && !securityCompatible(iface.Security, ap.Security) {
				cost += 25
			}
			if ap.Noise != 0 && iface.Noise != 0 && absInt(ap.Noise-iface.Noise) <= 4 {
				cost -= 8
			}
			if cost < bestCost {
				bestCost = cost
				selfIdx = i
			}
		}
	}

	var selfAP *NetworkAP
	if selfIdx >= 0 {
		networks[selfIdx].IsSelf = true
		selfAP = &networks[selfIdx]
	}

	// Phase 2: Mark own-network Repeater / Mesh / Virtual-VAP siblings on current band.
	_, selfLo, selfHi := ChannelFreqRange(iface.Band, iface.Channel, maxInt(iface.ChannelWidth, 20))
	refSSID := ""
	if iface.SSID != "" && iface.SSID != "<redacted>" {
		refSSID = iface.SSID
	} else if selfAP != nil && selfAP.SSID != "" && selfAP.SSID != "<redacted>" {
		refSSID = selfAP.SSID
	}
	refBSSID := iface.BSSID
	if refBSSID == "" && selfAP != nil {
		refBSSID = selfAP.BSSID
	}

	for i := range networks {
		ap := &networks[i]
		if ap.IsSelf || ap.Band != iface.Band {
			continue
		}
		sameCh := ap.Channel == iface.Channel
		sameBlock := sameCh || (ap.LowFreqMHz > 0 && ap.LowFreqMHz == selfLo && ap.HighFreqMHz == selfHi)
		sameWidth := iface.ChannelWidth == 0 || ap.ChannelWidth == iface.ChannelWidth

		// Rule A: Exact same non-empty SSID on same channel/block.
		if sameBlock && refSSID != "" && ap.SSID == refSSID {
			ap.IsMeshSibling = true
			ap.SiblingReason = "同 SSID 中继/Mesh 节点"
			continue
		}

		// Rule B: Related repeater SSID on same channel & width.
		if sameCh && sameWidth && refSSID != "" && isRelatedRepeaterSSID(refSSID, ap.SSID) {
			ap.IsMeshSibling = true
			ap.SiblingReason = "同信道中继扩展热点"
			continue
		}

		// Rule C: Same-radio virtual BSSID on same channel & width.
		if sameCh && sameWidth && refBSSID != "" && isSiblingBSSID(refBSSID, ap.BSSID) {
			ap.IsMeshSibling = true
			ap.SiblingReason = "同设备多 SSID / Mesh 虚拟节点"
			continue
		}

		// Rule D: Redacted / Multi-router heuristics on same channel with compatible security.
		if sameCh && securityMatchesSelf(iface, selfAP, *ap) {
			ssidsKnownAndDifferent := ap.SSID != "" && ap.SSID != "<redacted>" &&
				((iface.SSID != "" && iface.SSID != "<redacted>" && !strings.EqualFold(ap.SSID, iface.SSID)) ||
					(selfAP != nil && selfAP.SSID != "" && selfAP.SSID != "<redacted>" && !strings.EqualFold(ap.SSID, selfAP.SSID)))

			if opts.MeshRepeaterMode && ap.RSSI >= -75 {
				ap.IsMeshSibling = true
				ap.SiblingReason = "同信道中继/Mesh 节点（多路由模式）"
				continue
			}

			// Auto D1: In-room ultra-strong repeater/router.
			if sameWidth && ((!ssidsKnownAndDifferent && ap.RSSI >= -45) || (ssidsKnownAndDifferent && ap.RSSI >= -32)) {
				ap.IsMeshSibling = true
				ap.SiblingReason = "同信道超近距自家路由/中继"
				continue
			}

			// Auto D2: Same-radio virtual SSID / Guest Wi-Fi at identical RSSI when redacted.
			if !ssidsKnownAndDifferent && sameWidth && selfAP != nil && selfAP.RSSI >= -65 && absInt(ap.RSSI-selfAP.RSSI) <= 2 {
				ap.IsMeshSibling = true
				ap.SiblingReason = "同频同强自家多 SSID / 访客网"
				continue
			}
		}
	}
}

func securityCompatible(a, b string) bool {
	na := strings.ToLower(strings.TrimSpace(a))
	nb := strings.ToLower(strings.TrimSpace(b))
	if na == "" || nb == "" {
		return true
	}
	if na == nb {
		return true
	}
	isOpenA := strings.Contains(na, "open") || na == "none"
	isOpenB := strings.Contains(nb, "open") || nb == "none"
	if isOpenA != isOpenB {
		return false
	}
	isWPAA := strings.Contains(na, "wpa")
	isWPAB := strings.Contains(nb, "wpa")
	if !isWPAA || !isWPAB {
		return false
	}
	// Pure WPA3 Personal is not compatible with pure WPA2 Personal unless one is Transition / WPA2/WPA3 Personal.
	pureWPA3A := strings.Contains(na, "wpa3") && !strings.Contains(na, "wpa2") && !strings.Contains(na, "transition")
	pureWPA3B := strings.Contains(nb, "wpa3") && !strings.Contains(nb, "wpa2") && !strings.Contains(nb, "transition")
	pureWPA2A := strings.Contains(na, "wpa2") && !strings.Contains(na, "wpa3") && !strings.Contains(na, "transition")
	pureWPA2B := strings.Contains(nb, "wpa2") && !strings.Contains(nb, "wpa3") && !strings.Contains(nb, "transition")
	if (pureWPA3A && pureWPA2B) || (pureWPA2A && pureWPA3B) {
		return false
	}
	return true
}

func securityMatchesSelf(iface *InterfaceInfo, selfAP *NetworkAP, ap NetworkAP) bool {
	if ap.Security == "" {
		return true
	}
	if iface.Security != "" && !securityCompatible(iface.Security, ap.Security) {
		return false
	}
	if selfAP != nil && selfAP.Security != "" && !securityCompatible(selfAP.Security, ap.Security) {
		return false
	}
	return true
}

func isRelatedRepeaterSSID(baseSSID, candSSID string) bool {
	if baseSSID == "" || baseSSID == "<redacted>" || candSSID == "" || candSSID == "<redacted>" {
		return false
	}
	a := strings.ToLower(strings.TrimSpace(baseSSID))
	b := strings.ToLower(strings.TrimSpace(candSSID))
	if a == b {
		return true
	}
	strip := func(s string) string {
		suffixes := []string{
			"_ext", "-ext", "_plus", "-plus", "_repeater", "-repeater",
			"_mesh", "-mesh", "_ap", "-ap", "_5g", "-5g", "_2g", "-2g",
			"_2.4g", "-2.4g", "_pro", "-pro", "_2", "-2", " 2", "_sub", "-sub",
		}
		for _, suf := range suffixes {
			if strings.HasSuffix(s, suf) {
				return strings.TrimSpace(strings.TrimSuffix(s, suf))
			}
		}
		return s
	}
	sa, sb := strip(a), strip(b)
	if len(sa) >= 3 && sa == sb {
		return true
	}
	// Prefix match with separator and base len >= 3
	for _, pair := range [2][2]string{{a, b}, {b, a}} {
		short, long := pair[0], pair[1]
		if len(short) >= 3 && strings.HasPrefix(long, short) && len(long) > len(short) {
			sep := long[len(short)]
			if sep == '_' || sep == '-' || sep == ' ' || sep == '.' {
				return true
			}
		}
	}
	return false
}

func isSiblingBSSID(aStr, bStr string) bool {
	macA, errA := net.ParseMAC(strings.TrimSpace(aStr))
	macB, errB := net.ParseMAC(strings.TrimSpace(bStr))
	if errA != nil || errB != nil || len(macA) != 6 || len(macB) != 6 {
		return false
	}
	for i := 1; i <= 4; i++ {
		if macA[i] != macB[i] {
			return false
		}
	}
	// Byte 0 equal, locally-administered bit (0x02) flipped, or upper 6 bits equal
	b0Equal := macA[0] == macB[0]
	b0LocalFlip := (macA[0] ^ macB[0]) == 0x02
	b0Upper6 := (macA[0] & 0xFC) == (macB[0] & 0xFC)
	if !b0Equal && !b0LocalFlip && !b0Upper6 {
		return false
	}
	diff5 := int(macA[5]) - int(macB[5])
	if diff5 < 0 {
		diff5 = -diff5
	}
	return diff5 <= 16
}

func analyze24GHz(iface InterfaceInfo, networks []NetworkAP) BandAnalysis {
	maxCh := 13
	cc := strings.ToUpper(iface.CountryCode)
	if cc == "US" || cc == "CA" || cc == "TW" {
		maxCh = 11
	}

	var aps24 []NetworkAP
	meshTotal24 := 0
	for _, ap := range networks {
		if ap.Band == "2.4GHz" {
			aps24 = append(aps24, ap)
			if ap.IsMeshSibling {
				meshTotal24++
			}
		}
	}

	candidates := make([]ChannelScore, 0, maxCh)
	for ch := 1; ch <= maxCh; ch++ {
		cFreq, lo, hi := ChannelFreqRange("2.4GHz", ch, 20)
		interference := 0.0
		coCount := 0
		overlapCount := 0
		meshCount := 0
		maxRSSI := -100

		for _, ap := range aps24 {
			if ap.IsSelf || ap.IsMeshSibling {
				if ap.IsMeshSibling && ap.Channel == ch {
					meshCount++
				}
				continue
			}
			ov := overlapFactor24(ch, 20, ap.Channel, ap.ChannelWidth)
			if ov <= 0 {
				continue
			}
			w := rssiWeight(ap.RSSI) * ov
			// Adjacent-channel overlap (partially overlapping 2.4GHz channels) causes hidden-node collisions
			if ap.Channel != ch && ov < 0.99 {
				w *= 1.25
			}
			interference += w
			if ap.Channel == ch {
				coCount++
			} else {
				overlapCount++
			}
			if ap.RSSI > maxRSSI {
				maxRSSI = ap.RSSI
			}
		}

		isCanonical := ch == 1 || ch == 6 || ch == 11
		score := interferenceToScore(interference, 28.0)
		if !isCanonical {
			// Slight preference toward standard 1/6/11 grid so non-overlapping channels win ties
			score = maxInt(0, score-4)
		}

		note := "正交推荐信道"
		if !isCanonical {
			note = "非 1/6/11 信道，易与邻近 AP 产生邻道冲突"
		} else if coCount == 0 && overlapCount == 0 {
			note = "周边无干扰，极佳"
		} else if coCount+overlapCount > 0 {
			note = fmt.Sprintf("同频 %d 个 / 邻频重叠 %d 个", coCount, overlapCount)
		}
		if meshCount > 0 {
			note += fmt.Sprintf(" · 已排除 %d 个自家中继/Mesh", meshCount)
		}

		candidates = append(candidates, ChannelScore{
			Channel:        ch,
			Band:           "2.4GHz",
			Width:          20,
			CenterFreqMHz:  cFreq,
			LowFreqMHz:     lo,
			HighFreqMHz:    hi,
			Score:          score,
			CoChannelAPs:   coCount,
			OverlapAPs:     overlapCount,
			MeshSiblingAPs: meshCount,
			MaxRSSI:        maxRSSI,
			Interference:   round2(interference),
			IsCanonical:    isCanonical,
			IsCurrent:      iface.Connected && iface.Band == "2.4GHz" && iface.Channel == ch,
			Note:           note,
		})
	}

	// Rank canonical 1/6/11 first for top recommendations, unless all 1/6/11 are terrible and another is clean
	ranked := slices.Clone(candidates)
	slices.SortFunc(ranked, func(a, b ChannelScore) int {
		if a.Score != b.Score {
			return b.Score - a.Score
		}
		if a.IsCanonical != b.IsCanonical {
			if a.IsCanonical {
				return -1
			}
			return 1
		}
		if a.Interference != b.Interference {
			if a.Interference < b.Interference {
				return -1
			}
			return 1
		}
		return a.Channel - b.Channel
	})

	top := pickTopDiverse24(ranked, 3)
	markRecommended(candidates, top)

	curScore := 0
	curCh := 0
	curWidth := 20
	var curInterf float64
	if iface.Connected && iface.Band == "2.4GHz" {
		curCh = iface.Channel
		curWidth = iface.ChannelWidth
		for _, c := range candidates {
			if c.Channel == curCh {
				curScore = c.Score
				curInterf = c.Interference
				break
			}
		}
	}

	best := top[0]
	reduction := 0
	shouldSwitch := false
	if curCh > 0 && best.Channel != curCh {
		if curInterf > 0 {
			reduction = clampInt(int(math.Round((curInterf-best.Interference)/curInterf*100)), 0, 100)
		}
		shouldSwitch = curScore < 85 && best.Score-curScore >= 8
	}

	summary := fmt.Sprintf("2.4GHz 共发现 %d 个周边 AP，最优正交信道为 %d（评分 %d/100）", len(aps24), best.Channel, best.Score)
	if curCh > 0 {
		if shouldSwitch {
			summary = fmt.Sprintf("当前信道 %d（评分 %d）受干扰较多，建议改用信道 %d（评分 %d，预计降噪 %d%%）", curCh, curScore, best.Channel, best.Score, reduction)
		} else {
			summary = fmt.Sprintf("当前 2.4GHz 信道 %d（评分 %d）已接近本频段最优（%d）", curCh, curScore, best.Score)
		}
	}

	if meshTotal24 > 0 {
		summary += fmt.Sprintf("（已自动排除 %d 个同信道自家中继/Mesh 节点）", meshTotal24)
	}

	return BandAnalysis{
		Band:                  "2.4GHz",
		TargetWidth:           20,
		APCount:               len(aps24),
		MeshSiblingCount:      meshTotal24,
		CurrentChannel:        curCh,
		CurrentWidth:          curWidth,
		CurrentScore:          curScore,
		BestChannel:           best.Channel,
		BestScore:             best.Score,
		InterferenceReduction: reduction,
		ShouldSwitch:          shouldSwitch,
		Summary:               summary,
		Candidates:            candidates,
		TopRecommendations:    top,
	}
}

func eval5GHzChannel(ch, effWidth int, aps5 []NetworkAP) (cFreq, lo, hi, score, coCount, overlapCount, meshCount, maxRSSI int, interference float64) {
	cFreq, lo, hi = ChannelFreqRange("5GHz", ch, effWidth)
	maxRSSI = -100

	for _, ap := range aps5 {
		if ap.IsSelf || ap.IsMeshSibling {
			if ap.IsMeshSibling && ap.Channel == ch {
				meshCount++
			}
			continue
		}
		apLo, apHi := ap.LowFreqMHz, ap.HighFreqMHz
		if apLo == 0 || apHi == 0 {
			_, apLo, apHi = ChannelFreqRange("5GHz", ap.Channel, maxInt(ap.ChannelWidth, 20))
		}
		overlapMHz := intervalOverlap(lo, hi, apLo, apHi)
		if overlapMHz <= 0 {
			continue
		}
		frac := float64(overlapMHz) / float64(maxInt(hi-lo, 20))
		w := rssiWeight(ap.RSSI) * math.Max(frac, 0.25)
		interference += w
		if ap.Channel == ch {
			coCount++
		} else {
			overlapCount++
		}
		if ap.RSSI > maxRSSI {
			maxRSSI = ap.RSSI
		}
	}

	score = interferenceToScore(interference, 24.0)
	return cFreq, lo, hi, score, coCount, overlapCount, meshCount, maxRSSI, interference
}

func analyze5GHz(iface InterfaceInfo, networks []NetworkAP, opts AnalyzeOptions) BandAnalysis {
	width := opts.TargetWidth5G
	if width != 20 && width != 40 && width != 80 && width != 160 {
		width = 80
	}

	var aps5 []NetworkAP
	meshTotal5 := 0
	for _, ap := range networks {
		if ap.Band == "5GHz" {
			aps5 = append(aps5, ap)
			if ap.IsMeshSibling {
				meshTotal5++
			}
		}
	}

	legalChannels := legal5GHzChannels(iface)
	candidates := make([]ChannelScore, 0, len(legalChannels))
	for _, ch := range legalChannels {
		isDFS := is5GHzDFS(ch)
		// Check whether requested bonding width is valid for this channel (e.g. ch 165 only supports 20MHz)
		effWidth := effective5GWidth(ch, width)
		cFreq, lo, hi, pureScore, coCount, overlapCount, meshCount, maxRSSI, interference := eval5GHzChannel(ch, effWidth, aps5)

		score := pureScore
		// Apply graduated width-loss penalty when candidate cannot achieve the requested wide channel
		if effWidth < width {
			score = maxInt(0, score-widthLossPenalty5G(width, effWidth))
		}

		var notes []string
		if isDFS {
			notes = append(notes, "DFS 雷达信道")
		} else {
			notes = append(notes, "非 DFS 稳定信道")
		}
		if effWidth != width {
			notes = append(notes, fmt.Sprintf("仅支持 %dMHz", effWidth))
		}
		if coCount == 0 && overlapCount == 0 {
			notes = append(notes, "当前空闲无重叠 AP")
		} else {
			notes = append(notes, fmt.Sprintf("同频 %d / 频宽重叠 %d", coCount, overlapCount))
		}
		if meshCount > 0 {
			notes = append(notes, fmt.Sprintf("已排除 %d 个自家中继/Mesh", meshCount))
		}

		candidates = append(candidates, ChannelScore{
			Channel:        ch,
			Band:           "5GHz",
			Width:          effWidth,
			CenterFreqMHz:  cFreq,
			LowFreqMHz:     lo,
			HighFreqMHz:    hi,
			Score:          score,
			CoChannelAPs:   coCount,
			OverlapAPs:     overlapCount,
			MeshSiblingAPs: meshCount,
			MaxRSSI:        maxRSSI,
			Interference:   round2(interference),
			IsDFS:          isDFS,
			IsCurrent:      iface.Connected && iface.Band == "5GHz" && iface.Channel == ch,
			Note:           strings.Join(notes, " · "),
		})
	}

	// Build filtered pool for recommendations based on IncludeDFS
	pool := make([]ChannelScore, 0, len(candidates))
	for _, c := range candidates {
		if !opts.IncludeDFS && c.IsDFS {
			continue
		}
		pool = append(pool, c)
	}
	if len(pool) == 0 {
		pool = slices.Clone(candidates)
	}

	slices.SortFunc(pool, func(a, b ChannelScore) int {
		if a.Score != b.Score {
			return b.Score - a.Score
		}
		if a.IsDFS != b.IsDFS {
			if !a.IsDFS {
				return -1
			}
			return 1
		}
		if a.Interference != b.Interference {
			if a.Interference < b.Interference {
				return -1
			}
			return 1
		}
		return a.Channel - b.Channel
	})

	top := pickTopDiverse5G(pool, 3)
	markRecommended(candidates, top)

	curScore := 0
	curCh := 0
	curWidth := 0
	curEffWidth := 0
	var curInterf float64
	if iface.Connected && iface.Band == "5GHz" {
		curCh = iface.Channel
		curWidth = iface.ChannelWidth
		curEffWidth = effective5GWidth(curCh, width)
		for _, c := range candidates {
			if c.Channel == curCh {
				curScore = c.Score
				curInterf = c.Interference
				break
			}
		}
	}

	var best ChannelScore
	if len(top) > 0 {
		best = top[0]
	}

	reduction := 0
	shouldSwitch := false
	widthOnlyUpgrade := false
	if curCh > 0 && best.Channel > 0 && best.Channel != curCh {
		if curInterf > 0 {
			reduction = clampInt(int(math.Round((curInterf-best.Interference)/curInterf*100)), 0, 100)
		}
		if curEffWidth < width && curInterf < 6.0 {
			widthOnlyUpgrade = true
			shouldSwitch = best.Score-curScore >= 12
		} else {
			shouldSwitch = curScore < 85 && best.Score-curScore >= 8
		}
	}

	summary := fmt.Sprintf("5GHz（%dMHz）发现 %d 个周边 AP，最优信道为 %d（评分 %d/100）", width, len(aps5), best.Channel, best.Score)
	if curCh > 0 {
		if shouldSwitch {
			if widthOnlyUpgrade {
				summary = fmt.Sprintf("当前 5GHz 信道 %d 仅支持 %dMHz 频宽（外部干扰很低），若需 %dMHz 更高无线速率可切换至信道 %d（%dMHz，评分 %d）",
					curCh, curEffWidth, width, best.Channel, best.Width, best.Score)
			} else {
				summary = fmt.Sprintf("当前 5GHz 信道 %d（%dMHz，评分 %d）存在频宽重叠干扰，建议切换至信道 %d（%dMHz，评分 %d，预计降噪 %d%%）",
					curCh, curWidth, curScore, best.Channel, best.Width, best.Score, reduction)
			}
		} else {
			summary = fmt.Sprintf("当前 5GHz 信道 %d（%dMHz，评分 %d）环境良好，已是推荐区间最优或接近最优", curCh, curWidth, curScore)
		}
	}

	awdlRecommended := false
	awdlRecWidth := 0
	awdlNote := ""

	if opts.PreferAWDLChannel > 0 && len(top) > 0 {
		targetCh := opts.PreferAWDLChannel
		idxTarget := -1
		for i := range candidates {
			if candidates[i].Channel == targetCh {
				idxTarget = i
				break
			}
		}
		if idxTarget >= 0 {
			effW := candidates[idxTarget].Width
			_, _, _, pureEff, coEff, ovEff, _, _, _ := eval5GHzChannel(targetCh, effW, aps5)
			recWidth := effW
			recPureScore := pureEff

			if effW == 80 && pureEff < 60 {
				_, _, _, pure40, _, _, _, _, _ := eval5GHzChannel(targetCh, 40, aps5)
				_, _, _, pure20, _, _, _, _, _ := eval5GHzChannel(targetCh, 20, aps5)
				if pure40 >= pureEff+15 && pure40 >= 60 {
					recWidth = 40
					recPureScore = pure40
				} else if pure20 >= pureEff+18 && pure20 >= 65 {
					recWidth = 20
					recPureScore = pure20
				}
			} else if effW == 40 && pureEff < 55 {
				_, _, _, pure20, _, _, _, _, _ := eval5GHzChannel(targetCh, 20, aps5)
				if pure20 >= pureEff+18 && pure20 >= 65 {
					recWidth = 20
					recPureScore = pure20
				}
			}

			bestRF := top[0]
			candidates[idxTarget].AWDLPreferred = true
			awdlRecWidth = recWidth

			if pureEff >= 45 || recPureScore >= 55 || (bestRF.Score-pureEff <= 25) {
				candidates[idxTarget].Note += " · 隔空投送 (AWDL) 同频推荐"
				if recWidth < effW {
					candidates[idxTarget].Note += fmt.Sprintf(" · 当前 %dMHz 较挤，建议配 %dMHz", effW, recWidth)
				} else if width == 160 && effW < 160 {
					candidates[idxTarget].Note += fmt.Sprintf(" · 信道 %d 最高支持 %dMHz", targetCh, effW)
				}

				rebuilt := make([]ChannelScore, 0, 3)
				rebuilt = append(rebuilt, candidates[idxTarget])
				for _, c := range pool {
					if c.Channel == targetCh {
						continue
					}
					overlapsExisting := false
					for _, prev := range rebuilt {
						if intervalOverlap(c.LowFreqMHz, c.HighFreqMHz, prev.LowFreqMHz, prev.HighFreqMHz) > 0 {
							overlapsExisting = true
							break
						}
					}
					if !overlapsExisting {
						rebuilt = append(rebuilt, c)
						if len(rebuilt) >= 3 {
							break
						}
					}
				}
				if len(rebuilt) < 3 {
					for _, c := range pool {
						if c.Channel == targetCh {
							continue
						}
						already := false
						for _, prev := range rebuilt {
							if prev.Channel == c.Channel {
								already = true
								break
							}
						}
						if !already {
							rebuilt = append(rebuilt, c)
							if len(rebuilt) >= 3 {
								break
							}
						}
					}
				}
				top = rebuilt
				markRecommended(candidates, top)

				awdlRecommended = true
				best = top[0]
				if curCh > 0 {
					shouldSwitch = curCh != targetCh
					if curInterf > 0 && best.Interference < curInterf {
						reduction = clampInt(int(math.Round((curInterf-best.Interference)/curInterf*100)), 0, 100)
					} else {
						reduction = 0
					}
				}

				widthDesc := fmt.Sprintf("%dMHz", recWidth)
				if recWidth < effW {
					widthDesc = fmt.Sprintf("%dMHz（收窄频宽以避开 %d-%d 邻频拥挤）", recWidth, targetCh+4, targetCh+12)
				}
				awdlNote = fmt.Sprintf("检测到隔空投送 (AWDL) 切频干扰当前 Wi-Fi；结合 5GHz 信道分布（信道 %d 评分 %d/100，同频 %d / 重叠 %d），建议将路由器 5GHz 切换至信道 %d（%s），使 Wi-Fi 与隔空投送同频运行。",
					targetCh, recPureScore, coEff, ovEff, targetCh, widthDesc)
				if bestRF.Channel != targetCh && bestRF.Score-recPureScore >= 12 {
					awdlNote += fmt.Sprintf(" 若几乎不使用隔空投送，纯频谱最干净信道为 %d（%d/100）。", bestRF.Channel, bestRF.Score)
				}
				summary = awdlNote
			} else {
				candidates[idxTarget].Note += " · 隔空投送同频信道，但当前周边极为拥挤"
				hasTarget := false
				for _, t := range top {
					if t.Channel == targetCh {
						hasTarget = true
						break
					}
				}
				if !hasTarget && len(top) > 0 {
					top[len(top)-1] = candidates[idxTarget]
					markRecommended(candidates, top)
				}
				awdlRecommended = false
				awdlNote = fmt.Sprintf("检测到隔空投送 (AWDL) 切频干扰，但周边信道 %d 当前极为拥挤（评分仅 %d/100，同频 %d / 重叠 %d），而信道 %d 洁净度达 %d/100。建议优先保持信道 %d（或关闭「隔空投送」接收）；若必须高频使用隔空投送，可权衡改用信道 %d（%dMHz）。",
					targetCh, recPureScore, coEff, ovEff, bestRF.Channel, bestRF.Score, bestRF.Channel, targetCh, recWidth)
				summary = awdlNote
			}
		}
	}

	if meshTotal5 > 0 {
		summary += fmt.Sprintf("（已自动排除 %d 个同信道自家中继/Mesh 节点）", meshTotal5)
	}

	return BandAnalysis{
		Band:                  "5GHz",
		TargetWidth:           width,
		APCount:               len(aps5),
		MeshSiblingCount:      meshTotal5,
		CurrentChannel:        curCh,
		CurrentWidth:          curWidth,
		CurrentScore:          curScore,
		BestChannel:           best.Channel,
		BestScore:             best.Score,
		InterferenceReduction: reduction,
		ShouldSwitch:          shouldSwitch,
		AWDLRecommended:       awdlRecommended,
		AWDLRecommendedWidth:  awdlRecWidth,
		AWDLCoChannelNote:     awdlNote,
		Summary:               summary,
		Candidates:            candidates,
		TopRecommendations:    top,
	}
}

func has6GHzActivity(iface InterfaceInfo, networks []NetworkAP) bool {
	if iface.Band == "6GHz" {
		return true
	}
	for _, ap := range networks {
		if ap.Band == "6GHz" {
			return true
		}
	}
	return false
}

func analyze6GHz(iface InterfaceInfo, networks []NetworkAP) BandAnalysis {
	// Preferred Scanning Channels (PSC) in 6GHz: 5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213
	psc := []int{5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213}
	var aps6 []NetworkAP
	meshTotal6 := 0
	for _, ap := range networks {
		if ap.Band == "6GHz" {
			aps6 = append(aps6, ap)
			if ap.IsMeshSibling {
				meshTotal6++
			}
		}
	}

	candidates := make([]ChannelScore, 0, len(psc))
	for _, ch := range psc {
		cFreq, lo, hi := ChannelFreqRange("6GHz", ch, 160)
		interference := 0.0
		coCount := 0
		overlapCount := 0
		meshCount := 0
		maxRSSI := -100
		for _, ap := range aps6 {
			if ap.IsSelf || ap.IsMeshSibling {
				if ap.IsMeshSibling && ap.Channel == ch {
					meshCount++
				}
				continue
			}
			_, apLo, apHi := ChannelFreqRange("6GHz", ap.Channel, maxInt(ap.ChannelWidth, 20))
			ov := intervalOverlap(lo, hi, apLo, apHi)
			if ov <= 0 {
				continue
			}
			interference += rssiWeight(ap.RSSI) * (float64(ov) / 160.0)
			if ap.Channel == ch {
				coCount++
			} else {
				overlapCount++
			}
			if ap.RSSI > maxRSSI {
				maxRSSI = ap.RSSI
			}
		}
		score := interferenceToScore(interference, 24.0)
		note := "6GHz PSC 优选信道"
		if meshCount > 0 {
			note += fmt.Sprintf(" · 已排除 %d 个自家中继/Mesh", meshCount)
		}
		candidates = append(candidates, ChannelScore{
			Channel:        ch,
			Band:           "6GHz",
			Width:          160,
			CenterFreqMHz:  cFreq,
			LowFreqMHz:     lo,
			HighFreqMHz:    hi,
			Score:          score,
			CoChannelAPs:   coCount,
			OverlapAPs:     overlapCount,
			MeshSiblingAPs: meshCount,
			MaxRSSI:        maxRSSI,
			Interference:   round2(interference),
			IsCurrent:      iface.Connected && iface.Band == "6GHz" && iface.Channel == ch,
			Note:           note,
		})
	}
	ranked := slices.Clone(candidates)
	slices.SortFunc(ranked, func(a, b ChannelScore) int {
		if a.Score != b.Score {
			return b.Score - a.Score
		}
		return a.Channel - b.Channel
	})
	top := ranked[:minInt(3, len(ranked))]
	markRecommended(candidates, top)
	summary := fmt.Sprintf("6GHz 频段共发现 %d 个 AP，推荐 PSC 信道 %d", len(aps6), top[0].Channel)
	if meshTotal6 > 0 {
		summary += fmt.Sprintf("（已自动排除 %d 个同信道自家中继/Mesh 节点）", meshTotal6)
	}
	return BandAnalysis{
		Band:               "6GHz",
		TargetWidth:        160,
		APCount:            len(aps6),
		MeshSiblingCount:   meshTotal6,
		CurrentChannel:     iface.Channel,
		CurrentWidth:       iface.ChannelWidth,
		BestChannel:        top[0].Channel,
		BestScore:          top[0].Score,
		Summary:            summary,
		Candidates:         candidates,
		TopRecommendations: top,
	}
}

func pickTopDiverse24(ranked []ChannelScore, limit int) []ChannelScore {
	var out []ChannelScore
	for _, c := range ranked {
		if len(out) == 0 || c.IsCanonical || len(out) < limit {
			out = append(out, c)
		}
		if len(out) >= limit {
			break
		}
	}
	return out
}

func pickTopDiverse5G(ranked []ChannelScore, limit int) []ChannelScore {
	var out []ChannelScore
	// First prefer candidates whose bonding blocks don't overlap each other
	for _, c := range ranked {
		overlapsExisting := false
		for _, prev := range out {
			if intervalOverlap(c.LowFreqMHz, c.HighFreqMHz, prev.LowFreqMHz, prev.HighFreqMHz) > 0 {
				overlapsExisting = true
				break
			}
		}
		if !overlapsExisting {
			out = append(out, c)
			if len(out) >= limit {
				return out
			}
		}
	}
	for _, c := range ranked {
		already := false
		for _, prev := range out {
			if prev.Channel == c.Channel {
				already = true
				break
			}
		}
		if !already {
			out = append(out, c)
			if len(out) >= limit {
				break
			}
		}
	}
	return out
}

func markRecommended(candidates []ChannelScore, top []ChannelScore) {
	topMap := make(map[int]bool, len(top))
	for _, t := range top {
		topMap[t.Channel] = true
	}
	for i := range candidates {
		candidates[i].Recommended = topMap[candidates[i].Channel]
	}
}

func legal5GHzChannels(iface InterfaceInfo) []int {
	cc := strings.ToUpper(iface.CountryCode)
	base := []int{36, 40, 44, 48, 52, 56, 60, 64, 149, 153, 157, 161, 165}
	if cc != "CN" {
		base = []int{36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165}
	}

	if len(iface.SupportedChannels) == 0 {
		return base
	}

	set := make(map[int]bool)
	for _, sc := range iface.SupportedChannels {
		if sc.Band == "5GHz" && sc.Channel >= 36 && sc.Channel <= 165 {
			set[sc.Channel] = true
		}
	}
	if len(set) == 0 {
		return base
	}
	// If country is CN, restrict UNII-2C (100-144) which is unsupported on most CN routers even if Mac card supports roaming
	var out []int
	for _, ch := range base {
		if set[ch] {
			out = append(out, ch)
		}
	}
	if len(out) == 0 {
		return base
	}
	return out
}

func widthLossPenalty5G(target, effective int) int {
	switch {
	case target == 160 && effective == 20:
		return 30
	case target == 80 && effective == 20:
		return 24
	case target == 40 && effective == 20:
		return 14
	case target == 160 && effective == 40:
		return 16
	case target == 80 && effective == 40:
		return 10
	case target == 160 && effective == 80:
		return 8
	default:
		return 0
	}
}

func is5GHzDFS(ch int) bool {
	return ch >= 52 && ch <= 144
}

func effective5GWidth(ch, target int) int {
	if ch == 165 {
		return 20
	}
	if target == 160 {
		if (ch >= 36 && ch <= 64) || (ch >= 100 && ch <= 128) {
			return 160
		}
		if ch >= 149 && ch <= 161 {
			return 80
		}
		return 40
	}
	if target == 80 {
		if (ch >= 36 && ch <= 64) || (ch >= 100 && ch <= 144) || (ch >= 149 && ch <= 161) {
			return 80
		}
		return 20
	}
	if target == 40 {
		if (ch >= 36 && ch <= 64) || (ch >= 100 && ch <= 144) || (ch >= 149 && ch <= 161) {
			return 40
		}
		return 20
	}
	return 20
}

// InferBandFromChannel maps channel numbers to Wi-Fi band when band metadata is missing.
func InferBandFromChannel(ch int) string {
	if ch >= 1 && ch <= 14 {
		return "2.4GHz"
	}
	if ch >= 32 && ch <= 177 {
		return "5GHz"
	}
	return "unknown"
}

// ChannelFreqRange computes the true bonded center frequency and [low, high] MHz boundaries.
func ChannelFreqRange(band string, ch int, width int) (center, low, high int) {
	if width <= 0 {
		width = 20
	}
	switch band {
	case "2.4GHz":
		if ch == 14 {
			center = 2484
		} else {
			center = 2407 + ch*5
		}
		// Nominal channel span (20MHz or 40MHz)
		return center, center - width/2, center + width/2
	case "5GHz":
		if width == 20 {
			c := 5000 + ch*5
			return c, c - 10, c + 10
		}
		// Standard IEEE 802.11 5GHz bonding blocks
		blocks40 := [][2]int{
			{36, 40}, {44, 48}, {52, 56}, {60, 64},
			{100, 104}, {108, 112}, {116, 120}, {124, 128}, {132, 136}, {140, 144},
			{149, 153}, {157, 161},
		}
		blocks80 := [][2]int{
			{36, 48}, {52, 64}, {100, 112}, {116, 128}, {132, 144}, {149, 161},
		}
		blocks160 := [][2]int{
			{36, 64}, {100, 128},
		}
		var blocks [][2]int
		switch width {
		case 40:
			blocks = blocks40
		case 80:
			blocks = blocks80
		case 160:
			blocks = blocks160
		}
		for _, b := range blocks {
			if ch >= b[0] && ch <= b[1] {
				lo := 5000 + b[0]*5 - 10
				hi := 5000 + b[1]*5 + 10
				return (lo + hi) / 2, lo, hi
			}
		}
		c := 5000 + ch*5
		return c, c - 10, c + 10
	case "6GHz":
		c := 5950 + ch*5
		return c, c - width/2, c + width/2
	default:
		return 0, 0, 0
	}
}

func overlapFactor24(candCh, candWidth, apCh, apWidth int) float64 {
	_, cLo, cHi := ChannelFreqRange("2.4GHz", candCh, candWidth)
	_, aLo, aHi := ChannelFreqRange("2.4GHz", apCh, maxInt(apWidth, 20))
	ov := intervalOverlap(cLo, cHi, aLo, aHi)
	if ov <= 0 {
		return 0
	}
	return float64(ov) / float64(maxInt(cHi-cLo, 20))
}

func rssiWeight(rssi int) float64 {
	clamped := clampInt(rssi, -95, -25)
	// Linearize dBm above -95 noise floor, tempered by 20dB scale
	return math.Pow(10.0, float64(clamped+95)/24.0)
}

func interferenceToScore(interference, scale float64) int {
	if interference <= 0.01 {
		return 100
	}
	score := 100.0 / (1.0 + interference/scale)
	return clampInt(int(math.Round(score)), 0, 100)
}

func intervalOverlap(aLo, aHi, bLo, bHi int) int {
	lo := maxInt(aLo, bLo)
	hi := minInt(aHi, bHi)
	if hi <= lo {
		return 0
	}
	return hi - lo
}

func rateLinkQuality(iface InterfaceInfo) (string, string) {
	if !iface.PowerOn {
		return "未开启", "Wi-Fi 硬件开关已关闭"
	}
	if !iface.Connected {
		return "未连接", "当前未接入任何 Wi-Fi 热点"
	}
	snr := iface.SNR
	if snr == 0 && iface.RSSI != 0 && iface.Noise != 0 {
		snr = iface.RSSI - iface.Noise
	}
	switch {
	case iface.RSSI >= -58 && snr >= 30:
		return "极佳", fmt.Sprintf("信号强度 %d dBm（信噪比 %d dB），协商速率 %.0f Mbps，无线链路非常充裕", iface.RSSI, snr, iface.TxRate)
	case iface.RSSI >= -68 && snr >= 22:
		return "良好", fmt.Sprintf("信号强度 %d dBm（信噪比 %d dB），协商速率 %.0f Mbps，满足高清流媒体与低延迟需求", iface.RSSI, snr, iface.TxRate)
	case iface.RSSI >= -76 && snr >= 15:
		return "一般", fmt.Sprintf("信号强度 %d dBm（信噪比 %d dB），可能受墙体衰减影响，建议靠近路由器或优化信道", iface.RSSI, snr)
	default:
		return "较弱", fmt.Sprintf("信号强度偏弱（%d dBm，SNR %d dB），容易丢包与速率骤降，建议切换 2.4GHz 或调整路由位置", iface.RSSI, snr)
	}
}

func buildOverallAdvice(iface InterfaceInfo, b24, b5 BandAnalysis, b6 *BandAnalysis) string {
	if !iface.Connected {
		return "请先连接一个 Wi-Fi 网络以进行针对性优化评估；目前仍可参考周边信道占用情况提前规划路由器信道。"
	}
	if iface.Band == "2.4GHz" && iface.RSSI >= -68 && b5.BestScore >= 70 {
		return fmt.Sprintf("当前连接在 2.4GHz（信道 %d），且信号较强（%d dBm）。5GHz 信道 %d 评分高达 %d，建议优先连接路由器 5GHz Wi-Fi 以获得数倍吞吐与更低抖动。",
			iface.Channel, iface.RSSI, b5.BestChannel, b5.BestScore)
	}
	if iface.Band == "5GHz" {
		if b5.AWDLCoChannelNote != "" {
			return b5.AWDLCoChannelNote
		}
		if b5.ShouldSwitch {
			return b5.Summary + "；可在路由器后台将 5GHz 固定到推荐信道与频宽。"
		}
		return b5.Summary + "。"
	}
	if iface.Band == "2.4GHz" {
		return b24.Summary + "。"
	}
	if b6 != nil {
		return b6.Summary + "。"
	}
	return "已完成周边无线频谱扫描。"
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
