package netdiag

import (
	"fmt"
	"math"
	"strings"

	"netlens/internal/wifi"
)

// Evaluate scores all diagnostic dimensions, attributes the root cause, and generates actionable optimization advice.
func Evaluate(wifiRep wifi.WiFiReport, diag DiagReport) (HealthScores, RootCause, []AdviceItem) {
	wifiScore := scoreWiFi(wifiRep, diag.AWDL, diag.RFCoex)
	lanISPScore := scoreLANAndISP(diag)
	proxyScore, hasProxy := scoreProxy(diag)
	dnsScore := scoreDNS(diag)

	var overall int
	if hasProxy {
		overall = int(math.Round(
			float64(wifiScore)*0.30 +
				float64(lanISPScore)*0.30 +
				float64(proxyScore)*0.25 +
				float64(dnsScore)*0.15,
		))
	} else {
		overall = int(math.Round(
			float64(wifiScore)*0.38 +
				float64(lanISPScore)*0.42 +
				float64(dnsScore)*0.20,
		))
	}

	scores := HealthScores{
		Overall:   clampInt(overall, 0, 100),
		WiFi:      wifiScore,
		LANAndISP: lanISPScore,
		Proxy:     proxyScore,
		DNS:       dnsScore,
		HasProxy:  hasProxy,
	}

	advice := buildAdvice(wifiRep, diag, scores)
	root := determineRootCause(wifiRep, diag, scores, advice)
	return scores, root, advice
}

func scoreWiFi(w wifi.WiFiReport, awdl *AWDLReport, rfCoex *RFCoexReport) int {
	if !w.Interface.PowerOn || !w.Interface.Connected {
		return 20
	}
	rssi := w.Interface.RSSI
	// Signal subscore (0-100)
	sigScore := 100
	switch {
	case rssi >= -55:
		sigScore = 100
	case rssi >= -65:
		sigScore = 88
	case rssi >= -72:
		sigScore = 72
	case rssi >= -80:
		sigScore = 52
	default:
		sigScore = 30
	}

	chScore := 80
	switch w.Interface.Band {
	case "2.4GHz":
		chScore = w.Band24.CurrentScore
		if w.Band24.ShouldSwitch {
			chScore = minInt(chScore, 72)
		}
	case "5GHz":
		chScore = w.Band5.CurrentScore
	case "6GHz":
		if w.Band6 != nil {
			chScore = w.Band6.CurrentScore
		}
	}

	score := int(math.Round(float64(sigScore)*0.55 + float64(chScore)*0.45))
	if awdl != nil && awdl.Affected {
		if awdl.ImpactLevel == "significant" {
			score -= 15
		} else {
			score -= 8
		}
	}
	if rfCoex != nil && rfCoex.Affected {
		score -= 8
	}
	return clampInt(score, 0, 100)
}

func scoreLANAndISP(d DiagReport) int {
	score := 100
	if d.GatewayPing.Success {
		if d.GatewayPing.AvgMs > 50 {
			score -= 20
		} else if d.GatewayPing.AvgMs > 30 {
			score -= 10
		}
		if d.GatewayPing.JitterMs > 30 {
			score -= 8
		}
		if d.GatewayPing.LossPct > 0 {
			score -= int(d.GatewayPing.LossPct * 0.8)
		}
	}

	if !d.PhysISPPing.Success {
		score -= 35
	} else {
		if d.PhysISPPing.LossPct > 0 {
			score -= int(math.Min(45, d.PhysISPPing.LossPct*1.5))
		}
		if d.PhysISPPing.AvgMs > 80 {
			score -= 20
		} else if d.PhysISPPing.AvgMs > 45 {
			score -= 8
		}
	}

	// Check physical direct HTTP probes
	for _, p := range d.HTTPProbes {
		if p.Path == "physical_direct" && !p.Success {
			score -= 15
		}
	}
	return clampInt(score, 0, 100)
}

func scoreProxy(d DiagReport) (int, bool) {
	if d.Proxy.Mode == ProxyModeNone || d.Proxy.Mode == ProxyModeEnvOnly {
		return 100, false
	}
	score := 100
	hasSysProxy := d.Proxy.SystemProxy.HTTPEnable || d.Proxy.SystemProxy.HTTPSEnable || d.Proxy.SystemProxy.SOCKSEnable
	if hasSysProxy && !d.Proxy.SystemProxy.Reachable {
		return 15, true
	}
	if d.Proxy.ConflictDetected {
		score -= 14
	}

	var domPhys, domProxy *HTTPProbeResult
	var globalOK, globalTotal int
	var globalTotalMs float64
	for i := range d.HTTPProbes {
		p := &d.HTTPProbes[i]
		if p.Path == "physical_direct" && p.URL == "https://www.baidu.com" {
			domPhys = p
		}
		if p.Path == "system_proxy" && p.URL == "https://www.baidu.com" {
			domProxy = p
		}
		if p.Path == "system_proxy" && p.Category == "global" {
			globalTotal++
			if p.Success {
				globalOK++
				globalTotalMs += p.TotalMs
			}
		}
	}

	if domProxy != nil && !domProxy.Success {
		score -= 25
	} else if domPhys != nil && domProxy != nil && domPhys.Success && domProxy.Success {
		if domProxy.TotalMs-domPhys.TotalMs > 220 {
			score -= 18
		}
	}

	if globalTotal > 0 {
		if globalOK == 0 {
			score -= 35
		} else if globalOK < globalTotal {
			score -= 15
		} else {
			avgGlobal := globalTotalMs / float64(globalOK)
			if avgGlobal > 1500 {
				score -= 18
			} else if avgGlobal > 900 {
				score -= 8
			}
		}
	}

	return clampInt(score, 0, 100), true
}

func scoreDNS(d DiagReport) int {
	score := 100
	if !d.SystemDNSCheck.Success {
		score -= 40
	} else if d.SystemDNSCheck.LatencyMs > 180 {
		score -= 18
	}

	var bestPub *DNSResult
	var dhcpRes *DNSResult
	for i := range d.DNSBenchmarks {
		r := &d.DNSBenchmarks[i]
		if r.Source == "dhcp" && dhcpRes == nil {
			dhcpRes = r
		}
		if r.Source != "dhcp" && r.Success && bestPub == nil {
			bestPub = r
		}
	}
	if dhcpRes != nil && !dhcpRes.Success {
		score -= 20
	} else if dhcpRes != nil && bestPub != nil && dhcpRes.LatencyMs-bestPub.LatencyMs > 40 {
		score -= 12
	}
	return clampInt(score, 0, 100)
}

func buildAdvice(w wifi.WiFiReport, d DiagReport, scores HealthScores) []AdviceItem {
	var items []AdviceItem

	// 1. Dead system proxy check (highest priority)
	hasSysProxy := d.Proxy.SystemProxy.HTTPEnable || d.Proxy.SystemProxy.HTTPSEnable || d.Proxy.SystemProxy.SOCKSEnable
	if hasSysProxy && !d.Proxy.SystemProxy.Reachable {
		items = append(items, AdviceItem{
			ID:          "dead_sys_proxy",
			Severity:    "critical",
			Category:    "proxy",
			Title:       "系统代理已开启但本地端口无响应（常见断网元凶）",
			Description: d.Proxy.SystemProxy.DeadProxyHint + "。代理软件退出后若残留系统代理配置，会导致浏览器无法打开任何网页。",
			ActionID:    "disable_dead_proxy",
			ActionLabel: "一键关闭失效系统代理",
			ActionParam: d.Proxy.Routing.PhysicalService,
		})
	}

	// 2. TUN + System Proxy coexistence conflict
	if d.Proxy.Mode == ProxyModeTUNAndSys && d.Proxy.SystemProxy.Reachable {
		items = append(items, AdviceItem{
			ID:          "tun_sys_coexist",
			Severity:    "warning",
			Category:    "proxy",
			Title:       "同时启用了 TUN 虚拟网卡与系统代理",
			Description: "双模式并存时，浏览器走 HTTP 系统代理而终端/系统服务走 utun TUN，容易引发分流规则不一致或二次握手延迟。建议在代理客户端中仅保留 TUN 模式。",
			ActionID:    "open_proxy_settings",
			ActionLabel: "查看系统代理设置",
		})
	}

	// 3. Domestic traffic routed via proxy or much slower than physical ISP
	var domPhys, domProxy *HTTPProbeResult
	var globalOK, globalTotal int
	for i := range d.HTTPProbes {
		p := &d.HTTPProbes[i]
		if p.Path == "physical_direct" && p.URL == "https://www.baidu.com" {
			domPhys = p
		}
		if p.Path == "system_proxy" && p.URL == "https://www.baidu.com" {
			domProxy = p
		}
		if p.Path == "system_proxy" && p.Category == "global" {
			globalTotal++
			if p.Success {
				globalOK++
			}
		}
	}
	if d.Proxy.Mode != ProxyModeNone && domPhys != nil && domProxy != nil && domPhys.Success {
		if !domProxy.Success {
			items = append(items, AdviceItem{
				ID:          "domestic_proxy_broken",
				Severity:    "critical",
				Category:    "proxy",
				Title:       "物理宽带国内直连正常，但系统/代理路径访问国内站点失败",
				Description: fmt.Sprintf("物理网卡直连百度仅需 %.0f ms，而经过当前代理路径失败（%s），说明代理分流或本地代理核心异常。", domPhys.TotalMs, domProxy.Error),
			})
		} else if domProxy.TotalMs-domPhys.TotalMs > 200 {
			items = append(items, AdviceItem{
				ID:          "domestic_via_proxy",
				Severity:    "warning",
				Category:    "proxy",
				Title:       "国内流量疑似误走代理节点（绕路高延迟）",
				Description: fmt.Sprintf("物理宽带直连百度仅 %.0f ms，而系统默认路径耗时 %.0f ms（慢了 %.0f ms）。建议将代理切换为规则分流（Rule）并确保 GeoIP/国内直连规则生效。", domPhys.TotalMs, domProxy.TotalMs, domProxy.TotalMs-domPhys.TotalMs),
			})
		}
	}

	if d.Proxy.Mode != ProxyModeNone && globalTotal > 0 && globalOK == 0 {
		items = append(items, AdviceItem{
			ID:          "global_proxy_unreachable",
			Severity:    "warning",
			Category:    "proxy",
			Title:       "国际代理节点当前不可用",
			Description: "Google / Cloudflare / GitHub 均无法通过当前代理路径连通，请检查代理客户端节点延迟、订阅有效期或是否开启了全局直连。",
		})
	}

	// 4. Physical ISP issues
	if !d.PhysISPPing.Success || d.PhysISPPing.LossPct >= 5 {
		items = append(items, AdviceItem{
			ID:          "isp_loss",
			Severity:    "critical",
			Category:    "isp",
			Title:       "物理宽带外网丢包或中断（与代理无关）",
			Description: fmt.Sprintf("已通过 %s 绕过所有代理直测 223.5.5.5，丢包率 %.1f%%（平均 %.1f ms）。问题出在路由器 WAN、光猫或运营商链路，建议重启光猫/路由器。", d.Proxy.Routing.PhysicalInterface, d.PhysISPPing.LossPct, d.PhysISPPing.AvgMs),
			ActionID:    "open_router",
			ActionLabel: "打开路由器后台",
			ActionParam: d.Proxy.Routing.PhysicalGateway,
		})
	}

	// 5. Gateway latency / jitter (relaxed thresholds for home Wi-Fi & wireless repeaters)
	if d.GatewayPing.Success {
		gwHighAvg := d.GatewayPing.AvgMs > 30
		gwHighJitter := (d.GatewayPing.JitterMs > 25 && d.GatewayPing.AvgMs > 15) || d.GatewayPing.JitterMs > 35
		gwLoss := d.GatewayPing.LossPct >= 10
		if gwHighAvg || gwHighJitter || gwLoss {
			title := "Mac 到路由器的无线局域网延迟偏高或抖动较大"
			if gwLoss {
				title = fmt.Sprintf("Mac 到路由器网关存在局域网丢包（%.0f%%）", d.GatewayPing.LossPct)
			} else if gwHighAvg && !gwHighJitter {
				title = fmt.Sprintf("Mac 到路由器网关的平均延迟偏高（%.1f ms）", d.GatewayPing.AvgMs)
			}
			items = append(items, AdviceItem{
				ID:          "gateway_jitter",
				Severity:    "warning",
				Category:    "gateway",
				Title:       title,
				Description: fmt.Sprintf("网关 %s 平均延迟 %.1f ms（抖动 %.1f ms，丢包 %.1f%%）。若使用无线中继/Mesh 多跳转发，延迟会略高于单路由直连；如影响游戏或通话，可检查主副路由回程信号或避开拥挤信道。", d.GatewayPing.Target, d.GatewayPing.AvgMs, d.GatewayPing.JitterMs, d.GatewayPing.LossPct),
			})
		}
	}

	// 6. Wi-Fi band & channel optimization
	awdlHandles5GSwitch := d.AWDL != nil && d.AWDL.Affected && w.Band5.AWDLRecommended
	if d.AWDL != nil && d.AWDL.Affected {
		recCh := d.AWDL.RecommendedChannel
		if recCh == 0 {
			recCh = d.AWDL.AWDLSocialChannel
		}
		recW := w.Band5.AWDLRecommendedWidth
		if recW == 0 {
			recW = maxInt(w.Band5.TargetWidth, 80)
		}
		awdlTitle := fmt.Sprintf("隔空投送 (AWDL) 切频影响 Wi-Fi，建议改用 5GHz 信道 %d（%dMHz）", recCh, recW)
		if !w.Band5.AWDLRecommended {
			awdlTitle = fmt.Sprintf("隔空投送 (AWDL) 切频影响 Wi-Fi，但信道 %d 当前极为拥挤", recCh)
		}
		awdlDesc := d.AWDL.Summary
		if w.Band5.AWDLCoChannelNote != "" {
			awdlDesc = fmt.Sprintf("A/B 实测延迟均值 %.1f→%.1f ms（P95 %.1f→%.1f ms，尖峰 %.0f%%）。%s",
				d.AWDL.Baseline.AvgMs, d.AWDL.Active.AvgMs, d.AWDL.Baseline.P95Ms, d.AWDL.Active.P95Ms, d.AWDL.Active.SpikeRatePct, w.Band5.AWDLCoChannelNote)
		}
		items = append(items, AdviceItem{
			ID:          "awdl_channel_conflict",
			Severity:    "warning",
			Category:    "wifi",
			Title:       awdlTitle,
			Description: awdlDesc,
			ActionID:    "open_router",
			ActionLabel: "打开路由器管理页",
			ActionParam: d.Proxy.Routing.PhysicalGateway,
		})
	}

	if w.Interface.Connected {
		if w.Interface.Band == "2.4GHz" && w.Interface.RSSI >= -70 && w.Band5.BestScore >= 75 {
			items = append(items, AdviceItem{
				ID:          "prefer_5ghz",
				Severity:    "warning",
				Category:    "wifi",
				Title:       fmt.Sprintf("当前处于较拥挤的 2.4GHz（信道 %d），建议切换至 5GHz", w.Interface.Channel),
				Description: fmt.Sprintf("当前信号 %d dBm 足够穿墙，5GHz 信道 %d 洁净度达 %d/100，切换后可显著降低延迟并提升数倍速率。", w.Interface.RSSI, w.Band5.BestChannel, w.Band5.BestScore),
				ActionID:    "open_router",
				ActionLabel: "打开路由器管理页",
				ActionParam: d.Proxy.Routing.PhysicalGateway,
			})
		} else if w.Interface.Band == "5GHz" && w.Band5.ShouldSwitch && !awdlHandles5GSwitch {
			title5G := fmt.Sprintf("5GHz 信道 %d 存在同频/邻频重叠，建议改为信道 %d", w.Band5.CurrentChannel, w.Band5.BestChannel)
			if w.Band5.InterferenceReduction == 0 && w.Band5.CurrentWidth > 0 && w.Band5.CurrentWidth < w.Band5.TargetWidth {
				title5G = fmt.Sprintf("5GHz 信道 %d 仅支持 %dMHz 频宽，建议改用信道 %d（%dMHz）", w.Band5.CurrentChannel, w.Band5.CurrentWidth, w.Band5.BestChannel, w.Band5.TargetWidth)
			}
			items = append(items, AdviceItem{
				ID:          "switch_5g_channel",
				Severity:    "warning",
				Category:    "wifi",
				Title:       title5G,
				Description: w.Band5.Summary + "。",
				ActionID:    "open_router",
				ActionLabel: "打开路由器管理页",
				ActionParam: d.Proxy.Routing.PhysicalGateway,
			})
		} else if w.Interface.Band == "2.4GHz" && w.Band24.ShouldSwitch {
			items = append(items, AdviceItem{
				ID:          "switch_24g_channel",
				Severity:    "warning",
				Category:    "wifi",
				Title:       fmt.Sprintf("2.4GHz 信道 %d 干扰严重，建议改为正交信道 %d", w.Band24.CurrentChannel, w.Band24.BestChannel),
				Description: w.Band24.Summary + "。",
				ActionID:    "open_router",
				ActionLabel: "打开路由器管理页",
				ActionParam: d.Proxy.Routing.PhysicalGateway,
			})
		}

		if w.Interface.RSSI < -74 {
			items = append(items, AdviceItem{
				ID:          "weak_rssi",
				Severity:    "warning",
				Category:    "wifi",
				Title:       fmt.Sprintf("Wi-Fi 信号偏弱（%d dBm）", w.Interface.RSSI),
				Description: "弱信号会迫使网卡降低 MCS 调制阶数并频繁重传，导致游戏跳 Ping 或视频缓冲。建议调整路由器天线朝向、减少隔墙或增加 Mesh 子节点。",
			})
		}
	}

	if d.RFCoex != nil && d.RFCoex.Affected {
		items = append(items, AdviceItem{
			ID:          "rf_coex_24g",
			Severity:    "warning",
			Category:    "wifi",
			Title:       d.RFCoex.Title,
			Description: d.RFCoex.Summary,
			ActionID:    "open_wifi_settings",
			ActionLabel: "打开 Wi-Fi 设置",
		})
	}

	// 7. Location permission notice for full SSID/BSSID visibility
	if w.LocationRedacted {
		items = append(items, AdviceItem{
			ID:          "location_permission",
			Severity:    "info",
			Category:    "wifi",
			Title:       "macOS 隐私策略已隐藏周边 Wi-Fi 名称（不影响信道干扰评分）",
			Description: "CoreWLAN 已准确获取周边所有热点的信道、频宽、RSSI 与安全协议用于信道打分。如需在列表中显示具体 SSID/BSSID，可在系统设置中为 NetLens 授权定位服务。",
			ActionID:    "open_location_settings",
			ActionLabel: "打开定位权限设置",
		})
	}

	// 8. DNS optimization suggestion
	var dhcpDNS, bestPub *DNSResult
	for i := range d.DNSBenchmarks {
		r := &d.DNSBenchmarks[i]
		if r.Source == "dhcp" && dhcpDNS == nil {
			dhcpDNS = r
		}
		if r.Source != "dhcp" && r.Success && bestPub == nil {
			bestPub = r
		}
	}
	if dhcpDNS != nil && bestPub != nil && (!dhcpDNS.Success || dhcpDNS.LatencyMs-bestPub.LatencyMs > 25) {
		items = append(items, AdviceItem{
			ID:          "dns_upgrade",
			Severity:    "info",
			Category:    "dns",
			Title:       fmt.Sprintf("建议将路由器/上游 DNS 优化为 %s (%s)", bestPub.Name, bestPub.Server),
			Description: fmt.Sprintf("当前 DHCP DNS (%s) 响应 %.1f ms，而直连测得 %s 仅需 %.1f ms。", dhcpDNS.Server, dhcpDNS.LatencyMs, bestPub.Name, bestPub.LatencyMs),
			ActionID:    "flush_dns",
			ActionLabel: "刷新本机 DNS 缓存",
		})
	}

	// 9. Fake-ICMP educational card when TUN is active
	if d.Proxy.FakeICMPDetected {
		items = append(items, AdviceItem{
			ID:          "fake_icmp_notice",
			Severity:    "info",
			Category:    "proxy",
			Title:       "已自动识别并过滤 TUN 假 Ping (Fake-ICMP)",
			Description: fmt.Sprintf("常规终端 ping 显示 %.2f ms 属于代理虚拟网卡的本地回环假象；NetLens 已通过物理网卡绑定实测到真实宽带延迟为 %.1f ms。",
				d.DefaultISPPing.AvgMs, d.PhysISPPing.AvgMs),
		})
	}

	if len(items) == 0 || scores.Overall >= 88 {
		items = append(items, AdviceItem{
			ID:          "all_good",
			Severity:    "ok",
			Category:    "wifi",
			Title:       "当前网络链路、代理分流与 Wi-Fi 信道整体健康",
			Description: "物理直连、路由器网关、代理链路与无线信道均处于良好状态，无需紧急调整。",
		})
	}
	return items
}

func determineRootCause(w wifi.WiFiReport, d DiagReport, scores HealthScores, advice []AdviceItem) RootCause {
	for _, a := range advice {
		if a.Severity == "critical" {
			return RootCause{
				Severity: "critical",
				Category: a.Category,
				Title:    a.Title,
				Summary:  a.Description,
			}
		}
	}
	for _, a := range advice {
		if a.Severity == "warning" {
			return RootCause{
				Severity: "warning",
				Category: a.Category,
				Title:    a.Title,
				Summary:  a.Description,
			}
		}
	}
	return RootCause{
		Severity: "ok",
		Category: "overall",
		Title:    fmt.Sprintf("网络运行健康（综合评分 %d/100）", scores.Overall),
		Summary:  fmt.Sprintf("物理网卡 %s 宽带直连正常（%.1f ms），当前 Wi-Fi 信道 %d 干扰可控。", d.Proxy.Routing.PhysicalInterface, d.PhysISPPing.AvgMs, w.Interface.Channel),
	}
}

// FormatMarkdownReport renders a full human-readable Markdown diagnostic report.
func FormatMarkdownReport(rep FullReport) string {
	var b strings.Builder
	w := rep.WiFi
	d := rep.Diag

	fmt.Fprintf(&b, "# NetLens macOS 网络与 Wi-Fi 诊断报告\n\n")
	fmt.Fprintf(&b, "- **检测时间**: %s\n", rep.Timestamp.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **综合健康评分**: **%d / 100**（Wi-Fi %d · 宽带 %d · DNS %d",
		d.Scores.Overall, d.Scores.WiFi, d.Scores.LANAndISP, d.Scores.DNS)
	if d.Scores.HasProxy {
		fmt.Fprintf(&b, " · 代理 %d", d.Scores.Proxy)
	}
	fmt.Fprintf(&b, "）\n")
	fmt.Fprintf(&b, "- **核心诊断结论**: %s — %s\n\n", d.RootCause.Title, d.RootCause.Summary)

	fmt.Fprintf(&b, "## 1. 代理与路由拓扑\n\n")
	fmt.Fprintf(&b, "- **代理模式**: %s\n", d.Proxy.ModeLabel)
	if len(d.Proxy.DetectedClients) > 0 {
		fmt.Fprintf(&b, "- **识别到的代理/VPN 客户端**: %s\n", strings.Join(d.Proxy.DetectedClients, ", "))
	}
	fmt.Fprintf(&b, "- **默认路由接口**: `%s` (MTU %d) / **物理接口**: `%s` (`%s`, IP `%s`, 网关 `%s`)\n",
		d.Proxy.Routing.DefaultInterface, d.Proxy.Routing.DefaultMTU,
		d.Proxy.Routing.PhysicalInterface, d.Proxy.Routing.PhysicalService,
		fallbackStr(d.Proxy.Routing.PhysicalIP, "-"), fallbackStr(d.Proxy.Routing.PhysicalGateway, "-"))
	fmt.Fprintf(&b, "- **Fake-IP DNS**: %v · **Fake-ICMP**: %v\n\n", d.Proxy.FakeIPDetected, d.Proxy.FakeICMPDetected)

	fmt.Fprintf(&b, "## 2. 物理直连 vs 代理链路探测\n\n")
	fmt.Fprintf(&b, "- **网关探测 (%s)**: %s · 平均 **%.1f ms** (抖动 %.1f ms, 丢包 %.1f%%)\n",
		d.GatewayPing.Method, d.GatewayPing.Target, d.GatewayPing.AvgMs, d.GatewayPing.JitterMs, d.GatewayPing.LossPct)
	fmt.Fprintf(&b, "- **物理宽带直连 (223.5.5.5)**: 平均 **%.1f ms** (丢包 %.1f%%, TTL %d)\n",
		d.PhysISPPing.AvgMs, d.PhysISPPing.LossPct, d.PhysISPPing.TTL)
	if d.DefaultISPPing != nil {
		fmt.Fprintf(&b, "- **默认路由 Ping (223.5.5.5)**: 平均 **%.2f ms** (TTL %d)\n",
			d.DefaultISPPing.AvgMs, d.DefaultISPPing.TTL)
	}
	fmt.Fprintf(&b, "\n| 探测目标 | 路径 | 状态 | 耗时 (ms) | 远端 IP |\n|---|---|---|---:|---|\n")
	for _, p := range d.HTTPProbes {
		status := "成功"
		if !p.Success {
			status = "失败: " + p.Error
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %.1f | %s |\n", p.Name, p.Path, status, p.TotalMs, fallbackStr(p.RemoteIP, "-"))
	}

	fmt.Fprintf(&b, "\n## 3. Wi-Fi 与信道优化建议\n\n")
	fmt.Fprintf(&b, "- **当前连接**: %s 信道 **%d** (%d MHz), RSSI **%d dBm**, Noise **%d dBm**, SNR **%d dB**, TxRate **%.0f Mbps** (%s)\n",
		fallbackStr(w.Interface.Band, "-"), w.Interface.Channel, w.Interface.ChannelWidth,
		w.Interface.RSSI, w.Interface.Noise, w.Interface.SNR, w.Interface.TxRate, w.LinkRating)
	fmt.Fprintf(&b, "- **2.4GHz 最优推荐**: 信道 **%d** (评分 %d/100) — %s\n", w.Band24.BestChannel, w.Band24.BestScore, w.Band24.Summary)
	fmt.Fprintf(&b, "- **5GHz 最优推荐 (%dMHz)**: 信道 **%d** (评分 %d/100) — %s\n", w.Band5.TargetWidth, w.Band5.BestChannel, w.Band5.BestScore, w.Band5.Summary)
	if d.AWDL != nil {
		if d.AWDL.Baseline.Sent > 0 {
			fmt.Fprintf(&b, "- **隔空投送 (AWDL) 干扰检测**: %s（静默均值 %.1f ms → 活跃 %.1f ms，P95 %.1f → %.1f ms，尖峰 %.0f%%）\n",
				d.AWDL.Title, d.AWDL.Baseline.AvgMs, d.AWDL.Active.AvgMs, d.AWDL.Baseline.P95Ms, d.AWDL.Active.P95Ms, d.AWDL.Active.SpikeRatePct)
		} else {
			fmt.Fprintf(&b, "- **隔空投送 (AWDL) 干扰检测**: %s\n", d.AWDL.Title)
		}
	}
	if d.RFCoex != nil && d.RFCoex.Affected {
		fmt.Fprintf(&b, "- **USB 3.0 / 蓝牙射频共存**: %s — %s\n", d.RFCoex.Title, d.RFCoex.Summary)
	}
	fmt.Fprintf(&b, "\n")

	fmt.Fprintf(&b, "## 4. DNS 测速结果 (物理直连 UDP/53)\n\n")
	fmt.Fprintf(&b, "| DNS 名称 | 服务器 | 延迟 (ms) | 解析结果 |\n|---|---|---:|---|\n")
	for _, r := range d.DNSBenchmarks {
		if r.Success {
			fmt.Fprintf(&b, "| %s | %s | %.1f | %s |\n", r.Name, r.Server, r.LatencyMs, r.ResolvedIP)
		} else {
			fmt.Fprintf(&b, "| %s | %s | 超时 | %s |\n", r.Name, r.Server, r.Error)
		}
	}

	fmt.Fprintf(&b, "\n## 5. 优化建议清单\n\n")
	for i, a := range d.Advice {
		fmt.Fprintf(&b, "%d. **[%s] %s**: %s\n", i+1, strings.ToUpper(a.Severity), a.Title, a.Description)
	}
	return b.String()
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

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
