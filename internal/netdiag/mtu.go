package netdiag

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MTUProbeStep records a single DF (Don't Fragment) probe attempt during Path MTU discovery.
type MTUProbeStep struct {
	PayloadBytes int     `json:"payloadBytes"`
	MTU          int     `json:"mtu"`
	Success      bool    `json:"success"`
	FragNeeded   bool    `json:"fragNeeded"`
	ReportedMTU  int     `json:"reportedMtu"`
	RTTMs        float64 `json:"rttMs"`
	Detail       string  `json:"detail"`
}

// MTUReport summarizes Path MTU discovery and PMTUD blackhole detection.
type MTUReport struct {
	Timestamp         time.Time      `json:"timestamp"`
	Target            string         `json:"target"`
	Interface         string         `json:"interface"`
	InterfaceMTU      int            `json:"interfaceMtu"`
	TUNInterface      string         `json:"tunInterface,omitempty"`
	TUNMTU            int            `json:"tunMtu,omitempty"`
	PathMTU           int            `json:"pathMtu"`
	BlackholeDetected bool           `json:"blackholeDetected"`
	Status            string         `json:"status"` // "ok" | "suboptimal" | "blackhole"
	Summary           string         `json:"summary"`
	Recommendation    string         `json:"recommendation"`
	Steps             []MTUProbeStep `json:"steps"`
}

var reFragNeededMTU = regexp.MustCompile(`frag needed and DF set \(MTU\s+(\d+)\)`)

// RunMTUTest discovers the effective Path MTU along the physical interface using macOS `ping -D -b <physIface>`
// and checks for PMTUD blackholes or suboptimal PPPoE/TUN MTU mismatches.
func RunMTUTest(ctx context.Context, proxyState ProxyState, target string) MTUReport {
	if strings.TrimSpace(target) == "" {
		target = "223.5.5.5"
	}
	physIface := proxyState.Routing.PhysicalInterface
	if physIface == "" {
		physIface = "en0"
	}
	ifaceMTU := proxyState.Routing.PhysicalMTU
	if ifaceMTU == 0 {
		ifaceMTU = 1500
	}

	rep := MTUReport{
		Timestamp:    time.Now(),
		Target:       target,
		Interface:    physIface,
		InterfaceMTU: ifaceMTU,
	}
	if proxyState.TUNActive {
		rep.TUNInterface = proxyState.Routing.DefaultInterface
		rep.TUNMTU = proxyState.Routing.DefaultMTU
	}

	probe := func(payload int) MTUProbeStep {
		return probeSingleMTU(ctx, physIface, target, payload)
	}

	// Step 1: Test full Ethernet 1500 MTU (1472 ICMP payload + 20 IP + 8 ICMP = 1500 bytes)
	first := probe(1472)
	rep.Steps = append(rep.Steps, first)

	if first.Success {
		rep.PathMTU = 1500
		rep.Status = "ok"
		rep.Summary = fmt.Sprintf("路径最大 MTU 为 1500 字节（物理接口 %s），无分片限制或黑洞。", physIface)
		rep.Recommendation = "当前链路支持完整 1500 字节以太网帧，无需下调路由器或网卡 MTU。"
		return rep
	}

	bestPayload := 0

	// Step 2: If router/gateway explicitly returned ICMP Type 3 Code 4 with Next-Hop MTU, verify it directly
	if first.FragNeeded && first.ReportedMTU >= 576 && first.ReportedMTU < 1500 {
		candPayload := first.ReportedMTU - 28
		sVerify := probe(candPayload)
		rep.Steps = append(rep.Steps, sVerify)
		if sVerify.Success {
			bestPayload = candPayload
			// Also confirm candPayload + 1 fails so Path MTU is exact
			sOver := probe(candPayload + 1)
			rep.Steps = append(rep.Steps, sOver)
		}
	}

	// Step 3: Parallel bracket probe [1464, 1452, 1420, 1392, 1252] then narrow binary search
	if bestPayload == 0 {
		brackets := []int{1464, 1452, 1420, 1392, 1252}
		bracketRes := make([]MTUProbeStep, len(brackets))
		var wg sync.WaitGroup
		for i, p := range brackets {
			wg.Add(1)
			go func(idx, payload int) {
				defer wg.Done()
				bracketRes[idx] = probe(payload)
			}(i, p)
		}
		wg.Wait()
		rep.Steps = append(rep.Steps, bracketRes...)

		highestPass := 0
		lowestFail := 1472
		for _, st := range bracketRes {
			if st.Success {
				if st.PayloadBytes > highestPass {
					highestPass = st.PayloadBytes
				}
			} else if st.PayloadBytes < lowestFail {
				lowestFail = st.PayloadBytes
			}
		}

		if highestPass > 0 {
			bestPayload = highestPass
			if !first.FragNeeded {
				// Silent drop at 1472 while a smaller packet passes -> classic PMTUD blackhole!
				rep.BlackholeDetected = true
			}
			lo, hi := highestPass+1, lowestFail-1
			for lo <= hi {
				if ctx.Err() != nil {
					break
				}
				mid := (lo + hi) / 2
				st := probe(mid)
				rep.Steps = append(rep.Steps, st)
				if st.Success {
					bestPayload = mid
					lo = mid + 1
				} else {
					hi = mid - 1
				}
			}
		}
	}

	if bestPayload == 0 {
		rep.PathMTU = 0
		rep.Status = "blackhole"
		rep.BlackholeDetected = true
		rep.Summary = fmt.Sprintf("未能通过 %s 收到 %s 的 DF 不分片回包，可能存在严苛 ICMP 过滤或链路中断。", physIface, target)
		rep.Recommendation = "请检查目标地址是否可达，或临时更换测试目标（如 119.29.29.29）复测路径 MTU。"
		return rep
	}

	rep.PathMTU = bestPayload + 28

	if rep.BlackholeDetected {
		rep.Status = "blackhole"
		rep.Summary = fmt.Sprintf("检测到 PMTUD 黑洞！MTU 1500 静默丢包未返回 ICMP Frag-Needed，实测最大可用 Path MTU 为 %d 字节。", rep.PathMTU)
		rep.Recommendation = fmt.Sprintf("建议将路由器 WAN/LAN MTU 或代理 TUN MTU 调至 %d（并开启 TCP MSS Clamping），可解决部分 HTTPS 网页加载卡死或 TLS 握手超时。", rep.PathMTU)
		return rep
	}

	if rep.PathMTU < ifaceMTU {
		rep.Status = "suboptimal"
		rep.Summary = fmt.Sprintf("实测 Path MTU 为 %d 字节（低于网卡默认 %d 字节），网关已正确反馈分片提示，无黑洞。", rep.PathMTU, ifaceMTU)
		if rep.TUNInterface != "" && rep.TUNMTU > rep.PathMTU {
			rep.Recommendation = fmt.Sprintf("宽带侧通常因 PPPoE/QinQ 封装将实际 MTU 限制在 %d；建议确认路由器已开启 MSS Clamping，且若隧道内出现网页卡顿可将代理客户端 TUN MTU 设为 %d 或更低（如 1400/1420）。", rep.PathMTU, rep.PathMTU)
		} else {
			rep.Recommendation = fmt.Sprintf("常见于光猫/路由器 PPPoE（1492/1484）。当前设备能收到 ICMP 提示不会卡死，若游戏/特定服务器仍偶发分片慢，可在路由器开启自动 MSS 钳制或将 Mac MTU 设为 %d。", rep.PathMTU)
		}
		return rep
	}

	rep.Status = "ok"
	rep.Summary = fmt.Sprintf("路径 MTU 为 %d 字节，状态正常。", rep.PathMTU)
	rep.Recommendation = "无需修改 MTU 设置。"
	return rep
}

func probeSingleMTU(ctx context.Context, physIface, target string, payload int) MTUProbeStep {
	pCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	args := []string{"-D", "-b", physIface, "-c", "1", "-s", strconv.Itoa(payload), "-W", "700", target}
	outBytes, _ := runCmd(pCtx, "ping", args...)
	return parseMTUPingOutput(string(outBytes), payload)
}

func parseMTUPingOutput(out string, payload int) MTUProbeStep {
	step := MTUProbeStep{
		PayloadBytes: payload,
		MTU:          payload + 28,
	}

	if m := reFragNeededMTU.FindStringSubmatch(out); len(m) == 2 {
		step.FragNeeded = true
		step.ReportedMTU, _ = strconv.Atoi(m[1])
		step.Detail = fmt.Sprintf("收到 ICMP Frag-Needed (提示下一跳 MTU %d)", step.ReportedMTU)
		return step
	}

	st := parsePingOutput(out, "", "", 1)
	if st.Success {
		step.Success = true
		step.RTTMs = round2(st.AvgMs)
		step.Detail = fmt.Sprintf("通过 (%.1f ms)", st.AvgMs)
		return step
	}

	if strings.Contains(strings.ToLower(out), "message too long") {
		step.FragNeeded = true
		step.Detail = "本机内核提示数据包超过接口 MTU (Message too long)"
		return step
	}

	step.Detail = "静默超时 (无回显)"
	return step
}
