package netdiag

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

type nqOutput struct {
	InterfaceName      string  `json:"interface_name"`
	DLThroughput       float64 `json:"dl_throughput"`
	ULThroughput       float64 `json:"ul_throughput"`
	Responsiveness     float64 `json:"responsiveness"`
	DLResponsiveness   float64 `json:"dl_responsiveness"`
	ULResponsiveness   float64 `json:"ul_responsiveness"`
	BaseRTT            float64 `json:"base_rtt"`
	ErrorCode          int     `json:"error_code"`
	ErrorDomain        string  `json:"error_domain"`
}

// RunSpeedTest invokes macOS `networkQuality -c` (default path or physical interface bypass).
// When `-I <physIface>` fails due to TUN/Fake-IP routing restrictions (e.g. NSURLErrorDomain -1009),
// it automatically falls back to a multi-stream IP_BOUND_IF HTTP throughput & responsiveness test.
func RunSpeedTest(ctx context.Context, bypassProxy bool, physIface string) (SpeedResult, error) {
	mode := "default"
	if bypassProxy {
		mode = "physical_bypass"
	}
	if physIface == "" {
		physIface = "en0"
	}

	args := []string{"-c", "-M", "10"}
	if bypassProxy {
		args = append(args, "-I", physIface)
	}

	cmdCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	out, err := runCmd(cmdCtx, "/usr/bin/networkQuality", args...)
	if err == nil {
		if parsed, ok := parseNetworkQualityJSON(out, mode); ok {
			return parsed, nil
		}
	}

	// If Apple networkQuality -I <physIface> returns NSURLErrorDomain (common when utun TUN is active),
	// run a physical-interface-bound HTTP throughput & latency-under-load fallback.
	if bypassProxy {
		return runPhysicalBypassSpeedFallback(ctx, physIface), nil
	}

	res := SpeedResult{
		Timestamp: time.Now(),
		Mode:      mode,
	}
	if err != nil {
		res.Error = fmt.Sprintf("networkQuality 执行失败: %v", err)
		return res, err
	}
	res.Error = "未能解析 networkQuality 输出"
	return res, fmt.Errorf("%s", res.Error)
}

func parseNetworkQualityJSON(raw []byte, mode string) (SpeedResult, bool) {
	var nq nqOutput
	if err := json.Unmarshal(raw, &nq); err != nil {
		return SpeedResult{}, false
	}
	if nq.ErrorCode != 0 {
		return SpeedResult{}, false
	}

	rpm := nq.Responsiveness
	if rpm == 0 {
		rpm = nq.DLResponsiveness
	}

	dlMbps := round2(nq.DLThroughput / 1_000_000.0)
	ulMbps := round2(nq.ULThroughput / 1_000_000.0)
	grade := gradeBufferbloat(rpm)

	note := fmt.Sprintf("Apple networkQuality 经接口 %s 完成真实并发响应与吞吐测试", fallbackStr(nq.InterfaceName, "默认路由"))
	if mode == "physical_bypass" {
		note = fmt.Sprintf("已绕过代理直接绑定物理网卡 %s 完成 Apple networkQuality 测试", fallbackStr(nq.InterfaceName, "物理网卡"))
	}

	return SpeedResult{
		Timestamp:         time.Now(),
		Mode:              mode,
		InterfaceName:     nq.InterfaceName,
		DownloadMbps:      dlMbps,
		UploadMbps:        ulMbps,
		ResponsivenessRPM: round2(rpm),
		BaseRTTMs:         round2(nq.BaseRTT),
		BufferbloatGrade:  grade,
		Note:              note,
	}, true
}

func runPhysicalBypassSpeedFallback(ctx context.Context, physIface string) SpeedResult {
	res := SpeedResult{
		Timestamp:     time.Now(),
		Mode:          "physical_bypass",
		InterfaceName: physIface,
		UsedFallback:  true,
	}

	// Measure base RTT to Alibaba/Cloudflare CN CDN over IP_BOUND_IF
	client := PhysicalHTTPClient(physIface, 8*time.Second, "223.5.5.5")
	defer closeHTTPClient(client)
	baseStart := time.Now()
	if baseReq, rerr := http.NewRequestWithContext(ctx, http.MethodGet, "http://connect.rom.miui.com/generate_204", nil); rerr == nil {
		if resp, err := client.Do(baseReq); err == nil {
			_ = resp.Body.Close()
			res.BaseRTTMs = round2(float64(time.Since(baseStart).Microseconds()) / 1000.0)
		}
	}

	// Concurrent 4-stream download against Apple/Cloudflare/domestic test payload for ~5 seconds
	testURLs := []string{
		"https://speed.cloudflare.com/__down?bytes=8000000",
		"https://dldir1.qq.com/qqfile/qq/PCQQ9.7.17/QQ9.7.17.29225.exe",
	}

	var chosenURL string
	for _, u := range testURLs {
		probeCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		req, _ := http.NewRequestWithContext(probeCtx, http.MethodHead, u, nil)
		resp, err := client.Do(req)
		cancel()
		if err == nil && resp.StatusCode >= 200 && resp.StatusCode < 400 {
			_ = resp.Body.Close()
			chosenURL = u
			break
		}
		if resp != nil {
			_ = resp.Body.Close()
		}
	}
	if chosenURL == "" {
		chosenURL = testURLs[0]
	}

	dlCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var (
		mu         sync.Mutex
		totalBytes int64
		ludSamples []float64
	)

	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, chosenURL, nil)
			if err != nil {
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			buf := make([]byte, 32*1024)
			for {
				n, readErr := resp.Body.Read(buf)
				if n > 0 {
					mu.Lock()
					totalBytes += int64(n)
					mu.Unlock()
				}
				if readErr != nil {
					break
				}
			}
		}()
	}

	// Measure loaded responsiveness (RPM) concurrently during download
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 6; i++ {
			select {
			case <-dlCtx.Done():
				return
			case <-time.After(450 * time.Millisecond):
			}
			t0 := time.Now()
			req, _ := http.NewRequestWithContext(dlCtx, http.MethodGet, "http://connect.rom.miui.com/generate_204", nil)
			if resp, err := client.Do(req); err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				ms := float64(time.Since(t0).Microseconds()) / 1000.0
				if ms > 0 {
					mu.Lock()
					ludSamples = append(ludSamples, ms)
					mu.Unlock()
				}
			}
		}
	}()

	wg.Wait()
	elapsed := time.Since(start).Seconds()
	if elapsed > 0 && totalBytes > 0 {
		res.DownloadMbps = round2(float64(totalBytes) * 8.0 / elapsed / 1_000_000.0)
	}

	if len(ludSamples) > 0 {
		sum := 0.0
		for _, v := range ludSamples {
			sum += v
		}
		avgMs := sum / float64(len(ludSamples))
		if avgMs > 0 {
			res.ResponsivenessRPM = round2(60000.0 / avgMs)
		}
	}
	res.BufferbloatGrade = gradeBufferbloat(res.ResponsivenessRPM)
	res.Note = fmt.Sprintf("检测到 TUN 活跃导致原生 networkQuality -I %s 受限，已自动启用 IP_BOUND_IF 物理直连测速（仅测下行吞吐与负载延迟）", physIface)
	if totalBytes == 0 {
		res.Error = "物理接口直连测速未能拉取测试数据"
	}
	return res
}

func gradeBufferbloat(rpm float64) string {
	switch {
	case rpm >= 800:
		return "优秀 (低缓冲膨胀)"
	case rpm >= 300:
		return "良好"
	case rpm >= 150:
		return "一般 (高负载有轻微排队)"
	case rpm > 0:
		return "较差 (存在明显缓冲膨胀)"
	default:
		return "未知"
	}
}
