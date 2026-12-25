package netdiag

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netlens/internal/wifi"
)

// LANSpeedServerInfo describes the built-in lightweight HTTP LAN speed server state.
type LANSpeedServerInfo struct {
	Running    bool     `json:"running"`
	Port       int      `json:"port"`
	ListenAddr string   `json:"listenAddr"`
	URLs       []string `json:"urls"`
	Error      string   `json:"error,omitempty"`
}

// LANSpeedOptions configures a LAN-only throughput test (separating Wi-Fi speed from ISP speed).
type LANSpeedOptions struct {
	Mode        string `json:"mode"` // "netlens" | "http_url" | "iperf3"
	Target      string `json:"target"`
	DurationSec int    `json:"durationSec"`
	Streams     int    `json:"streams"`
}

// LANSpeedReport summarizes local-network throughput and Wi-Fi PHY link efficiency.
type LANSpeedReport struct {
	Timestamp      time.Time `json:"timestamp"`
	Mode           string    `json:"mode"`
	Target         string    `json:"target"`
	Interface      string    `json:"interface"`
	WiFiTxRateMbps float64   `json:"wifiTxRateMbps"`
	RTTMs          float64   `json:"rttMs"`
	DownloadMbps   float64   `json:"downloadMbps"`
	UploadMbps     float64   `json:"uploadMbps"`
	EfficiencyPct  float64   `json:"efficiencyPct"`
	DownloadSeries []float64 `json:"downloadSeries"`
	UploadSeries   []float64 `json:"uploadSeries"`
	Summary        string    `json:"summary"`
	Error          string    `json:"error,omitempty"`
}

// LANSpeedServer hosts local /ping, /download, and /upload endpoints with zero external dependencies.
type LANSpeedServer struct {
	mu     sync.Mutex
	srv    *http.Server
	ln     net.Listener
	port   int
	active bool
}

// Start opens a TCP listener on 0.0.0.0:<port> (falling back to :0 if port == 0) and serves speed test endpoints.
func (s *LANSpeedServer) Start(port int) LANSpeedServerInfo {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.active && s.ln != nil {
		return s.infoLocked("")
	}
	if port <= 0 || port > 65535 {
		port = 18999
	}

	ln, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return LANSpeedServerInfo{
			Running: false,
			Error:   fmt.Sprintf("监听端口 %d 失败: %v", port, err),
		}
	}

	mux := http.NewServeMux()
	zeroChunk := make([]byte, 64*1024)

	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("netlens-pong"))
	})

	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		secs, _ := strconv.Atoi(r.URL.Query().Get("seconds"))
		if secs < 1 || secs > 15 {
			secs = 5
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		deadline := time.Now().Add(time.Duration(secs) * time.Second)
		for time.Now().Before(deadline) {
			if r.Context().Err() != nil {
				return
			}
			if _, wErr := w.Write(zeroChunk); wErr != nil {
				return
			}
		}
	})

	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"receivedBytes":%d}`, n)
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
	}

	s.ln = ln
	s.srv = srv
	s.port = ln.Addr().(*net.TCPAddr).Port
	s.active = true

	go func() {
		_ = srv.Serve(ln)
	}()

	return s.infoLocked("")
}

// Stop shuts down the built-in LAN speed server.
func (s *LANSpeedServer) Stop() LANSpeedServerInfo {
	s.mu.Lock()
	srv := s.srv
	ln := s.ln
	s.srv = nil
	s.ln = nil
	s.port = 0
	s.active = false
	s.mu.Unlock()

	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_ = srv.Shutdown(ctx)
		cancel()
	} else if ln != nil {
		_ = ln.Close()
	}
	return LANSpeedServerInfo{Running: false}
}

func (s *LANSpeedServer) infoLocked(errStr string) LANSpeedServerInfo {
	if !s.active || s.ln == nil {
		return LANSpeedServerInfo{Running: false, Error: errStr}
	}
	return LANSpeedServerInfo{
		Running:    true,
		Port:       s.port,
		ListenAddr: fmt.Sprintf("0.0.0.0:%d", s.port),
		URLs:       collectLocalLANURLs(s.port),
		Error:      errStr,
	}
}

func collectLocalLANURLs(port int) []string {
	var urls []string
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, _ := iface.Addrs()
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok {
					continue
				}
				v4 := ipNet.IP.To4()
				if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() {
					continue
				}
				urls = append(urls, fmt.Sprintf("http://%s:%d", v4.String(), port))
			}
		}
	}
	urls = append(urls, fmt.Sprintf("http://127.0.0.1:%d", port))
	return urls
}

// RunLANSpeedTest measures local LAN throughput via NetLens built-in HTTP server, custom HTTP URL, or iPerf3.
func RunLANSpeedTest(ctx context.Context, proxyState ProxyState, wifiIface wifi.InterfaceInfo, opts LANSpeedOptions) LANSpeedReport {
	physIface := proxyState.Routing.PhysicalInterface
	if physIface == "" {
		physIface = "en0"
	}
	mode := strings.TrimSpace(opts.Mode)
	if mode == "" {
		mode = "netlens"
	}
	dur := opts.DurationSec
	if dur < 2 || dur > 15 {
		dur = 5
	}
	streams := opts.Streams
	if streams < 1 || streams > 4 {
		streams = 2
	}

	rep := LANSpeedReport{
		Timestamp:      time.Now(),
		Mode:           mode,
		Target:         strings.TrimSpace(opts.Target),
		Interface:      physIface,
		WiFiTxRateMbps: wifiIface.TxRate,
	}

	if rep.Target == "" {
		rep.Error = "请先填写目标地址（例如另一台 Mac 的 http://192.168.x.x:18999 或本机回环 http://127.0.0.1:18999）"
		return rep
	}

	switch mode {
	case "iperf3":
		return runIPerf3Client(ctx, rep, dur, streams)
	case "http_url":
		return runHTTPURLDownload(ctx, physIface, rep, dur)
	default:
		return runNetLensLANClient(ctx, physIface, rep, dur, streams)
	}
}

func normalizeNetLensBaseURL(target string) string {
	s := strings.TrimSpace(target)
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return ""
	}
	if u.Port() == "" {
		u.Host = net.JoinHostPort(u.Hostname(), "18999")
	}
	u.Path = ""
	u.RawQuery = ""
	return strings.TrimRight(u.String(), "/")
}

func runNetLensLANClient(ctx context.Context, physIface string, rep LANSpeedReport, durSec, streams int) LANSpeedReport {
	baseURL := normalizeNetLensBaseURL(rep.Target)
	if baseURL == "" {
		rep.Error = "目标地址格式无效"
		return rep
	}
	rep.Target = baseURL

	client := PhysicalHTTPClient(physIface, time.Duration(durSec+5)*time.Second, "223.5.5.5")
	client.Transport.(*http.Transport).DisableKeepAlives = false
	defer closeHTTPClient(client)

	// 1. Ping RTT (average of 3)
	var rttSum float64
	rttOK := 0
	for i := 0; i < 3; i++ {
		t0 := time.Now()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/ping", nil)
		resp, err := client.Do(req)
		if err != nil {
			if i == 0 {
				rep.Error = "无法连接局域网测速服务端: " + simplifyNetErr(err)
				return rep
			}
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		rttSum += float64(time.Since(t0).Microseconds()) / 1000.0
		rttOK++
	}
	if rttOK > 0 {
		rep.RTTMs = round2(rttSum / float64(rttOK))
	}

	// 2. Parallel Download
	dlMbps, dlSeries, dlErr := measureHTTPParallelDownload(ctx, client, fmt.Sprintf("%s/download?seconds=%d", baseURL, durSec), durSec, streams)
	if dlErr != nil {
		rep.Error = "下行测速失败: " + dlErr.Error()
		return rep
	}
	rep.DownloadMbps = dlMbps
	rep.DownloadSeries = dlSeries

	// 3. Parallel Upload
	ulMbps, ulSeries, ulErr := measureHTTPParallelUpload(ctx, client, baseURL+"/upload", durSec, streams)
	if ulErr == nil {
		rep.UploadMbps = ulMbps
		rep.UploadSeries = ulSeries
	}

	if rep.WiFiTxRateMbps > 0 && rep.DownloadMbps > 0 {
		rep.EfficiencyPct = round2(rep.DownloadMbps / rep.WiFiTxRateMbps * 100.0)
	}
	rep.Summary = formatLANSummary(rep)
	return rep
}

func runHTTPURLDownload(ctx context.Context, physIface string, rep LANSpeedReport, durSec int) LANSpeedReport {
	rawURL := strings.TrimSpace(rep.Target)
	if !strings.Contains(rawURL, "://") {
		rawURL = "http://" + rawURL
	}
	client := PhysicalHTTPClient(physIface, time.Duration(durSec+5)*time.Second, "223.5.5.5")
	defer closeHTTPClient(client)

	dlMbps, dlSeries, err := measureHTTPParallelDownload(ctx, client, rawURL, durSec, 1)
	if err != nil {
		rep.Error = "HTTP 内网下载测速失败: " + err.Error()
		return rep
	}
	rep.DownloadMbps = dlMbps
	rep.DownloadSeries = dlSeries
	if rep.WiFiTxRateMbps > 0 && rep.DownloadMbps > 0 {
		rep.EfficiencyPct = round2(rep.DownloadMbps / rep.WiFiTxRateMbps * 100.0)
	}
	rep.Summary = formatLANSummary(rep)
	return rep
}

func measureHTTPParallelDownload(ctx context.Context, client *http.Client, targetURL string, durSec, streams int) (float64, []float64, error) {
	dCtx, cancel := context.WithTimeout(ctx, time.Duration(durSec)*time.Second+1200*time.Millisecond)
	defer cancel()

	var totalBytes atomic.Int64
	var firstErr atomic.Value
	var wg sync.WaitGroup

	stopSampling := make(chan struct{})
	var series []float64
	var serWG sync.WaitGroup
	serWG.Add(1)
	go func() {
		defer serWG.Done()
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		var last int64
		for {
			select {
			case <-stopSampling:
				return
			case <-ticker.C:
				cur := totalBytes.Load()
				delta := cur - last
				last = cur
				series = append(series, round2(float64(delta)*8.0/1e6))
			}
		}
	}()

	start := time.Now()
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, err := http.NewRequestWithContext(dCtx, http.MethodGet, targetURL, nil)
			if err != nil {
				firstErr.CompareAndSwap(nil, err)
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				firstErr.CompareAndSwap(nil, err)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode >= 400 {
				firstErr.CompareAndSwap(nil, fmt.Errorf("HTTP %d", resp.StatusCode))
				return
			}
			buf := make([]byte, 64*1024)
			for {
				n, rErr := resp.Body.Read(buf)
				if n > 0 {
					totalBytes.Add(int64(n))
				}
				if rErr != nil {
					break
				}
			}
		}()
	}

	wg.Wait()
	close(stopSampling)
	serWG.Wait()
	elapsed := time.Since(start).Seconds()
	bytesRead := totalBytes.Load()
	if bytesRead == 0 {
		if v := firstErr.Load(); v != nil {
			return 0, nil, v.(error)
		}
		return 0, nil, fmt.Errorf("未读取到任何响应数据")
	}
	if elapsed <= 0.05 {
		elapsed = float64(durSec)
	}
	mbps := round2(float64(bytesRead) * 8.0 / elapsed / 1e6)
	return mbps, series, nil
}

func measureHTTPParallelUpload(ctx context.Context, client *http.Client, targetURL string, durSec, streams int) (float64, []float64, error) {
	uCtx, cancel := context.WithTimeout(ctx, time.Duration(durSec)*time.Second)
	defer cancel()

	var totalBytes atomic.Int64
	var firstErr atomic.Value
	var wg sync.WaitGroup

	stopSampling := make(chan struct{})
	var series []float64
	var serWG sync.WaitGroup
	serWG.Add(1)
	go func() {
		defer serWG.Done()
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		var last int64
		for {
			select {
			case <-stopSampling:
				return
			case <-ticker.C:
				cur := totalBytes.Load()
				delta := cur - last
				last = cur
				series = append(series, round2(float64(delta)*8.0/1e6))
			}
		}
	}()

	start := time.Now()
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pr, pw := io.Pipe()
			go func() {
				chunk := make([]byte, 64*1024)
				for uCtx.Err() == nil {
					n, wErr := pw.Write(chunk)
					if n > 0 {
						totalBytes.Add(int64(n))
					}
					if wErr != nil {
						break
					}
				}
				_ = pw.Close()
			}()

			req, err := http.NewRequestWithContext(uCtx, http.MethodPost, targetURL, pr)
			if err != nil {
				_ = pr.Close()
				firstErr.CompareAndSwap(nil, err)
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				firstErr.CompareAndSwap(nil, err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}()
	}

	wg.Wait()
	close(stopSampling)
	serWG.Wait()

	elapsed := time.Since(start).Seconds()
	bytesSent := totalBytes.Load()
	if bytesSent == 0 {
		if v := firstErr.Load(); v != nil {
			return 0, nil, v.(error)
		}
		return 0, nil, fmt.Errorf("未发送任何测试数据")
	}
	if elapsed <= 0.05 {
		elapsed = float64(durSec)
	}
	return round2(float64(bytesSent) * 8.0 / elapsed / 1e6), series, nil
}

func runIPerf3Client(ctx context.Context, rep LANSpeedReport, durSec, streams int) LANSpeedReport {
	binPath, err := exec.LookPath("iperf3")
	if err != nil {
		rep.Error = "未检测到本机 iperf3（可通过 brew install iperf3 安装），或改用「NetLens 内置服务端」模式免安装测速。"
		return rep
	}

	host := rep.Target
	port := "5201"
	if h, p, splitErr := net.SplitHostPort(rep.Target); splitErr == nil {
		host = h
		port = p
	}

	tCtx, cancel := context.WithTimeout(ctx, time.Duration(durSec+8)*time.Second)
	defer cancel()
	out, cmdErr := runCmdOutput(tCtx, binPath, "-c", host, "-p", port, "-t", strconv.Itoa(durSec), "-P", strconv.Itoa(streams), "-J")
	if len(out) == 0 && cmdErr != nil {
		rep.Error = "iperf3 执行失败: " + cmdErr.Error()
		return rep
	}

	var parsed struct {
		End struct {
			SumSent     struct{ BitsPerSecond float64 `json:"bits_per_second"` } `json:"sum_sent"`
			SumReceived struct{ BitsPerSecond float64 `json:"bits_per_second"` } `json:"sum_received"`
		} `json:"end"`
		Error string `json:"error"`
	}
	if uErr := json.Unmarshal(out, &parsed); uErr != nil {
		rep.Error = "解析 iperf3 输出失败: " + uErr.Error()
		return rep
	}
	if parsed.Error != "" {
		rep.Error = parsed.Error
		return rep
	}

	rep.DownloadMbps = round2(parsed.End.SumReceived.BitsPerSecond / 1e6)
	rep.UploadMbps = round2(parsed.End.SumSent.BitsPerSecond / 1e6)
	if rep.WiFiTxRateMbps > 0 && rep.DownloadMbps > 0 {
		rep.EfficiencyPct = round2(rep.DownloadMbps / rep.WiFiTxRateMbps * 100.0)
	}
	rep.Summary = formatLANSummary(rep)
	return rep
}

func formatLANSummary(rep LANSpeedReport) string {
	s := fmt.Sprintf("局域网实测下行 %.1f Mbps", rep.DownloadMbps)
	if rep.UploadMbps > 0 {
		s += fmt.Sprintf(" / 上行 %.1f Mbps", rep.UploadMbps)
	}
	if rep.RTTMs > 0 {
		s += fmt.Sprintf("（内网延迟 %.1f ms）", rep.RTTMs)
	}
	if rep.EfficiencyPct > 0 {
		s += fmt.Sprintf(" · 相当于当前 Wi-Fi 协商速率 (%.0f Mbps) 的 %.0f%%", rep.WiFiTxRateMbps, rep.EfficiencyPct)
	}
	return s
}
