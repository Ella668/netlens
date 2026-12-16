package netdiag

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// VPSNodeSpec defines one remote VPS target to benchmark.
type VPSNodeSpec struct {
	Name         string `json:"name"`
	Host         string `json:"host"`
	User         string `json:"user"`
	SSHPort      int    `json:"sshPort"`
	TCPPort      int    `json:"tcpPort"`
	AuthType     string `json:"authType,omitempty"` // "key" | "password"
	IdentityFile string `json:"identityFile,omitempty"`
	Password     string `json:"password,omitempty"`
}

// VPSBenchOptions configures a multi-VPS direct comparison benchmark.
type VPSBenchOptions struct {
	Nodes              []VPSNodeSpec `json:"nodes"`
	BypassProxy        bool          `json:"bypassProxy"`
	PingCount          int           `json:"pingCount"`
	TCPProbes          int           `json:"tcpProbes"`
	StreamDurationSec  int           `json:"streamDurationSec"`
	IncludeMultiStream bool          `json:"includeMultiStream"`
	IncludeUpload      bool          `json:"includeUpload"`
	SkipBandwidth      bool          `json:"skipBandwidth"`
}

// VPSBenchProgress streams live progress updates during RunVPSBenchmark.
type VPSBenchProgress struct {
	Step    string `json:"step"`
	Percent int    `json:"percent"`
	Detail  string `json:"detail"`
}

// VPSLatencyStats holds percentile, jitter, loss, and spike statistics for ICMP/TCP probes.
type VPSLatencyStats struct {
	Sent          int     `json:"sent"`
	Received      int     `json:"received"`
	LossPct       float64 `json:"lossPct"`
	MinMs         float64 `json:"minMs"`
	P50Ms         float64 `json:"p50Ms"`
	AvgMs         float64 `json:"avgMs"`
	P95Ms         float64 `json:"p95Ms"`
	P99Ms         float64 `json:"p99Ms"`
	MaxMs         float64 `json:"maxMs"`
	JitterMs      float64 `json:"jitterMs"`
	StddevMs      float64 `json:"stddevMs"`
	SpikeCount    int     `json:"spikeCount"`
	SpikePct      float64 `json:"spikePct"`
	SpikeThreshMs float64 `json:"spikeThreshMs"`
}

// VPSBandwidthStats holds sustained throughput and stability (CV%, half-split) statistics.
type VPSBandwidthStats struct {
	AvgMbps        float64   `json:"avgMbps"`
	MinMbps        float64   `json:"minMbps"`
	P50Mbps        float64   `json:"p50Mbps"`
	MaxMbps        float64   `json:"maxMbps"`
	CVPct          float64   `json:"cvPct"`
	FirstHalfMbps  float64   `json:"firstHalfMbps"`
	SecondHalfMbps float64   `json:"secondHalfMbps"`
	SeriesMbps     []float64 `json:"seriesMbps"`
	TotalMB        float64   `json:"totalMb"`
	ElapsedSec     float64   `json:"elapsedSec"`
	Error          string    `json:"error,omitempty"`
}

// VPSNodeResult aggregates all latency, bandwidth, and grading metrics for one VPS.
type VPSNodeResult struct {
	Spec           VPSNodeSpec       `json:"spec"`
	ResolvedIP     string            `json:"resolvedIp"`
	DirectClientIP string            `json:"directClientIp,omitempty"`
	SSHOK          bool              `json:"sshOk"`
	SSHError       string            `json:"sshError,omitempty"`
	Ping           VPSLatencyStats   `json:"ping"`
	TCP            VPSLatencyStats   `json:"tcp"`
	Download1      VPSBandwidthStats `json:"download1"`
	Download4      VPSBandwidthStats `json:"download4"`
	Upload1        VPSBandwidthStats `json:"upload1"`
	StabilityGrade string            `json:"stabilityGrade"`
	Verdict        string            `json:"verdict"`
}

// VPSBenchReport summarizes a full multi-VPS comparison run.
type VPSBenchReport struct {
	Timestamp         time.Time       `json:"timestamp"`
	PhysicalInterface string          `json:"physicalInterface"`
	LocalIPv4         string          `json:"localIpv4"`
	BypassProxy       bool            `json:"bypassProxy"`
	Results           []VPSNodeResult `json:"results"`
	BestLatencyName   string          `json:"bestLatencyName"`
	BestDownloadName  string          `json:"bestDownloadName"`
	Summary           string          `json:"summary"`
	Markdown          string          `json:"markdown"`
}

var (
	reSampleTime = regexp.MustCompile(`time=([\d.]+)\s*ms`)
	rePktSummary = regexp.MustCompile(`(\d+)\s+packets transmitted,\s+(\d+)\s+(?:packets\s+)?received`)
)

// RunVPSBenchmark runs interleaved latency, TCP connect, and SSH throughput/stability tests across nodes.
func RunVPSBenchmark(ctx context.Context, proxyState ProxyState, opts VPSBenchOptions, onProgress ProgressFunc) (VPSBenchReport, error) {
	if len(opts.Nodes) == 0 {
		return VPSBenchReport{}, fmt.Errorf("请至少添加一个 VPS 节点")
	}

	reportProgress := func(step string, pct int, detail string) {
		if onProgress != nil {
			onProgress(step, pct, detail)
		}
	}

	physIface := fallbackStr(proxyState.Routing.PhysicalInterface, "en0")
	localV4 := proxyState.Routing.PhysicalIP
	if localV4 == "" {
		localV4 = lookupIfaceIPv4(physIface)
	}

	normOpts := normalizeVPSBenchOptions(opts)

	rep := VPSBenchReport{
		Timestamp:         time.Now(),
		PhysicalInterface: physIface,
		LocalIPv4:         localV4,
		BypassProxy:       normOpts.BypassProxy,
		Results:           make([]VPSNodeResult, len(normOpts.Nodes)),
	}

	reportProgress("resolve", 5, fmt.Sprintf("正在解析 %d 台 VPS 地址并校验物理接口 %s (%s)…", len(normOpts.Nodes), physIface, fallbackStr(localV4, "-")))

	for i, spec := range normOpts.Nodes {
		res := VPSNodeResult{Spec: spec}
		ip, err := resolveNodeIPv4(ctx, spec.Host, physIface, normOpts.BypassProxy)
		if err != nil {
			res.SSHError = fmt.Sprintf("解析失败: %v", err)
			res.Verdict = "主机名解析失败"
			res.StabilityGrade = "异常"
		} else {
			res.ResolvedIP = ip
		}
		rep.Results[i] = res
	}

	// 1. Direct SSH check (when bandwidth tests are enabled)
	if !normOpts.SkipBandwidth {
		reportProgress("ssh_check", 12, "正在校验直连 SSH 通道与出口 IP…")
		for i := range rep.Results {
			if ctx.Err() != nil {
				sanitizeVPSReportPasswords(&rep)
				return rep, ctx.Err()
			}
			r := &rep.Results[i]
			if r.ResolvedIP == "" {
				continue
			}
			clientIP, err := checkDirectSSH(ctx, r.Spec, r.ResolvedIP, physIface, normOpts.BypassProxy)
			if err != nil {
				r.SSHOK = false
				r.SSHError = err.Error()
			} else {
				r.SSHOK = true
				r.DirectClientIP = clientIP
			}
		}
	}

	// 2. Interleaved ICMP Ping (2 rounds)
	reportProgress("ping", 22, fmt.Sprintf("正在执行 2 轮交错 ICMP Ping（每台共 %d 包）…", normOpts.PingCount))
	pingSamples := make([][]float64, len(rep.Results))
	pingTx := make([]int, len(rep.Results))
	pingRx := make([]int, len(rep.Results))
	halfPings := []int{normOpts.PingCount / 2, normOpts.PingCount - normOpts.PingCount/2}
	bindIf := ""
	if normOpts.BypassProxy {
		bindIf = physIface
	}
	for rnd, cnt := range halfPings {
		if cnt <= 0 {
			continue
		}
		for i := range rep.Results {
			if ctx.Err() != nil {
				sanitizeVPSReportPasswords(&rep)
				return rep, ctx.Err()
			}
			r := &rep.Results[i]
			if r.ResolvedIP == "" {
				continue
			}
			reportProgress("ping", 22+rnd*8, fmt.Sprintf("ICMP 第 %d/2 轮: %s (%s)…", rnd+1, r.Spec.Name, r.ResolvedIP))
			tx, rx, rtts := runVPSSinglePing(ctx, bindIf, r.ResolvedIP, cnt)
			pingTx[i] += tx
			pingRx[i] += rx
			pingSamples[i] = append(pingSamples[i], rtts...)
		}
	}
	for i := range rep.Results {
		rep.Results[i].Ping = summarizeVPSLatency(pingTx[i], pingRx[i], pingSamples[i])
	}

	// 3. Interleaved TCP port connect probes
	reportProgress("tcp", 40, fmt.Sprintf("正在执行交错 TCP 建连测试（每台 %d 次）…", normOpts.TCPProbes))
	tcpSamples := make([][]float64, len(rep.Results))
	var dialer *net.Dialer
	if normOpts.BypassProxy {
		dialer = PhysicalDialer(physIface, 4*time.Second, "223.5.5.5")
	} else {
		dialer = &net.Dialer{Timeout: 4 * time.Second}
	}
	for probeIdx := 0; probeIdx < normOpts.TCPProbes; probeIdx++ {
		for i := range rep.Results {
			if ctx.Err() != nil {
				sanitizeVPSReportPasswords(&rep)
				return rep, ctx.Err()
			}
			r := &rep.Results[i]
			if r.ResolvedIP == "" {
				continue
			}
			addr := net.JoinHostPort(r.ResolvedIP, strconv.Itoa(r.Spec.TCPPort))
			t0 := time.Now()
			conn, err := dialer.DialContext(ctx, "tcp4", addr)
			if err == nil {
				_ = conn.Close()
				ms := float64(time.Since(t0).Microseconds()) / 1000.0
				tcpSamples[i] = append(tcpSamples[i], ms)
			}
			select {
			case <-ctx.Done():
				sanitizeVPSReportPasswords(&rep)
				return rep, ctx.Err()
			case <-time.After(90 * time.Millisecond):
			}
		}
	}
	for i := range rep.Results {
		if rep.Results[i].ResolvedIP != "" {
			rep.Results[i].TCP = summarizeVPSLatency(normOpts.TCPProbes, len(tcpSamples[i]), tcpSamples[i])
		}
	}

	// 4. Bandwidth tests (when enabled & SSH succeeds)
	if !normOpts.SkipBandwidth {
		type dlRound struct {
			series  []float64
			totalB  int64
			elapsed float64
		}
		dl1Rounds := make([][]dlRound, len(rep.Results))
		dl1Errs := make([]string, len(rep.Results))

		for rnd := 0; rnd < 2; rnd++ {
			for i := range rep.Results {
				if ctx.Err() != nil {
					sanitizeVPSReportPasswords(&rep)
					return rep, ctx.Err()
				}
				r := &rep.Results[i]
				if !r.SSHOK {
					continue
				}
				pct := 52 + rnd*12 + (i*10)/max(1, len(rep.Results))
				reportProgress("dl1", pct, fmt.Sprintf("单流下行 第 %d/2 轮: %s (%ds)…", rnd+1, r.Spec.Name, normOpts.StreamDurationSec))
				series, totalB, elapsed, err := runSSHSingleDownload(ctx, r.Spec, r.ResolvedIP, physIface, normOpts.BypassProxy, normOpts.StreamDurationSec)
				if err != nil {
					dl1Errs[i] = err.Error()
					continue
				}
				dl1Rounds[i] = append(dl1Rounds[i], dlRound{series: series, totalB: totalB, elapsed: elapsed})
			}
		}
		for i := range rep.Results {
			r := &rep.Results[i]
			if !r.SSHOK {
				r.Download1.Error = fallbackStr(r.SSHError, "SSH 未连通")
				continue
			}
			rounds := dl1Rounds[i]
			if len(rounds) == 0 {
				r.Download1.Error = fallbackStr(dl1Errs[i], "单流下行测速失败")
				continue
			}
			var totalB int64
			var totalEl float64
			for _, rd := range rounds {
				totalB += rd.totalB
				totalEl += rd.elapsed
			}
			r.Download1 = summarizeVPSBandwidthRounds(extractRoundSeries(rounds, func(d dlRound) []float64 { return d.series }), totalB, totalEl)
		}

		// 4b. 4-stream concurrent download
		if normOpts.IncludeMultiStream {
			for i := range rep.Results {
				if ctx.Err() != nil {
					sanitizeVPSReportPasswords(&rep)
					return rep, ctx.Err()
				}
				r := &rep.Results[i]
				if !r.SSHOK {
					r.Download4.Error = fallbackStr(r.SSHError, "SSH 未连通")
					continue
				}
				pct := 76 + (i*10)/max(1, len(rep.Results))
				reportProgress("dl4", pct, fmt.Sprintf("4 并发下行测速: %s (%ds)…", r.Spec.Name, normOpts.StreamDurationSec))
				series, totalB, elapsed, err := runSSHMultiDownload(ctx, r.Spec, r.ResolvedIP, physIface, normOpts.BypassProxy, 4, normOpts.StreamDurationSec)
				if err != nil {
					r.Download4.Error = err.Error()
					continue
				}
				r.Download4 = summarizeVPSBandwidthRounds([][]float64{series}, totalB, elapsed)
			}
		}

		// 4c. Single-stream upload
		if normOpts.IncludeUpload {
			for i := range rep.Results {
				if ctx.Err() != nil {
					sanitizeVPSReportPasswords(&rep)
					return rep, ctx.Err()
				}
				r := &rep.Results[i]
				if !r.SSHOK {
					r.Upload1.Error = fallbackStr(r.SSHError, "SSH 未连通")
					continue
				}
				pct := 86 + (i*10)/max(1, len(rep.Results))
				reportProgress("ul1", pct, fmt.Sprintf("单流上行测速: %s (%ds)…", r.Spec.Name, normOpts.StreamDurationSec))
				series, totalB, elapsed, err := runSSHSingleUpload(ctx, r.Spec, r.ResolvedIP, physIface, normOpts.BypassProxy, normOpts.StreamDurationSec)
				if err != nil {
					r.Upload1.Error = err.Error()
					continue
				}
				r.Upload1 = summarizeVPSBandwidthRounds([][]float64{series}, totalB, elapsed)
			}
		}
	}

	reportProgress("summary", 97, "正在汇总对比数据与稳定性评分…")
	for i := range rep.Results {
		grade, verdict := gradeVPSNode(rep.Results[i], normOpts.SkipBandwidth)
		rep.Results[i].StabilityGrade = grade
		rep.Results[i].Verdict = verdict
	}
	rep.BestLatencyName, rep.BestDownloadName, rep.Summary = buildVPSSummary(rep.Results, normOpts.SkipBandwidth)
	sanitizeVPSReportPasswords(&rep)
	rep.Markdown = formatVPSBenchMarkdown(rep, normOpts)

	reportProgress("done", 100, "多机对比测速完成")
	return rep, nil
}

func sanitizeVPSReportPasswords(rep *VPSBenchReport) {
	for i := range rep.Results {
		rep.Results[i].Spec.Password = ""
	}
}

func extractRoundSeries[T any](items []T, getter func(T) []float64) [][]float64 {
	out := make([][]float64, 0, len(items))
	for _, it := range items {
		out = append(out, getter(it))
	}
	return out
}

func normalizeVPSBenchOptions(opts VPSBenchOptions) VPSBenchOptions {
	out := opts
	if out.PingCount <= 0 {
		out.PingCount = 30
	}
	out.PingCount = clampInt(out.PingCount, 10, 120)
	if out.TCPProbes <= 0 {
		out.TCPProbes = 16
	}
	out.TCPProbes = clampInt(out.TCPProbes, 4, 40)
	if out.StreamDurationSec <= 0 {
		out.StreamDurationSec = 10
	}
	out.StreamDurationSec = clampInt(out.StreamDurationSec, 4, 30)

	nodes := make([]VPSNodeSpec, 0, len(opts.Nodes))
	for i, n := range opts.Nodes {
		host := strings.TrimSpace(n.Host)
		if host == "" {
			continue
		}
		name := strings.TrimSpace(n.Name)
		if name == "" {
			name = fmt.Sprintf("VPS-%d", i+1)
		}
		user := strings.TrimSpace(n.User)
		if user == "" {
			user = "root"
		}
		sshPort := n.SSHPort
		if sshPort <= 0 {
			sshPort = 22
		}
		tcpPort := n.TCPPort
		if tcpPort <= 0 {
			tcpPort = 443
		}
		authType := strings.ToLower(strings.TrimSpace(n.AuthType))
		nodes = append(nodes, VPSNodeSpec{
			Name:         name,
			Host:         host,
			User:         user,
			SSHPort:      sshPort,
			TCPPort:      tcpPort,
			AuthType:     authType,
			IdentityFile: strings.TrimSpace(n.IdentityFile),
			Password:     n.Password,
		})
	}
	out.Nodes = nodes
	return out
}

func expandHomePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func passwordAuthMethods(password string) []ssh.AuthMethod {
	return []ssh.AuthMethod{
		ssh.Password(password),
		ssh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range questions {
				answers[i] = password
			}
			return answers, nil
		}),
	}
}

func buildSSHAuthMethods(spec VPSNodeSpec) ([]ssh.AuthMethod, error) {
	authType := strings.ToLower(strings.TrimSpace(spec.AuthType))
	if authType == "" {
		if spec.Password != "" && strings.TrimSpace(spec.IdentityFile) == "" {
			authType = "password"
		} else {
			authType = "key"
		}
	}

	if authType == "password" {
		if spec.Password == "" {
			return nil, fmt.Errorf("密码认证模式下密码不能为空")
		}
		return passwordAuthMethods(spec.Password), nil
	}

	var methods []ssh.AuthMethod
	var keyErr error

	keyPath := expandHomePath(spec.IdentityFile)
	if keyPath != "" {
		keyBytes, err := os.ReadFile(keyPath)
		if err != nil {
			keyErr = fmt.Errorf("读取私钥 %s 失败: %w", keyPath, err)
		} else {
			signer, err := ssh.ParsePrivateKey(keyBytes)
			if err != nil {
				var passErr *ssh.PassphraseMissingError
				if errors.As(err, &passErr) && spec.Password != "" {
					signer, err = ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(spec.Password))
				}
			}
			if err != nil {
				keyErr = fmt.Errorf("解析私钥 %s 失败: %w", keyPath, err)
			} else {
				methods = append(methods, ssh.PublicKeys(signer))
			}
		}
	}

	if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
		if agentConn, err := net.DialTimeout("unix", sock, time.Second); err == nil {
			ag := agent.NewClient(agentConn)
			if signers, err := ag.Signers(); err == nil && len(signers) > 0 {
				methods = append(methods, ssh.PublicKeys(signers...))
			} else {
				_ = agentConn.Close()
			}
		}
	}

	if strings.TrimSpace(spec.AuthType) == "" && spec.Password != "" {
		methods = append(methods, passwordAuthMethods(spec.Password)...)
	}

	if len(methods) == 0 {
		if keyErr != nil {
			return nil, keyErr
		}
		return nil, fmt.Errorf("未配置可用的 SSH 私钥或密码")
	}
	return methods, nil
}

func dialVPSSSH(ctx context.Context, spec VPSNodeSpec, resolvedIP, physIface string, bypass bool) (*ssh.Client, error) {
	auths, err := buildSSHAuthMethods(spec)
	if err != nil {
		return nil, err
	}

	var dialer *net.Dialer
	if bypass {
		dialer = PhysicalDialer(physIface, 8*time.Second, "223.5.5.5")
	} else {
		dialer = &net.Dialer{Timeout: 8 * time.Second}
	}

	addr := net.JoinHostPort(resolvedIP, strconv.Itoa(spec.SSHPort))
	rawConn, err := dialer.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return nil, err
	}

	stopCancel := context.AfterFunc(ctx, func() {
		_ = rawConn.Close()
	})

	_ = rawConn.SetDeadline(time.Now().Add(10 * time.Second))
	cfg := &ssh.ClientConfig{
		User:            spec.User,
		Auth:            auths,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         8 * time.Second,
		Config: ssh.Config{
			Ciphers: []string{
				"aes128-gcm@openssh.com",
				"chacha20-poly1305@openssh.com",
				"aes256-gcm@openssh.com",
				"aes128-ctr",
				"aes256-ctr",
			},
		},
	}

	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, cfg)
	if err != nil {
		stopCancel()
		_ = rawConn.Close()
		return nil, err
	}
	_ = rawConn.SetDeadline(time.Time{})

	client := ssh.NewClient(sshConn, chans, reqs)
	// Stop the initial dial cancel watcher and attach a client-closing watcher instead.
	stopCancel()
	stopClientCancel := context.AfterFunc(ctx, func() {
		_ = client.Close()
	})
	_ = stopClientCancel // kept active for ctx lifetime; client.Close() is idempotent
	return client, nil
}

func lookupIfaceIPv4(ifName string) string {
	iface, err := net.InterfaceByName(ifName)
	if err != nil || iface == nil {
		return ""
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok {
			if v4 := ipNet.IP.To4(); v4 != nil && !v4.IsLoopback() {
				return v4.String()
			}
		}
	}
	return ""
}

func resolveNodeIPv4(ctx context.Context, host, physIface string, bypass bool) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String(), nil
		}
		return "", fmt.Errorf("暂仅支持 IPv4 地址: %s", host)
	}
	rCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var resolver *net.Resolver
	if bypass {
		resolver = PhysicalDialer(physIface, 4*time.Second, "223.5.5.5").Resolver
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	ips, err := resolver.LookupIP(rCtx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("无法解析 %s: %v", host, err)
	}
	return ips[0].String(), nil
}

func checkDirectSSH(ctx context.Context, spec VPSNodeSpec, resolvedIP, physIface string, bypass bool) (string, error) {
	sCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	client, err := dialVPSSSH(sCtx, spec, resolvedIP, physIface, bypass)
	if err != nil {
		return "", err
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()

	out, err := sess.CombinedOutput(`echo "$SSH_CONNECTION"`)
	txt := strings.TrimSpace(string(out))
	if err != nil {
		if txt == "" {
			return "", err
		}
		return "", fmt.Errorf("%s", firstLine(txt))
	}
	fields := strings.Fields(txt)
	if len(fields) == 0 {
		return "", fmt.Errorf("未获取到 SSH_CONNECTION")
	}
	return fields[0], nil
}

func firstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return s
}

func runVPSSinglePing(ctx context.Context, bindIface, targetIP string, count int) (int, int, []float64) {
	var args []string
	if bindIface != "" {
		args = append(args, "-b", bindIface)
	}
	args = append(args, "-c", strconv.Itoa(count), "-i", "0.2", "-W", "1000", targetIP)
	pCtx, cancel := context.WithTimeout(ctx, time.Duration(count)*400*time.Millisecond+3*time.Second)
	defer cancel()
	out, _ := runCmd(pCtx, "/sbin/ping", args...)
	return parsePingSamples(string(out), count)
}

func parsePingSamples(out string, fallbackTx int) (int, int, []float64) {
	var rtts []float64
	scanner := bufio.NewScanner(strings.NewReader(out))
	for scanner.Scan() {
		line := scanner.Text()
		if m := reSampleTime.FindStringSubmatch(line); len(m) >= 2 {
			if v, err := strconv.ParseFloat(m[1], 64); err == nil {
				rtts = append(rtts, v)
			}
		}
	}
	tx := fallbackTx
	rx := len(rtts)
	if m := rePktSummary.FindStringSubmatch(out); len(m) >= 3 {
		if v, err := strconv.Atoi(m[1]); err == nil {
			tx = v
		}
		if v, err := strconv.Atoi(m[2]); err == nil {
			rx = v
		}
	}
	return tx, rx, rtts
}

func percentileSorted(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	k := float64(len(sorted)-1) * (p / 100.0)
	f := math.Floor(k)
	c := math.Ceil(k)
	if f == c {
		return sorted[int(k)]
	}
	return sorted[int(f)]*(c-k) + sorted[int(c)]*(k-f)
}

func summarizeVPSLatency(sent, received int, rtts []float64) VPSLatencyStats {
	st := VPSLatencyStats{
		Sent:     sent,
		Received: received,
	}
	if sent > 0 {
		loss := float64(sent-received) / float64(sent) * 100.0
		if loss < 0 {
			loss = 0
		}
		st.LossPct = round2(loss)
	}
	if len(rtts) == 0 {
		return st
	}

	sorted := slices.Clone(rtts)
	slices.Sort(sorted)

	sum := 0.0
	for _, v := range rtts {
		sum += v
	}
	avg := sum / float64(len(rtts))

	var sqDiff float64
	for _, v := range rtts {
		d := v - avg
		sqDiff += d * d
	}
	stddev := math.Sqrt(sqDiff / float64(len(rtts)))

	var jitterSum float64
	for i := 1; i < len(rtts); i++ {
		jitterSum += math.Abs(rtts[i] - rtts[i-1])
	}
	jitter := 0.0
	if len(rtts) > 1 {
		jitter = jitterSum / float64(len(rtts)-1)
	}

	p50 := percentileSorted(sorted, 50)
	thresh := math.Max(2.0*p50, 120.0)
	spikes := 0
	for _, v := range rtts {
		if v > thresh {
			spikes++
		}
	}

	st.MinMs = round2(sorted[0])
	st.P50Ms = round2(p50)
	st.AvgMs = round2(avg)
	st.P95Ms = round2(percentileSorted(sorted, 95))
	st.P99Ms = round2(percentileSorted(sorted, 99))
	st.MaxMs = round2(sorted[len(sorted)-1])
	st.JitterMs = round2(jitter)
	st.StddevMs = round2(stddev)
	st.SpikeCount = spikes
	st.SpikePct = round2(float64(spikes) / float64(len(rtts)) * 100.0)
	st.SpikeThreshMs = round2(thresh)
	return st
}

func runSSHSingleDownload(ctx context.Context, spec VPSNodeSpec, resolvedIP, physIface string, bypass bool, durationSec int) ([]float64, int64, float64, error) {
	totalCtx, cancel := context.WithTimeout(ctx, time.Duration(durationSec+12)*time.Second)
	defer cancel()

	client, err := dialVPSSSH(totalCtx, spec, resolvedIP, physIface, bypass)
	if err != nil {
		return nil, 0, 0, err
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return nil, 0, 0, err
	}
	defer sess.Close()

	var stderrBuf bytes.Buffer
	sess.Stderr = &stderrBuf
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return nil, 0, 0, err
	}
	if err := sess.Start("dd if=/dev/zero bs=65536 status=none 2>/dev/null"); err != nil {
		return nil, 0, 0, err
	}

	buckets := make([]int64, durationSec)
	var (
		totalBytes int64
		startTime  time.Time
		started    bool
		timerOnce  sync.Once
	)
	doneRead := make(chan error, 1)
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, rerr := stdout.Read(buf)
			if n > 0 {
				now := time.Now()
				timerOnce.Do(func() {
					startTime = now
					started = true
					go func() {
						select {
						case <-totalCtx.Done():
						case <-time.After(time.Duration(durationSec) * time.Second):
						}
						_ = sess.Close()
						_ = client.Close()
					}()
				})
				sec := int(now.Sub(startTime).Seconds())
				if sec >= 0 && sec < durationSec {
					buckets[sec] += int64(n)
					totalBytes += int64(n)
				}
			}
			if rerr != nil {
				doneRead <- rerr
				return
			}
		}
	}()

	readErr := <-doneRead
	_ = sess.Wait()
	if !started || totalBytes == 0 {
		msg := strings.TrimSpace(stderrBuf.String())
		if msg != "" {
			return nil, 0, 0, fmt.Errorf("%s", firstLine(msg))
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, 0, 0, readErr
		}
		return nil, 0, 0, fmt.Errorf("未收到下行数据")
	}

	elapsed := math.Min(time.Since(startTime).Seconds(), float64(durationSec))
	if elapsed < 0.5 {
		elapsed = float64(durationSec)
	}
	return bucketsToSeries(buckets, durationSec), totalBytes, elapsed, nil
}

func runSSHMultiDownload(ctx context.Context, spec VPSNodeSpec, resolvedIP, physIface string, bypass bool, streams, durationSec int) ([]float64, int64, float64, error) {
	totalCtx, cancel := context.WithTimeout(ctx, time.Duration(durationSec+14)*time.Second)
	defer cancel()

	var (
		mu        sync.Mutex
		startOnce sync.Once
		startTime time.Time
		buckets   = make([]int64, durationSec)
		totalB    int64
		closers   []func()
		firstErr  string
	)

	closeAll := func() {
		mu.Lock()
		list := slices.Clone(closers)
		mu.Unlock()
		for _, fn := range list {
			fn()
		}
	}

	var wg sync.WaitGroup
	for s := 0; s < streams; s++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			client, err := dialVPSSSH(totalCtx, spec, resolvedIP, physIface, bypass)
			if err != nil {
				mu.Lock()
				if firstErr == "" {
					firstErr = err.Error()
				}
				mu.Unlock()
				return
			}
			defer client.Close()

			sess, err := client.NewSession()
			if err != nil {
				mu.Lock()
				if firstErr == "" {
					firstErr = err.Error()
				}
				mu.Unlock()
				return
			}
			defer sess.Close()

			var stderrBuf bytes.Buffer
			sess.Stderr = &stderrBuf
			stdout, err := sess.StdoutPipe()
			if err != nil {
				return
			}
			if err := sess.Start("dd if=/dev/zero bs=65536 status=none 2>/dev/null"); err != nil {
				return
			}

			mu.Lock()
			closers = append(closers, func() {
				_ = sess.Close()
				_ = client.Close()
			})
			mu.Unlock()

			buf := make([]byte, 64*1024)
			for {
				n, rerr := stdout.Read(buf)
				if n > 0 {
					now := time.Now()
					startOnce.Do(func() {
						mu.Lock()
						startTime = now
						mu.Unlock()
						go func() {
							select {
							case <-totalCtx.Done():
							case <-time.After(time.Duration(durationSec) * time.Second):
							}
							closeAll()
						}()
					})
					mu.Lock()
					sec := int(now.Sub(startTime).Seconds())
					if sec >= 0 && sec < durationSec {
						buckets[sec] += int64(n)
						totalB += int64(n)
					}
					mu.Unlock()
				}
				if rerr != nil {
					break
				}
			}
			_ = sess.Wait()
			if msg := firstLine(strings.TrimSpace(stderrBuf.String())); msg != "" {
				mu.Lock()
				if firstErr == "" {
					firstErr = msg
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	if totalB == 0 {
		return nil, 0, 0, fmt.Errorf("%s", fallbackStr(firstErr, "多并发下行未收到数据"))
	}
	elapsed := math.Min(time.Since(startTime).Seconds(), float64(durationSec))
	if elapsed < 0.5 {
		elapsed = float64(durationSec)
	}
	return bucketsToSeries(buckets, durationSec), totalB, elapsed, nil
}

func runSSHSingleUpload(ctx context.Context, spec VPSNodeSpec, resolvedIP, physIface string, bypass bool, durationSec int) ([]float64, int64, float64, error) {
	remoteCmd := `if command -v python3 >/dev/null 2>&1; then python3 -c 'import sys,time,json;inp=sys.stdin.buffer;t0=None;b={};tot=0
while True:
 c=inp.read(65536)
 if not c: break
 now=time.monotonic()
 if t0 is None: t0=now
 sec=int(now-t0);n=len(c);b[sec]=b.get(sec,0)+n;tot+=n
el=max((time.monotonic()-t0) if t0 else 0.001,0.001)
print(json.dumps({"total":tot,"elapsed":el,"buckets":b}))'; else t0=$(date +%s); tot=$(wc -c); t1=$(date +%s); el=$((t1-t0)); [ "$el" -lt 1 ] && el=1; echo "{\"total\":$tot,\"elapsed\":$el,\"buckets\":{}}"; fi`

	totalCtx, cancel := context.WithTimeout(ctx, time.Duration(durationSec+15)*time.Second)
	defer cancel()

	client, err := dialVPSSSH(totalCtx, spec, resolvedIP, physIface, bypass)
	if err != nil {
		return nil, 0, 0, err
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return nil, 0, 0, err
	}
	defer sess.Close()

	stdin, err := sess.StdinPipe()
	if err != nil {
		return nil, 0, 0, err
	}
	var stdoutBuf, stderrBuf bytes.Buffer
	sess.Stdout = &stdoutBuf
	sess.Stderr = &stderrBuf

	if err := sess.Start(remoteCmd); err != nil {
		return nil, 0, 0, err
	}

	payload := make([]byte, 64*1024)
	deadline := time.Now().Add(time.Duration(durationSec) * time.Second)
	for time.Now().Before(deadline) {
		if totalCtx.Err() != nil {
			break
		}
		if _, werr := stdin.Write(payload); werr != nil {
			break
		}
	}
	_ = stdin.Close()

	if err := sess.Wait(); err != nil && stdoutBuf.Len() == 0 {
		msg := firstLine(strings.TrimSpace(stderrBuf.String()))
		return nil, 0, 0, fmt.Errorf("%s", fallbackStr(msg, err.Error()))
	}

	var parsed struct {
		Total   int64            `json:"total"`
		Elapsed float64          `json:"elapsed"`
		Buckets map[string]int64 `json:"buckets"`
	}
	raw := strings.TrimSpace(stdoutBuf.String())
	if raw == "" {
		return nil, 0, 0, fmt.Errorf("未获取到服务端上行计量")
	}
	lines := strings.Split(raw, "\n")
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &parsed); err != nil {
		return nil, 0, 0, fmt.Errorf("解析上行结果失败: %v", err)
	}
	if parsed.Total <= 0 {
		return nil, 0, 0, fmt.Errorf("上行数据量为 0")
	}
	el := parsed.Elapsed
	if el < 0.5 {
		el = float64(durationSec)
	}

	nSecs := clampInt(int(math.Floor(el)), 1, durationSec)
	buckets := make([]int64, nSecs)
	for k, v := range parsed.Buckets {
		if sec, err := strconv.Atoi(k); err == nil && sec >= 0 && sec < nSecs {
			buckets[sec] += v
		}
	}
	series := bucketsToSeries(buckets, nSecs)
	if len(parsed.Buckets) == 0 {
		avg := round2(float64(parsed.Total) * 8.0 / el / 1_000_000.0)
		series = []float64{avg}
	}
	return series, parsed.Total, el, nil
}

func bucketsToSeries(buckets []int64, n int) []float64 {
	if n <= 0 {
		return nil
	}
	out := make([]float64, n)
	for i := 0; i < n && i < len(buckets); i++ {
		out[i] = round2(float64(buckets[i]) * 8.0 / 1_000_000.0)
	}
	return out
}

func summarizeVPSBandwidthRounds(rounds [][]float64, totalBytes int64, totalElapsed float64) VPSBandwidthStats {
	var all []float64
	var h1Vals, h2Vals []float64
	maxLen := 0
	for _, r := range rounds {
		if len(r) > maxLen {
			maxLen = len(r)
		}
		all = append(all, r...)
		mid := len(r) / 2
		h1Vals = append(h1Vals, r[:mid]...)
		h2Vals = append(h2Vals, r[mid:]...)
	}

	avgSeries := make([]float64, maxLen)
	for i := 0; i < maxLen; i++ {
		var sum float64
		var cnt int
		for _, r := range rounds {
			if i < len(r) {
				sum += r[i]
				cnt++
			}
		}
		if cnt > 0 {
			avgSeries[i] = round2(sum / float64(cnt))
		}
	}

	avgMbps := 0.0
	if totalElapsed > 0 && totalBytes > 0 {
		avgMbps = round2(float64(totalBytes) * 8.0 / totalElapsed / 1_000_000.0)
	}

	st := VPSBandwidthStats{
		AvgMbps:    avgMbps,
		SeriesMbps: avgSeries,
		TotalMB:    round2(float64(totalBytes) / 1_000_000.0),
		ElapsedSec: round2(totalElapsed),
	}
	if len(all) == 0 {
		return st
	}

	sorted := slices.Clone(all)
	slices.Sort(sorted)
	mean := meanFloat(all)
	var sqDiff float64
	for _, v := range all {
		d := v - mean
		sqDiff += d * d
	}
	cv := 0.0
	if mean > 0 {
		cv = math.Sqrt(sqDiff/float64(len(all))) / mean * 100.0
	}

	st.MinMbps = round2(sorted[0])
	st.P50Mbps = round2(percentileSorted(sorted, 50))
	st.MaxMbps = round2(sorted[len(sorted)-1])
	st.CVPct = round2(cv)
	if len(h1Vals) > 0 {
		st.FirstHalfMbps = round2(meanFloat(h1Vals))
	} else {
		st.FirstHalfMbps = avgMbps
	}
	if len(h2Vals) > 0 {
		st.SecondHalfMbps = round2(meanFloat(h2Vals))
	} else {
		st.SecondHalfMbps = avgMbps
	}
	return st
}

func meanFloat(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	var s float64
	for _, v := range vals {
		s += v
	}
	return s / float64(len(vals))
}

func gradeVPSNode(r VPSNodeResult, skipBW bool) (string, string) {
	if r.ResolvedIP == "" {
		return "不可达", "域名解析失败"
	}
	if r.Ping.Received == 0 && r.TCP.Received == 0 {
		return "不可达", "ICMP 与 TCP 均无响应"
	}
	var notes []string
	if r.Ping.LossPct >= 5.0 {
		notes = append(notes, fmt.Sprintf("丢包较高 (%.1f%%)", r.Ping.LossPct))
	}
	if r.Ping.JitterMs >= 25.0 || r.Ping.SpikePct >= 10.0 {
		notes = append(notes, fmt.Sprintf("延迟抖动明显 (Δ=%.1fms)", r.Ping.JitterMs))
	}
	if !skipBW && r.SSHOK && r.Download1.Error == "" {
		if r.Download1.FirstHalfMbps > 3.0 && r.Download1.SecondHalfMbps < r.Download1.FirstHalfMbps*0.65 {
			notes = append(notes, fmt.Sprintf("下行后段衰减 (%.1f→%.1f Mbps)", r.Download1.FirstHalfMbps, r.Download1.SecondHalfMbps))
		}
		if r.Download1.CVPct >= 50.0 {
			notes = append(notes, fmt.Sprintf("吞吐波动大 (CV %.0f%%)", r.Download1.CVPct))
		}
	}

	if r.Ping.LossPct >= 10.0 || (r.Ping.Received == 0 && r.TCP.LossPct >= 20.0) {
		return "较差", strings.Join(notes, "；")
	}
	if len(notes) >= 2 || (!skipBW && r.SSHOK && r.Download1.AvgMbps > 0 && r.Download1.AvgMbps < 5.0 && r.Download1.SecondHalfMbps < r.Download1.FirstHalfMbps*0.65) {
		return "限速/波动", strings.Join(notes, "；")
	}
	if len(notes) == 1 {
		return "一般", notes[0]
	}
	if r.Ping.LossPct == 0 && r.Ping.JitterMs < 15.0 && (skipBW || !r.SSHOK || (r.Download1.AvgMbps >= 10.0 && r.Download1.CVPct < 35.0)) {
		return "优秀", "延迟平稳、丢包极低、带宽持续性好"
	}
	return "良好", "链路表现稳定，适合日常代理使用"
}

func buildVPSSummary(results []VPSNodeResult, skipBW bool) (bestLat, bestDL, summary string) {
	bestLatVal := math.MaxFloat64
	bestDLVal := -1.0
	for _, r := range results {
		lat := r.Ping.P50Ms
		if lat <= 0 {
			lat = r.TCP.P50Ms
		}
		if lat > 0 && r.Ping.LossPct < 30.0 && lat < bestLatVal {
			bestLatVal = lat
			bestLat = r.Spec.Name
		}
		if !skipBW && r.Download1.Error == "" && r.Download1.AvgMbps > bestDLVal {
			bestDLVal = r.Download1.AvgMbps
			bestDL = r.Spec.Name
		}
	}

	var parts []string
	if bestLat != "" {
		parts = append(parts, fmt.Sprintf("最低延迟: %s (p50 %.1f ms)", bestLat, bestLatVal))
	}
	if bestDL != "" && bestDLVal > 0 {
		parts = append(parts, fmt.Sprintf("最快下行: %s (单流均速 %.2f Mbps)", bestDL, bestDLVal))
	}
	if len(parts) == 0 {
		return bestLat, bestDL, fmt.Sprintf("已完成 %d 台节点探测", len(results))
	}
	return bestLat, bestDL, strings.Join(parts, " ｜ ")
}

func formatVPSBenchMarkdown(rep VPSBenchReport, opts VPSBenchOptions) string {
	var b strings.Builder
	b.WriteString("# NetLens 多 VPS 直连对比测速报告\n\n")
	b.WriteString(fmt.Sprintf("- **测试时间**：%s\n", rep.Timestamp.Format("2006-01-02 15:04:05")))
	b.WriteString(fmt.Sprintf("- **物理接口**：`%s` (%s) · 旁路直连：`%v`\n", rep.PhysicalInterface, fallbackStr(rep.LocalIPv4, "-"), rep.BypassProxy))
	if rep.Summary != "" {
		b.WriteString(fmt.Sprintf("- **综合结论**：%s\n", rep.Summary))
	}
	b.WriteString("\n| 节点 | IP | 丢包 | ICMP p50/p95 | 抖动(Δ) | TCP 443 p50 | 单流下行(CV%) | 前半→后半 | 4并发下行 | 单流上行 | 评级 |\n")
	b.WriteString("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|\n")
	for _, r := range rep.Results {
		dl1 := "-"
		half := "-"
		dl4 := "-"
		ul1 := "-"
		if !opts.SkipBandwidth {
			if r.Download1.Error == "" && r.Download1.AvgMbps > 0 {
				dl1 = fmt.Sprintf("%.2fM (%.0f%%)", r.Download1.AvgMbps, r.Download1.CVPct)
				half = fmt.Sprintf("%.1f→%.1fM", r.Download1.FirstHalfMbps, r.Download1.SecondHalfMbps)
			} else if r.Download1.Error != "" {
				dl1 = "失败"
			}
			if opts.IncludeMultiStream {
				if r.Download4.Error == "" && r.Download4.AvgMbps > 0 {
					dl4 = fmt.Sprintf("%.2fM (%.0f%%)", r.Download4.AvgMbps, r.Download4.CVPct)
				} else if r.Download4.Error != "" {
					dl4 = "失败"
				}
			}
			if opts.IncludeUpload {
				if r.Upload1.Error == "" && r.Upload1.AvgMbps > 0 {
					ul1 = fmt.Sprintf("%.2fM (%.0f%%)", r.Upload1.AvgMbps, r.Upload1.CVPct)
				} else if r.Upload1.Error != "" {
					ul1 = "失败"
				}
			}
		}
		b.WriteString(fmt.Sprintf("| %s | `%s` | %.1f%% | %.1f / %.1f ms | %.1f ms | %.1f ms | %s | %s | %s | %s | %s |\n",
			r.Spec.Name, fallbackStr(r.ResolvedIP, r.Spec.Host),
			r.Ping.LossPct, r.Ping.P50Ms, r.Ping.P95Ms, r.Ping.JitterMs, r.TCP.P50Ms,
			dl1, half, dl4, ul1, r.StabilityGrade))
	}
	return b.String()
}
