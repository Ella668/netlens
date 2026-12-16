package netdiag

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	reNCService     = regexp.MustCompile(`^\s*\*?\s*\(([^)]+)\)\s+[0-9A-Fa-f-]+\s+\S+\s+\(([^)]+)\)\s+"([^"]+)"`)
	reScutilVal     = regexp.MustCompile(`^\s*(\w+)\s*:\s*(.+?)\s*$`)
	reRouteIface    = regexp.MustCompile(`^\s*interface:\s*(\S+)`)
	reRouteGateway  = regexp.MustCompile(`^\s*gateway:\s*(\S+)`)
	reRouteMTU      = regexp.MustCompile(`^\s*\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+(\d+)`)
	reIfconfigInet  = regexp.MustCompile(`\binet\s+(\d+\.\d+\.\d+\.\d+)(?:\s+-->\s+(\d+\.\d+\.\d+\.\d+))?`)
	reIfconfigMTU   = regexp.MustCompile(`\bmtu\s+(\d+)`)
	reIPPacketField = regexp.MustCompile(`^\s*(\w+)\s+\([^)]+\):\s*(.+?)\s*$`)
)

// InspectProxy inspects macOS routing tables, utun interfaces, NetworkExtension VPNs,
// system proxy settings, environment proxy variables, and DNS resolvers.
func InspectProxy(ctx context.Context) ProxyState {
	inspectCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	state := ProxyState{
		EnvProxies: collectEnvProxies(),
	}

	var (
		hwOut      []byte
		defOut     []byte
		netstatOut []byte
		ifAllOut   []byte
		ncOut      []byte
		proxyOut   []byte
		dnsOut     []byte
		psOut      []byte
	)

	// 1. Run all 8 independent OS inspection commands concurrently.
	var wg sync.WaitGroup
	wg.Add(8)
	go func() {
		defer wg.Done()
		hwOut, _ = runCmd(inspectCtx, "networksetup", "-listallhardwareports")
	}()
	go func() {
		defer wg.Done()
		defOut, _ = runCmd(inspectCtx, "route", "-n", "get", "default")
	}()
	go func() {
		defer wg.Done()
		netstatOut, _ = runCmd(inspectCtx, "netstat", "-rn", "-f", "inet")
	}()
	go func() {
		defer wg.Done()
		ifAllOut, _ = runCmd(inspectCtx, "ifconfig", "-a")
	}()
	go func() {
		defer wg.Done()
		ncOut, _ = runCmd(inspectCtx, "scutil", "--nc", "list")
	}()
	go func() {
		defer wg.Done()
		proxyOut, _ = runCmd(inspectCtx, "scutil", "--proxy")
	}()
	go func() {
		defer wg.Done()
		dnsOut, _ = runCmd(inspectCtx, "scutil", "--dns")
	}()
	go func() {
		defer wg.Done()
		psOut, _ = runCmd(inspectCtx, "ps", "-eo", "comm")
	}()
	wg.Wait()

	devToService, wifiIface, wifiService := parseHardwarePorts(string(hwOut))
	defIface, defGW, defMTU := parseRouteGetDefault(string(defOut))

	physIface, physGW := parseNetstatPhysicalDefault(string(netstatOut), wifiIface)
	if physIface == "" {
		physIface = wifiIface
	}
	if physIface == "" {
		physIface = "en0"
	}

	physService := wifiService
	if physIface != wifiIface {
		if svc := devToService[physIface]; svc != "" {
			physService = svc
		}
	}
	if physService == "" {
		physService = "Wi-Fi"
	}

	// Parse ifconfig -a once for both physical interface and utun* interfaces.
	ifBlocks := parseIfconfigAll(string(ifAllOut))
	ifIP, _, ifMTU := parseIfconfig(ifBlocks[physIface])
	state.Utuns = detectUtunsFromBlocks(ifBlocks)
	state.VPNServices = parseScutilNC(string(ncOut))
	state.SystemProxy = parseScutilProxy(string(proxyOut))
	sysDNS, sysDNSIf := parseScutilDNS(string(dnsOut))

	// Run DHCP packet lookup and proxy port reachability probe concurrently.
	var (
		pktOut []byte
		wg2    sync.WaitGroup
	)
	wg2.Add(2)
	go func() {
		defer wg2.Done()
		pktOut, _ = runCmd(inspectCtx, "ipconfig", "getpacket", physIface)
	}()
	go func() {
		defer wg2.Done()
		checkSystemProxyReachability(&state.SystemProxy)
	}()
	wg2.Wait()

	physIP, mask, dhcpGW, dhcpDNS := parseIPConfigPacket(string(pktOut))
	if physGW == "" {
		physGW = dhcpGW
	}
	if physIP == "" {
		physIP = ifIP
	}
	if physGW == "" && defIface == physIface {
		physGW = defGW
	}

	state.Routing = RoutingInfo{
		DefaultInterface:   defIface,
		DefaultGateway:     defGW,
		DefaultMTU:         defMTU,
		PhysicalInterface:  physIface,
		PhysicalService:    physService,
		PhysicalIP:         physIP,
		SubnetMask:         mask,
		PhysicalGateway:    physGW,
		PhysicalMTU:        ifMTU,
		DHCPDNS:            dhcpDNS,
		SystemDNS:          sysDNS,
		SystemDNSInterface: sysDNSIf,
	}

	// Detect active proxy clients from pre-fetched VPN services, ps output, and utun heuristics.
	state.DetectedClients = detectProxyClientsFromPS(string(psOut), state.VPNServices, state.Utuns)

	// 9. Classify TUN & Fake-IP DNS
	for _, u := range state.Utuns {
		if u.Name == defIface || strings.Contains(u.Hint, "代理") || strings.Contains(u.Hint, "Fake-IP") {
			state.TUNActive = true
		}
	}
	if strings.HasPrefix(defIface, "utun") {
		state.TUNActive = true
	}
	for _, ns := range sysDNS {
		if IsFakeIP(ns) {
			state.FakeIPDNS = true
			state.FakeIPDetected = true
		}
	}
	if strings.HasPrefix(sysDNSIf, "utun") {
		state.FakeIPDNS = true
	}

	classifyProxyMode(&state)
	return state
}

func classifyProxyMode(state *ProxyState) {
	hasSysProxy := state.SystemProxy.HTTPEnable || state.SystemProxy.HTTPSEnable || state.SystemProxy.SOCKSEnable || state.SystemProxy.PACEnable
	hasConnectedVPN := false
	for _, v := range state.VPNServices {
		if v.Connected {
			hasConnectedVPN = true
			break
		}
	}

	switch {
	case state.TUNActive && hasSysProxy:
		state.Mode = ProxyModeTUNAndSys
		state.ModeLabel = "TUN 接管 + 系统代理并存"
	case state.TUNActive:
		state.Mode = ProxyModeTUN
		state.ModeLabel = "TUN 虚拟网卡接管"
	case hasSysProxy:
		state.Mode = ProxyModeSystem
		state.ModeLabel = "系统 HTTP/SOCKS 代理"
	case hasConnectedVPN:
		state.Mode = ProxyModeVPN
		state.ModeLabel = "VPN 隧道连接"
	case len(state.EnvProxies) > 0:
		state.Mode = ProxyModeEnvOnly
		state.ModeLabel = "仅终端环境变量代理"
	default:
		state.Mode = ProxyModeNone
		state.ModeLabel = "直连（未启用代理）"
	}

	// Conflict detection: dead system proxy or redundant TUN + System Proxy
	if hasSysProxy && !state.SystemProxy.Reachable && !state.SystemProxy.PACEnable {
		state.ConflictDetected = true
		state.ConflictReason = state.SystemProxy.DeadProxyHint
	} else if state.TUNActive && hasSysProxy {
		state.ConflictDetected = true
		state.ConflictReason = "同时开启了 TUN 虚拟网卡与系统 HTTP/SOCKS 代理，部分应用可能经历双重转发或路由不一致。"
	}

	clientStr := "未识别客户端"
	if len(state.DetectedClients) > 0 {
		clientStr = strings.Join(state.DetectedClients, "、")
	}

	switch state.Mode {
	case ProxyModeNone:
		state.Summary = fmt.Sprintf("默认路由走物理接口 %s（网关 %s），未检测到系统代理或活跃 TUN 隧道。", state.Routing.PhysicalInterface, fallbackStr(state.Routing.PhysicalGateway, "未知"))
	case ProxyModeTUN:
		state.Summary = fmt.Sprintf("检测到 %s（%s）正在通过 %s 接管系统流量；所有物理直连诊断将自动通过 IP_BOUND_IF 绕过隧道直测 %s。",
			clientStr, state.ModeLabel, state.Routing.DefaultInterface, state.Routing.PhysicalInterface)
	case ProxyModeTUNAndSys:
		state.Summary = fmt.Sprintf("检测到 %s 同时开启了 %s（%s）与系统代理；建议日常优先仅保留 TUN 或仅保留系统代理以减少分流冲突。",
			clientStr, state.Routing.DefaultInterface, state.ModeLabel)
	case ProxyModeSystem:
		if state.SystemProxy.Reachable {
			state.Summary = fmt.Sprintf("已配置系统代理（%s），代理端口连通正常；物理网卡直连与代理链路将分开对比测试。", clientStr)
		} else {
			state.Summary = fmt.Sprintf("系统代理已开启但本地代理端口无响应（%s），这通常会导致浏览器/系统更新断网。", state.SystemProxy.DeadProxyHint)
		}
	case ProxyModeVPN:
		state.Summary = fmt.Sprintf("检测到活跃 VPN 连接（%s），部分流量可能经由 VPN 隧道转发。", clientStr)
	case ProxyModeEnvOnly:
		state.Summary = "仅检测到终端代理环境变量（http_proxy/https_proxy），桌面与系统默认流量仍直连。"
	}
}

// ProxyAwareHTTPClient builds an HTTP client that honors macOS scutil --proxy HTTP/HTTPS/SOCKS5
// when configured, or uses the OS default route (including TUN) otherwise.
func ProxyAwareHTTPClient(state ProxyState, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		ForceAttemptHTTP2:   true,
		DisableKeepAlives:   true,
		MaxIdleConns:        0,
		IdleConnTimeout:     1 * time.Second,
		TLSHandshakeTimeout: timeout,
	}

	var proxyURL *url.URL
	if state.SystemProxy.HTTPSEnable && state.SystemProxy.HTTPSProxy != "" && state.SystemProxy.HTTPSPort > 0 {
		proxyURL = &url.URL{
			Scheme: "http",
			Host:   net.JoinHostPort(state.SystemProxy.HTTPSProxy, strconv.Itoa(state.SystemProxy.HTTPSPort)),
		}
	} else if state.SystemProxy.HTTPEnable && state.SystemProxy.HTTPProxy != "" && state.SystemProxy.HTTPPort > 0 {
		proxyURL = &url.URL{
			Scheme: "http",
			Host:   net.JoinHostPort(state.SystemProxy.HTTPProxy, strconv.Itoa(state.SystemProxy.HTTPPort)),
		}
	} else if state.SystemProxy.SOCKSEnable && state.SystemProxy.SOCKSProxy != "" && state.SystemProxy.SOCKSPort > 0 {
		proxyURL = &url.URL{
			Scheme: "socks5",
			Host:   net.JoinHostPort(state.SystemProxy.SOCKSProxy, strconv.Itoa(state.SystemProxy.SOCKSPort)),
		}
	}

	if proxyURL != nil {
		tr.Proxy = http.ProxyURL(proxyURL)
	} else {
		tr.Proxy = http.ProxyFromEnvironment
	}

	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// IsFakeIP returns true if ip falls in 198.18.0.0/15 (RFC 2544 benchmarking block used by Clash/Loon/Surge Fake-IP).
func IsFakeIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip == nil {
		return false
	}
	return ip[0] == 198 && (ip[1] == 18 || ip[1] == 19)
}

func parseHardwarePorts(out string) (devToService map[string]string, wifiDev, wifiService string) {
	devToService = make(map[string]string)
	var curPort string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Hardware Port:") {
			curPort = strings.TrimSpace(strings.TrimPrefix(line, "Hardware Port:"))
		} else if strings.HasPrefix(line, "Device:") {
			dev := strings.TrimSpace(strings.TrimPrefix(line, "Device:"))
			if dev != "" && curPort != "" {
				devToService[dev] = curPort
				if wifiDev == "" && (strings.EqualFold(curPort, "Wi-Fi") || strings.Contains(strings.ToLower(curPort), "airport")) {
					wifiDev = dev
					wifiService = curPort
				}
			}
		}
	}
	if wifiDev == "" {
		wifiDev = "en0"
		wifiService = "Wi-Fi"
	}
	return devToService, wifiDev, wifiService
}

func parseIfconfigAll(out string) map[string]string {
	blocks := make(map[string]string)
	var curName string
	var curLines []string

	flush := func() {
		if curName != "" {
			blocks[curName] = strings.Join(curLines, "\n")
		}
		curName = ""
		curLines = nil
	}

	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		if line[0] != '\t' && line[0] != ' ' {
			if idx := strings.Index(line, ":"); idx > 0 {
				flush()
				curName = line[:idx]
				curLines = []string{line}
				continue
			}
		}
		if curName != "" {
			curLines = append(curLines, line)
		}
	}
	flush()
	return blocks
}

func parseRouteGetDefault(out string) (iface, gateway string, mtu int) {
	for _, line := range strings.Split(out, "\n") {
		if m := reRouteIface.FindStringSubmatch(line); len(m) == 2 {
			iface = m[1]
		}
		if m := reRouteGateway.FindStringSubmatch(line); len(m) == 2 {
			gateway = m[1]
		}
		if m := reRouteMTU.FindStringSubmatch(line); len(m) == 2 {
			mtu, _ = strconv.Atoi(m[1])
		}
	}
	return
}

func parseNetstatPhysicalDefault(out string, preferredIface string) (iface, gateway string) {
	type cand struct {
		iface string
		gw    string
	}
	var cands []cand
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		if fields[0] != "default" {
			continue
		}
		gw := fields[1]
		netif := fields[3]
		if !strings.HasPrefix(netif, "en") {
			continue
		}
		if net.ParseIP(gw) == nil {
			continue
		}
		cands = append(cands, cand{iface: netif, gw: gw})
	}
	for _, c := range cands {
		if c.iface == preferredIface {
			return c.iface, c.gw
		}
	}
	if len(cands) > 0 {
		return cands[0].iface, cands[0].gw
	}
	return "", ""
}

func parseIPConfigPacket(out string) (ip, mask, gateway string, dns []string) {
	for _, line := range strings.Split(out, "\n") {
		if m := reIPPacketField.FindStringSubmatch(line); len(m) == 3 {
			key, val := m[1], strings.TrimSpace(m[2])
			switch key {
			case "yiaddr":
				if val != "0.0.0.0" {
					ip = val
				}
			case "subnet_mask":
				mask = val
			case "router":
				gateway = extractFirstIP(val)
			case "domain_name_server":
				dns = extractAllIPs(val)
			}
		} else if strings.HasPrefix(strings.TrimSpace(line), "yiaddr =") {
			v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "yiaddr ="))
			if v != "0.0.0.0" {
				ip = v
			}
		}
	}
	return
}

func parseIfconfig(out string) (ip, peerIP string, mtu int) {
	if m := reIfconfigMTU.FindStringSubmatch(out); len(m) == 2 {
		mtu, _ = strconv.Atoi(m[1])
	}
	if m := reIfconfigInet.FindStringSubmatch(out); len(m) >= 2 {
		ip = m[1]
		if len(m) >= 3 {
			peerIP = m[2]
		}
	}
	return
}

func detectUtunsFromBlocks(blocks map[string]string) []UtunInterface {
	var utuns []UtunInterface
	for name, block := range blocks {
		if !strings.HasPrefix(name, "utun") {
			continue
		}
		ip, peer, mtu := parseIfconfig(block)
		if ip == "" {
			continue
		}
		hint := "系统隧道"
		switch {
		case IsFakeIP(ip):
			hint = "Fake-IP / 代理 TUN 隧道"
		case strings.HasPrefix(ip, "100."):
			hint = "Tailscale / Mesh VPN"
		case strings.HasPrefix(ip, "172.19.") || strings.HasPrefix(ip, "172.18.") || strings.HasPrefix(ip, "198.18."):
			hint = "代理 TUN 虚拟网卡"
		case strings.HasPrefix(ip, "10."):
			hint = "企业/内网 VPN 隧道"
		}
		utuns = append(utuns, UtunInterface{
			Name:   name,
			IP:     ip,
			PeerIP: peer,
			MTU:    mtu,
			Hint:   hint,
		})
	}
	return utuns
}

func parseScutilNC(out string) []VPNService {
	var res []VPNService
	for _, line := range strings.Split(out, "\n") {
		if m := reNCService.FindStringSubmatch(line); len(m) == 4 {
			status := strings.TrimSpace(m[1])
			bundle := strings.TrimPrefix(strings.TrimSpace(m[2]), "VPN:")
			name := strings.TrimSpace(m[3])
			res = append(res, VPNService{
				Name:      name,
				Status:    status,
				BundleID:  bundle,
				Connected: strings.EqualFold(status, "Connected"),
			})
		}
	}
	return res
}

func parseScutilProxy(out string) SystemProxyInfo {
	var info SystemProxyInfo
	inExceptions := false
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "ExceptionsList :") {
			inExceptions = true
			continue
		}
		if inExceptions {
			if trimmed == "}" {
				inExceptions = false
				continue
			}
			if idx := strings.Index(trimmed, ":"); idx >= 0 {
				val := strings.TrimSpace(trimmed[idx+1:])
				if val != "" {
					info.Exceptions = append(info.Exceptions, val)
				}
			}
			continue
		}
		if m := reScutilVal.FindStringSubmatch(line); len(m) == 3 {
			k, v := m[1], m[2]
			switch k {
			case "HTTPEnable":
				info.HTTPEnable = v == "1"
			case "HTTPProxy":
				info.HTTPProxy = v
			case "HTTPPort":
				info.HTTPPort, _ = strconv.Atoi(v)
			case "HTTPSEnable":
				info.HTTPSEnable = v == "1"
			case "HTTPSProxy":
				info.HTTPSProxy = v
			case "HTTPSPort":
				info.HTTPSPort, _ = strconv.Atoi(v)
			case "SOCKSEnable":
				info.SOCKSEnable = v == "1"
			case "SOCKSProxy":
				info.SOCKSProxy = v
			case "SOCKSPort":
				info.SOCKSPort, _ = strconv.Atoi(v)
			case "ProxyAutoConfigEnable":
				info.PACEnable = v == "1"
			case "ProxyAutoConfigURLString":
				info.PACURL = v
			}
		}
	}
	return info
}

func checkSystemProxyReachability(info *SystemProxyInfo) {
	type target struct {
		enabled bool
		host    string
		port    int
		label   string
	}
	targets := []target{
		{info.HTTPSEnable, info.HTTPSProxy, info.HTTPSPort, "HTTPS"},
		{info.HTTPEnable, info.HTTPProxy, info.HTTPPort, "HTTP"},
		{info.SOCKSEnable, info.SOCKSProxy, info.SOCKSPort, "SOCKS"},
	}

	var active []target
	for _, t := range targets {
		if t.enabled && t.host != "" && t.port > 0 {
			active = append(active, t)
		}
	}
	if len(active) == 0 {
		if info.PACEnable {
			info.Reachable = true
		}
		return
	}

	hints := make([]string, len(active))
	okFlags := make([]bool, len(active))
	var wg sync.WaitGroup
	for i, t := range active {
		wg.Add(1)
		go func(idx int, tgt target) {
			defer wg.Done()
			addr := net.JoinHostPort(tgt.host, strconv.Itoa(tgt.port))
			conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				okFlags[idx] = true
				return
			}
			hints[idx] = fmt.Sprintf("系统 %s 代理指向 %s，但该端口当前无程序监听", tgt.label, addr)
		}(i, t)
	}
	wg.Wait()

	for i, ok := range okFlags {
		if ok {
			info.Reachable = true
			info.DeadProxyHint = ""
			return
		}
		if info.DeadProxyHint == "" && hints[i] != "" {
			info.DeadProxyHint = hints[i]
		}
	}
}

func parseScutilDNS(out string) (servers []string, primaryIface string) {
	inResolver1 := false
	seen := make(map[string]bool)
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "resolver #1") {
			inResolver1 = true
			continue
		}
		if inResolver1 && strings.HasPrefix(trimmed, "resolver #") {
			break
		}
		if !inResolver1 {
			continue
		}
		if strings.HasPrefix(trimmed, "nameserver[") {
			if idx := strings.Index(trimmed, ":"); idx >= 0 {
				ip := strings.TrimSpace(trimmed[idx+1:])
				if ip != "" && !seen[ip] {
					seen[ip] = true
					servers = append(servers, ip)
				}
			}
		} else if strings.HasPrefix(trimmed, "if_index") {
			if idx := strings.Index(trimmed, "("); idx >= 0 {
				end := strings.Index(trimmed[idx+1:], ")")
				if end > 0 {
					primaryIface = trimmed[idx+1 : idx+1+end]
				}
			}
		}
	}
	return
}

func detectProxyClientsFromPS(psOutput string, vpns []VPNService, utuns []UtunInterface) []string {
	var raw []string

	knownPatterns := []struct {
		pattern string
		label   string
	}{
		{"loon", "Loon"},
		{"surge", "Surge"},
		{"clash", "Clash"},
		{"mihomo", "Mihomo"},
		{"stash", "Stash"},
		{"shadowrocket", "Shadowrocket"},
		{"sing-box", "sing-box"},
		{"v2ray", "V2Ray"},
		{"xray", "Xray"},
		{"tailscale", "Tailscale"},
		{"wireguard", "WireGuard"},
		{"nekoray", "NekoRay"},
		{"hiddify", "Hiddify"},
	}

	for _, v := range vpns {
		if !v.Connected {
			continue
		}
		raw = append(raw, v.Name)
	}

	for _, line := range strings.Split(psOutput, "\n") {
		low := strings.ToLower(strings.TrimSpace(line))
		if low == "" {
			continue
		}
		for _, kp := range knownPatterns {
			if strings.Contains(low, kp.pattern) {
				raw = append(raw, kp.label)
			}
		}
	}

	clients := dedupeClientLabels(raw)
	if len(clients) == 0 {
		for _, u := range utuns {
			if strings.Contains(u.Hint, "代理") || strings.Contains(u.Hint, "Fake-IP") {
				clients = append(clients, "未知代理 TUN ("+u.Name+")")
				break
			}
		}
	}

	return clients
}

// dedupeClientLabels removes exact duplicates and shorter substring labels (e.g. "Loon" when "Loon for Mac" is present).
func dedupeClientLabels(raw []string) []string {
	var unique []string
	seen := make(map[string]bool)
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" || seen[strings.ToLower(s)] {
			continue
		}
		seen[strings.ToLower(s)] = true
		unique = append(unique, s)
	}

	var out []string
	for i, cand := range unique {
		low := strings.ToLower(cand)
		subsumed := false
		for j, other := range unique {
			if i == j {
				continue
			}
			otherLow := strings.ToLower(other)
			if len(otherLow) > len(low) && strings.Contains(otherLow, low) {
				subsumed = true
				break
			}
		}
		if !subsumed {
			out = append(out, cand)
		}
	}
	return out
}

func collectEnvProxies() map[string]string {
	keys := []string{"http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"}
	out := make(map[string]string)
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			out[k] = v
		}
	}
	return out
}

func extractFirstIP(s string) string {
	ips := extractAllIPs(s)
	if len(ips) > 0 {
		return ips[0]
	}
	return ""
}

func extractAllIPs(s string) []string {
	s = strings.NewReplacer("{", " ", "}", " ", ",", " ").Replace(s)
	var out []string
	for _, f := range strings.Fields(s) {
		if ip := net.ParseIP(f); ip != nil {
			out = append(out, f)
		}
	}
	return out
}

func fallbackStr(s, fb string) string {
	if s == "" {
		return fb
	}
	return s
}
