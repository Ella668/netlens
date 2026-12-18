package netdiag

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"netlens/internal/wifi"
)

// CameraGuardOptions configures an Airbnb / environment hidden-device security scan.
type CameraGuardOptions struct {
	TrustedMACs []string `json:"trustedMacs"`
	IncludeWiFi bool     `json:"includeWifi"`
	IncludeBLE  bool     `json:"includeBle"`
}

// CameraGuardProgress streams live progress during RunCameraGuardScan.
type CameraGuardProgress struct {
	Step    string `json:"step"`
	Percent int    `json:"percent"`
	Detail  string `json:"detail"`
}

// OpenPortInfo describes an open TCP port and any extracted RTSP/HTTP service banner.
type OpenPortInfo struct {
	Port       int    `json:"port"`
	Service    string `json:"service"`
	Banner     string `json:"banner,omitempty"`
	Title      string `json:"title,omitempty"`
	Suspicious bool   `json:"suspicious"`
}

// CameraSuspectDevice represents a LAN device evaluated for hidden camera / streaming risk.
type CameraSuspectDevice struct {
	IP         string         `json:"ip"`
	MAC        string         `json:"mac"`
	Vendor     string         `json:"vendor"`
	Category   string         `json:"category"`
	Hostname   string         `json:"hostname"`
	Role       string         `json:"role"`
	PrivateMAC bool           `json:"privateMac"`
	Trusted    bool           `json:"trusted"`
	RiskLevel  string         `json:"riskLevel"` // "high" | "medium" | "low" | "trusted"
	RiskScore  int            `json:"riskScore"`
	OpenPorts  []OpenPortInfo `json:"openPorts"`
	Services   []string       `json:"services"`
	Reasons    []string       `json:"reasons"`
}

// SuspiciousAP represents a nearby Wi-Fi AP evaluated for suspicious camera hotspot signatures.
type SuspiciousAP struct {
	SSID      string   `json:"ssid"`
	BSSID     string   `json:"bssid"`
	RSSI      int      `json:"rssi"`
	Channel   int      `json:"channel"`
	Band      string   `json:"band"`
	Security  string   `json:"security"`
	Vendor    string   `json:"vendor"`
	IsCurrent bool     `json:"isCurrent"`
	RiskLevel string   `json:"riskLevel"` // "high" | "medium" | "low"
	Reasons   []string `json:"reasons"`
}

// SuspiciousBLE represents a nearby BLE device evaluated for hidden IoT/camera advertisement hints.
type SuspiciousBLE struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	RSSI           int      `json:"rssi"`
	Connectable    bool     `json:"connectable"`
	ServiceUUIDs   []string `json:"serviceUuids"`
	Manufacturer   string   `json:"manufacturer"`
	ManufacturerID int      `json:"manufacturerId"`
	RiskLevel      string   `json:"riskLevel"` // "medium" | "low"
	Reasons        []string `json:"reasons"`
}

// CameraGuardReport summarizes LAN port/banner probes, Wi-Fi AP heuristics, and BLE scan findings.
type CameraGuardReport struct {
	Timestamp        time.Time             `json:"timestamp"`
	Interface        string                `json:"interface"`
	Subnet           string                `json:"subnet"`
	LocalIP          string                `json:"localIp"`
	GatewayIP        string                `json:"gatewayIp"`
	GatewayMAC       string                `json:"gatewayMac"`
	DeviceCount      int                   `json:"deviceCount"`
	UnknownCount     int                   `json:"unknownCount"`
	HighRiskCount    int                   `json:"highRiskCount"`
	MediumRiskCount  int                   `json:"mediumRiskCount"`
	APIsolationHint  bool                  `json:"apIsolationHint"`
	Devices          []CameraSuspectDevice `json:"devices"`
	ARPConflicts     []ARPConflict         `json:"arpConflicts"`
	WiFiScanned      bool                  `json:"wifiScanned"`
	LocationRedacted bool                  `json:"locationRedacted"`
	WiFiAPs          []SuspiciousAP        `json:"wifiAps"`
	BLEScanned       bool                  `json:"bleScanned"`
	BluetoothStatus  string                `json:"bluetoothStatus"`
	BluetoothState   string                `json:"bluetoothState"`
	BLEError         string                `json:"bleError,omitempty"`
	BLEDevices       []SuspiciousBLE       `json:"bleDevices"`
	Summary          string                `json:"summary"`
	Markdown         string                `json:"markdown"`
}

// SignalTrackRequest configures continuous RSSI proximity tracking for a Wi-Fi AP or BLE peripheral.
type SignalTrackRequest struct {
	Mode        string `json:"mode"` // "wifi" | "ble"
	TargetID    string `json:"targetId"`
	TargetName  string `json:"targetName"`
	IntervalSec int    `json:"intervalSec"`
	MaxSamples  int    `json:"maxSamples"`
}

// SignalSample represents one RSSI measurement emitted during StreamSignalTrack.
type SignalSample struct {
	Seq       int       `json:"seq"`
	Timestamp time.Time `json:"timestamp"`
	Found     bool      `json:"found"`
	RSSI      int       `json:"rssi"`
	Noise     int       `json:"noise"`
	Note      string    `json:"note,omitempty"`
}

type targetPortSpec struct {
	port    int
	service string
}

var cameraScanPorts = []targetPortSpec{
	{port: 554, service: "RTSP"},
	{port: 8554, service: "RTSP-Alt"},
	{port: 1935, service: "RTMP"},
	{port: 80, service: "HTTP"},
	{port: 8080, service: "HTTP-Alt"},
	{port: 8000, service: "Hikvision/HTTP"},
	{port: 8888, service: "HTTP-Alt2"},
	{port: 443, service: "HTTPS"},
	{port: 34567, service: "Xiongmai"},
	{port: 37777, service: "Dahua"},
	{port: 6668, service: "Tuya"},
}

var cameraBannerKeywords = []string{
	"ipcam", "ip camera", "network camera", "hikvision", "dahua", "ezviz",
	"netwave", "foscam", "reolink", "amcrest", "axis", "v380", "yoosee",
	"camera", "webcam", "dvr", "nvr", "ipc", "goahead", "lookcam", "xmeye", "icsee",
}

var cameraHostnameKeywords = []string{
	"ipc", "cam", "camera", "dvr", "nvr", "hik", "dahua", "ezviz",
	"wyze", "tapo", "v380", "yoosee", "reolink", "tuya", "esp_", "esp-",
	"lookcam", "icsee",
}

var bleCameraKeywords = []string{
	"cam", "ipc", "v380", "lookcam", "yoosee", "tuya", "esp",
	"hi35", "ezviz", "imou", "tapo", "wyze", "reolink", "xiaoyi", "yicam", "yi_cam", "yi-cam",
	"dvr", "nvr", "icsee", "xmeye", "smartlife", "ble_cam", "mini",
}

var (
	reCameraAPPrefix = regexp.MustCompile(`(?i)^(ipc|ipcam|mv\d|care|v380|hd-?wifi|cloudcam|yi[-_]?cam|cam[-_]|camera|mini[-_]?cam|spy|dvr|nvr|p2p|batcam|smartlife|tuya|esp[-_]|hi351|xmeye|icsee|yoosee|u21|dgo|scc|fcam|wificam|dgk|cm[-_]|okcam|lookcam|hdminicam|mycam|homeeye|tinycam|ezviz|imou|tapo_cam|wyze_bind)`)
	reCameraP2PID    = regexp.MustCompile(`^[A-Z]{2,4}-\d{6,}-[A-Z0-9]{5}$`)
	reHTMLTitle      = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reWhitespace     = regexp.MustCompile(`\s+`)
)

// RunCameraGuardScan performs LAN discovery, SSDP/ONVIF probing, physical-interface TCP port/banner inspection,
// and optional concurrent CoreWLAN Wi-Fi AP & CoreBluetooth BLE heuristic scanning.
func RunCameraGuardScan(
	ctx context.Context,
	proxyState ProxyState,
	prevGatewayMAC string,
	opts CameraGuardOptions,
	onProgress func(step string, pct int, detail string),
) CameraGuardReport {
	reportProgress := func(step string, pct int, detail string) {
		if onProgress != nil {
			onProgress(step, pct, detail)
		}
	}

	trustedSet := make(map[string]bool, len(opts.TrustedMACs))
	for _, mac := range opts.TrustedMACs {
		norm := normalizeMAC(mac)
		if norm != "" {
			trustedSet[norm] = true
		}
	}

	type wifiRes struct {
		raw wifi.RawScan
		err error
	}
	type bleRes struct {
		res wifi.BLEScanResult
		err error
	}

	var (
		wifiCh chan wifiRes
		bleCh  chan bleRes
	)

	if opts.IncludeWiFi {
		wifiCh = make(chan wifiRes, 1)
		go func() {
			raw, err := wifi.Scan(ctx)
			wifiCh <- wifiRes{raw: raw, err: err}
		}()
	}
	if opts.IncludeBLE {
		bleCh = make(chan bleRes, 1)
		go func() {
			res, err := wifi.ScanBLE(ctx, 2500*time.Millisecond, "")
			bleCh <- bleRes{res: res, err: err}
		}()
	}

	reportProgress("lan", 10, "正在扫描局域网活跃设备与 ARP 邻居表…")
	lanRep := ScanLAN(ctx, proxyState, prevGatewayMAC)
	physIface := lanRep.Interface
	if physIface == "" {
		physIface = "en0"
	}

	reportProgress("discovery", 30, "正在并发发送 SSDP 与 ONVIF 视频设备多播发现…")
	discoveredServices := discoverSSDPAndONVIF(ctx, physIface)

	// Merge LAN devices and any SSDP/ONVIF responders missing from ARP table.
	devMap := make(map[string]*CameraSuspectDevice, len(lanRep.Devices)+len(discoveredServices))
	devOrder := make([]string, 0, len(lanRep.Devices)+len(discoveredServices))

	for _, d := range lanRep.Devices {
		_, cat := lookupOUIInfo(d.MAC, d.PrivateMAC)
		isSelfOrGW := d.Role == "本机 Mac" || d.Role == "路由器网关"
		isTrusted := isSelfOrGW || (d.MAC != "" && trustedSet[normalizeMAC(d.MAC)])
		svcList := append([]string{}, discoveredServices[d.IP]...)
		if svcList == nil {
			svcList = []string{}
		}
		dev := &CameraSuspectDevice{
			IP:         d.IP,
			MAC:        d.MAC,
			Vendor:     d.Vendor,
			Category:   cat,
			Hostname:   d.Hostname,
			Role:       d.Role,
			PrivateMAC: d.PrivateMAC,
			Trusted:    isTrusted,
			RiskLevel:  "low",
			OpenPorts:  []OpenPortInfo{},
			Services:   svcList,
			Reasons:    []string{},
		}
		devMap[d.IP] = dev
		devOrder = append(devOrder, d.IP)
	}

	for ip, svcs := range discoveredServices {
		if _, exists := devMap[ip]; exists {
			continue
		}
		if ip == "" || ip == lanRep.LocalIP || ip == lanRep.GatewayIP {
			continue
		}
		svcCopy := append([]string{}, svcs...)
		if svcCopy == nil {
			svcCopy = []string{}
		}
		dev := &CameraSuspectDevice{
			IP:        ip,
			Vendor:    "多播发现设备 (未在 ARP 缓存)",
			Role:      "局域网设备",
			RiskLevel: "low",
			OpenPorts: []OpenPortInfo{},
			Services:  svcCopy,
			Reasons:   []string{},
		}
		devMap[ip] = dev
		devOrder = append(devOrder, ip)
	}

	// Step 3: Concurrent TCP port & banner probing on untrusted devices via physical interface.
	reportProgress("ports", 45, "正在直连物理网卡探测陌生设备的摄像头/流媒体端口与 Banner…")
	probeTargets := make([]*CameraSuspectDevice, 0, len(devOrder))
	for _, ip := range devOrder {
		d := devMap[ip]
		if d.Trusted || d.IP == lanRep.LocalIP || d.IP == lanRep.GatewayIP {
			continue
		}
		probeTargets = append(probeTargets, d)
	}
	if len(probeTargets) > 0 {
		scanDevicePorts(ctx, physIface, probeTargets)
	}

	// Step 4: Collect Wi-Fi & BLE concurrent results.
	reportProgress("wireless", 70, "正在汇总附近 Wi-Fi 热点与 BLE 蓝牙特征…")

	wifiAPs := []SuspiciousAP{}
	wifiScanned := false
	locationRedacted := false
	if wifiCh != nil {
		wOut := <-wifiCh
		if wOut.err == nil || len(wOut.raw.Networks) > 0 || wOut.raw.Interface.Connected {
			wifiScanned = true
			locationRedacted = wOut.raw.LocationRedacted
			wifiAPs = classifySuspiciousAPs(wOut.raw)
		}
	}

	bleDevices := []SuspiciousBLE{}
	bleScanned := false
	btStatus := "not_requested"
	btState := "not_requested"
	bleErr := ""
	if bleCh != nil {
		bOut := <-bleCh
		bleScanned = true
		if bOut.res.BluetoothStatus != "" {
			btStatus = bOut.res.BluetoothStatus
		} else {
			btStatus = "unknown"
		}
		if bOut.res.BluetoothState != "" {
			btState = bOut.res.BluetoothState
		} else {
			btState = "unknown"
		}
		if bOut.res.Error != "" {
			bleErr = bOut.res.Error
		} else if bOut.err != nil {
			bleErr = bOut.err.Error()
		}
		bleDevices = classifyBLEDevices(bOut.res.Devices)
	}

	// Step 5: Score & sort all devices.
	reportProgress("scoring", 90, "正在评估可疑度并生成隐藏设备排查报告…")
	devices := make([]CameraSuspectDevice, 0, len(devOrder))
	unknownCount := 0
	highRiskCount := 0
	mediumRiskCount := 0

	for _, ip := range devOrder {
		d := *devMap[ip]
		scoreCameraDevice(&d)
		if !d.Trusted {
			unknownCount++
		}
		switch d.RiskLevel {
		case "high":
			highRiskCount++
		case "medium":
			mediumRiskCount++
		}
		devices = append(devices, d)
	}

	sort.Slice(devices, func(i, j int) bool {
		ri, rj := deviceRiskRank(devices[i].RiskLevel), deviceRiskRank(devices[j].RiskLevel)
		if ri != rj {
			return ri < rj
		}
		if devices[i].RiskScore != devices[j].RiskScore {
			return devices[i].RiskScore > devices[j].RiskScore
		}
		return ipToUint32(devices[i].IP) < ipToUint32(devices[j].IP)
	})

	arpConflicts := lanRep.Conflicts
	if arpConflicts == nil {
		arpConflicts = []ARPConflict{}
	}

	apIsolationHint := lanRep.GatewayIP != "" && len(devices) <= 2

	summary := buildCameraGuardSummary(len(devices), unknownCount, highRiskCount, mediumRiskCount, wifiAPs, bleDevices, apIsolationHint)

	rep := CameraGuardReport{
		Timestamp:        time.Now(),
		Interface:        physIface,
		Subnet:           lanRep.Subnet,
		LocalIP:          lanRep.LocalIP,
		GatewayIP:        lanRep.GatewayIP,
		GatewayMAC:       lanRep.GatewayMAC,
		DeviceCount:      len(devices),
		UnknownCount:     unknownCount,
		HighRiskCount:    highRiskCount,
		MediumRiskCount:  mediumRiskCount,
		APIsolationHint:  apIsolationHint,
		Devices:          devices,
		ARPConflicts:     arpConflicts,
		WiFiScanned:      wifiScanned,
		LocationRedacted: locationRedacted,
		WiFiAPs:          wifiAPs,
		BLEScanned:       bleScanned,
		BluetoothStatus:  btStatus,
		BluetoothState:   btState,
		BLEError:         bleErr,
		BLEDevices:       bleDevices,
		Summary:          summary,
	}
	rep.Markdown = FormatCameraGuardMarkdown(rep)

	reportProgress("done", 100, "隐藏设备排查完成")
	return rep
}

func deviceRiskRank(level string) int {
	switch level {
	case "high":
		return 0
	case "medium":
		return 1
	case "low":
		return 2
	case "trusted":
		return 3
	default:
		return 4
	}
}

func discoverSSDPAndONVIF(ctx context.Context, physIface string) map[string][]string {
	results := make(map[string][]string)
	var mu sync.Mutex
	addSvc := func(ip, svc string) {
		if ip == "" || svc == "" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for _, existing := range results[ip] {
			if existing == svc {
				return
			}
		}
		results[ip] = append(results[ip], svc)
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// SSDP M-SEARCH
	go func() {
		defer wg.Done()
		ssdpReq := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
		runMulticastProbe(ctx, physIface, "239.255.255.250:1900", []byte(ssdpReq), 1100*time.Millisecond, func(srcIP string, payload string) {
			desc := extractSSDPDescriptor(payload)
			if desc != "" {
				addSvc(srcIP, "SSDP: "+desc)
			} else {
				addSvc(srcIP, "SSDP")
			}
		})
	}()

	// ONVIF WS-Discovery
	go func() {
		defer wg.Done()
		msgID := fmt.Sprintf("uuid:%d", time.Now().UnixNano())
		onvifReq := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>`+
			`<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" `+
			`xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" `+
			`xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" `+
			`xmlns:dn="http://www.onvif.org/ver10/network/wsdl">`+
			`<e:Header><w:MessageID>%s</w:MessageID>`+
			`<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>`+
			`<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>`+
			`<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>`, msgID)
		runMulticastProbe(ctx, physIface, "239.255.255.250:3702", []byte(onvifReq), 1100*time.Millisecond, func(srcIP string, payload string) {
			lower := strings.ToLower(payload)
			if strings.Contains(lower, "probematches") || strings.Contains(lower, "networkvideotransmitter") || strings.Contains(lower, "onvif") {
				addSvc(srcIP, "ONVIF")
			}
		})
	}()

	wg.Wait()
	return results
}

func runMulticastProbe(
	ctx context.Context,
	physIface string,
	targetAddr string,
	packet []byte,
	window time.Duration,
	onReply func(srcIP, payload string),
) {
	dst, err := net.ResolveUDPAddr("udp4", targetAddr)
	if err != nil {
		return
	}

	lc := PhysicalListenConfig(physIface)
	pc, err := lc.ListenPacket(ctx, "udp4", ":0")
	if err != nil {
		pc, err = net.ListenPacket("udp4", ":0")
		if err != nil {
			return
		}
	}
	defer func() { _ = pc.Close() }()

	_, _ = pc.WriteTo(packet, dst)
	deadline := time.Now().Add(window)
	_ = pc.SetReadDeadline(deadline)

	buf := make([]byte, 4096)
	for {
		if ctx.Err() != nil {
			return
		}
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if n <= 0 {
			continue
		}
		srcIP := ""
		if udpAddr, ok := addr.(*net.UDPAddr); ok && udpAddr.IP != nil {
			srcIP = udpAddr.IP.String()
		}
		onReply(srcIP, string(buf[:n]))
	}
}

func extractSSDPDescriptor(payload string) string {
	var server, st string
	for _, line := range strings.Split(payload, "\n") {
		line = strings.TrimSpace(line)
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "server:") {
			server = strings.TrimSpace(line[len("server:"):])
		} else if strings.HasPrefix(lower, "st:") {
			st = strings.TrimSpace(line[len("st:"):])
		}
	}
	val := server
	if val == "" {
		val = st
	}
	val = reWhitespace.ReplaceAllString(strings.TrimSpace(val), " ")
	if len(val) > 64 {
		val = val[:64] + "…"
	}
	return val
}

func scanDevicePorts(ctx context.Context, physIface string, targets []*CameraSuspectDevice) {
	type job struct {
		dev  *CameraSuspectDevice
		spec targetPortSpec
	}

	totalJobs := len(targets) * len(cameraScanPorts)
	jobs := make(chan job, totalJobs)
	for _, dev := range targets {
		for _, spec := range cameraScanPorts {
			jobs <- job{dev: dev, spec: spec}
		}
	}
	close(jobs)

	dialer := PhysicalDialer(physIface, 350*time.Millisecond, "")
	bannerDialer := PhysicalDialer(physIface, 600*time.Millisecond, "")

	var mu sync.Mutex
	var wg sync.WaitGroup
	workers := 48
	if totalJobs < workers {
		workers = totalJobs
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				addr := net.JoinHostPort(j.dev.IP, strconv.Itoa(j.spec.port))
				conn, err := dialer.DialContext(ctx, "tcp4", addr)
				if err != nil {
					continue
				}
				_ = conn.Close()

				info := OpenPortInfo{
					Port:    j.spec.port,
					Service: j.spec.service,
				}
				switch j.spec.port {
				case 554, 8554:
					info.Banner = probeRTSPBanner(ctx, bannerDialer, j.dev.IP, j.spec.port)
					info.Suspicious = true
				case 1935, 34567, 37777:
					info.Suspicious = true
				case 80, 8080, 8000, 8888:
					banner, title := probeHTTPBanner(ctx, bannerDialer, j.dev.IP, j.spec.port)
					info.Banner = banner
					info.Title = title
					if containsAnyKeyword(banner+" "+title, cameraBannerKeywords) {
						info.Suspicious = true
					}
				}

				mu.Lock()
				j.dev.OpenPorts = append(j.dev.OpenPorts, info)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	for _, dev := range targets {
		sort.Slice(dev.OpenPorts, func(i, j int) bool {
			return dev.OpenPorts[i].Port < dev.OpenPorts[j].Port
		})
	}
}

func probeRTSPBanner(ctx context.Context, dialer *net.Dialer, ip string, port int) string {
	if dialer == nil {
		dialer = &net.Dialer{Timeout: 600 * time.Millisecond}
	}
	pCtx, cancel := context.WithTimeout(ctx, 600*time.Millisecond)
	defer cancel()

	conn, err := dialer.DialContext(pCtx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return ""
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(600 * time.Millisecond))
	req := fmt.Sprintf("OPTIONS rtsp://%s:%d/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: NetLens\r\n\r\n", ip, port)
	if _, err := io.WriteString(conn, req); err != nil {
		return ""
	}

	raw, _ := io.ReadAll(io.LimitReader(conn, 4096))
	if len(raw) == 0 {
		return ""
	}
	text := string(raw)
	var statusLine, serverHdr string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if statusLine == "" && strings.HasPrefix(strings.ToUpper(line), "RTSP/") {
			statusLine = line
		} else if serverHdr == "" && strings.HasPrefix(strings.ToLower(line), "server:") {
			serverHdr = strings.TrimSpace(line[len("server:"):])
		}
	}
	out := statusLine
	if serverHdr != "" {
		if out != "" {
			out += " · " + serverHdr
		} else {
			out = serverHdr
		}
	}
	out = reWhitespace.ReplaceAllString(strings.TrimSpace(out), " ")
	if len(out) > 80 {
		out = out[:80] + "…"
	}
	return out
}

func probeHTTPBanner(ctx context.Context, dialer *net.Dialer, ip string, port int) (banner string, title string) {
	if dialer == nil {
		dialer = &net.Dialer{Timeout: 600 * time.Millisecond}
	}
	pCtx, cancel := context.WithTimeout(ctx, 600*time.Millisecond)
	defer cancel()

	conn, err := dialer.DialContext(pCtx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return "", ""
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(600 * time.Millisecond))
	req := fmt.Sprintf("GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: NetLens\r\nConnection: close\r\n\r\n", ip)
	if _, err := io.WriteString(conn, req); err != nil {
		return "", ""
	}

	raw, _ := io.ReadAll(io.LimitReader(conn, 4096))
	if len(raw) == 0 {
		return "", ""
	}

	headerPart := string(raw)
	bodyPart := ""
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		headerPart = string(raw[:idx])
		bodyPart = string(raw[idx+4:])
	} else if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		headerPart = string(raw[:idx])
		bodyPart = string(raw[idx+2:])
	}

	var serverHdr, wwwAuth string
	for _, line := range strings.Split(headerPart, "\n") {
		line = strings.TrimSpace(line)
		lower := strings.ToLower(line)
		if serverHdr == "" && strings.HasPrefix(lower, "server:") {
			serverHdr = strings.TrimSpace(line[len("server:"):])
		} else if wwwAuth == "" && strings.HasPrefix(lower, "www-authenticate:") {
			wwwAuth = strings.TrimSpace(line[len("www-authenticate:"):])
		}
	}

	var parts []string
	if serverHdr != "" {
		parts = append(parts, serverHdr)
	}
	if wwwAuth != "" {
		parts = append(parts, wwwAuth)
	}
	banner = reWhitespace.ReplaceAllString(strings.TrimSpace(strings.Join(parts, " | ")), " ")
	if len(banner) > 80 {
		banner = banner[:80] + "…"
	}

	if m := reHTMLTitle.FindStringSubmatch(bodyPart); len(m) == 2 {
		title = reWhitespace.ReplaceAllString(strings.TrimSpace(m[1]), " ")
		if len(title) > 80 {
			title = title[:80] + "…"
		}
	}
	return banner, title
}

func scoreCameraDevice(d *CameraSuspectDevice) {
	if d.OpenPorts == nil {
		d.OpenPorts = []OpenPortInfo{}
	}
	if d.Services == nil {
		d.Services = []string{}
	}
	if d.Trusted {
		d.RiskLevel = "trusted"
		d.RiskScore = 0
		d.Reasons = []string{"已标记为可信设备"}
		return
	}

	score := 0
	reasons := []string{}
	hasRTMP := false
	hasXiongmaiDahua := false
	hasTuyaPort := false
	hasHTTPKeyword := false

	for _, p := range d.OpenPorts {
		switch p.Port {
		case 554, 8554:
			if strings.Contains(strings.ToUpper(p.Banner), "RTSP/") {
				score += 55
				reasons = append(reasons, fmt.Sprintf("开放 %d 端口且响应 RTSP 视频流协议", p.Port))
			} else {
				score += 40
				reasons = append(reasons, fmt.Sprintf("开放 %d 常见摄像头流媒体端口 (%s)", p.Port, p.Service))
			}
		case 1935:
			if !hasRTMP {
				hasRTMP = true
				score += 25
				reasons = append(reasons, "开放 1935 RTMP 推流端口")
			}
		case 34567, 37777:
			if !hasXiongmaiDahua {
				hasXiongmaiDahua = true
				score += 45
				reasons = append(reasons, fmt.Sprintf("开放 %d 端口 (%s 私有监控协议)", p.Port, p.Service))
			}
		case 6668:
			if !hasTuyaPort {
				hasTuyaPort = true
				score += 15
				reasons = append(reasons, "开放 6668 涂鸦 IoT 控制端口")
			}
		case 80, 8080, 8000, 8888:
			if !hasHTTPKeyword && containsAnyKeyword(p.Banner+" "+p.Title, cameraBannerKeywords) {
				hasHTTPKeyword = true
				score += 45
				reasons = append(reasons, fmt.Sprintf("Web 管理页 (%d) 包含摄像头/安防特征", p.Port))
			}
		}
	}

	hasONVIF := false
	hasSSDPCam := false
	for _, svc := range d.Services {
		lower := strings.ToLower(svc)
		if !hasONVIF && lower == "onvif" {
			hasONVIF = true
			score += 50
			reasons = append(reasons, "响应 ONVIF 网络视频设备发现协议")
		} else if !hasSSDPCam && strings.HasPrefix(lower, "ssdp") && containsAnyKeyword(lower, []string{"camera", "nvr", "dvr", "onvif", "ipcam"}) {
			hasSSDPCam = true
			score += 25
			reasons = append(reasons, "SSDP 广播包含安防/摄像设备描述")
		}
	}

	switch d.Category {
	case "camera":
		score += 35
		reasons = append(reasons, fmt.Sprintf("MAC 厂商为安防/摄像头品牌 (%s)", d.Vendor))
	case "iot":
		score += 15
		reasons = append(reasons, fmt.Sprintf("MAC 属于常见 IoT/无线模组厂商 (%s)", d.Vendor))
	}

	if d.Hostname != "" && containsAnyKeyword(d.Hostname, cameraHostnameKeywords) {
		score += 30
		reasons = append(reasons, fmt.Sprintf("主机名 (%s) 命中摄像头/IoT 关键词", d.Hostname))
	}

	if score > 100 {
		score = 100
	}

	d.RiskScore = score
	d.Reasons = reasons
	switch {
	case score >= 50:
		d.RiskLevel = "high"
	case score >= 20:
		d.RiskLevel = "medium"
	default:
		d.RiskLevel = "low"
	}
}

func classifySuspiciousAPs(raw wifi.RawScan) []SuspiciousAP {
	if raw.LocationRedacted {
		return []SuspiciousAP{}
	}

	out := make([]SuspiciousAP, 0, len(raw.Networks))
	for _, ap := range raw.Networks {
		vendor, cat := lookupOUIInfo(normalizeMAC(ap.BSSID), false)
		isCurrent := ap.IsSelf || (raw.Interface.BSSID != "" && strings.EqualFold(ap.BSSID, raw.Interface.BSSID))
		reasons := []string{}
		risk := "low"
		bumpRisk := func(target string) {
			if target == "high" || (target == "medium" && risk == "low") {
				risk = target
			}
		}

		ssid := strings.TrimSpace(ap.SSID)
		if ssid == "" {
			bumpRisk("medium")
			reasons = append(reasons, "隐藏 SSID (未广播名称)")
		} else if reCameraAPPrefix.MatchString(ssid) || reCameraP2PID.MatchString(ssid) {
			bumpRisk("high")
			reasons = append(reasons, "热点名称匹配常见无线摄像头/配网热词或 P2P 编码")
		}

		switch cat {
		case "camera":
			bumpRisk("high")
			reasons = append(reasons, fmt.Sprintf("BSSID 厂商属于摄像头品牌 (%s)", vendor))
		case "iot":
			bumpRisk("medium")
			reasons = append(reasons, fmt.Sprintf("BSSID 厂商属于 IoT 模组 (%s)", vendor))
		}

		if !isCurrent && ap.RSSI >= -48 && ap.RSSI < 0 {
			reasons = append(reasons, fmt.Sprintf("信号极强 (%d dBm，疑似在近距离房间内)", ap.RSSI))
			if strings.EqualFold(ap.Security, "Open") {
				bumpRisk("medium")
			}
		}
		if strings.EqualFold(ap.Security, "Open") && ssid != "" {
			reasons = append(reasons, "开放无密码热点")
		}

		out = append(out, SuspiciousAP{
			SSID:      ap.SSID,
			BSSID:     ap.BSSID,
			RSSI:      ap.RSSI,
			Channel:   ap.Channel,
			Band:      ap.Band,
			Security:  ap.Security,
			Vendor:    vendor,
			IsCurrent: isCurrent,
			RiskLevel: risk,
			Reasons:   reasons,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		ri, rj := deviceRiskRank(out[i].RiskLevel), deviceRiskRank(out[j].RiskLevel)
		if ri != rj {
			return ri < rj
		}
		return out[i].RSSI > out[j].RSSI
	})
	return out
}

func lookupBLEManufacturer(companyID int) string {
	switch companyID {
	case 0x004C:
		return "Apple"
	case 0x0006:
		return "Microsoft"
	case 0x0075:
		return "Samsung"
	case 0x00E0:
		return "Google"
	case 0x038F:
		return "Xiaomi 小米"
	case 0x027D:
		return "Huawei 华为"
	case 0x07D0:
		return "Tuya 涂鸦智能"
	case 0x02E5:
		return "Espressif 乐鑫 IoT"
	case 0x0059:
		return "Nordic Semiconductor"
	case 0x000D:
		return "Texas Instruments"
	case 0x005D:
		return "Realtek"
	case 0x030F:
		return "Anker / Eufy"
	case 0x0171:
		return "Amazon"
	case 0:
		return "未广播厂商 ID"
	default:
		return fmt.Sprintf("SIG 0x%04X", companyID)
	}
}

func classifyBLEDevices(devices []wifi.BLEDevice) []SuspiciousBLE {
	out := make([]SuspiciousBLE, 0, len(devices))
	for _, dev := range devices {
		mfg := lookupBLEManufacturer(dev.ManufacturerID)
		reasons := []string{}
		risk := "low"

		if dev.Name != "" && containsAnyKeyword(dev.Name, bleCameraKeywords) {
			risk = "medium"
			reasons = append(reasons, "蓝牙广播名称包含摄像头/IoT 关键词")
		}
		if dev.ManufacturerID == 0x07D0 || dev.ManufacturerID == 0x02E5 {
			risk = "medium"
			reasons = append(reasons, fmt.Sprintf("蓝牙厂商为常见 IoT/配网芯片 (%s)", mfg))
		}
		if dev.RSSI >= -55 && dev.RSSI < 0 {
			reasons = append(reasons, fmt.Sprintf("近距离强信号 (%d dBm)", dev.RSSI))
		}

		uuids := dev.ServiceUUIDs
		if uuids == nil {
			uuids = []string{}
		}

		out = append(out, SuspiciousBLE{
			ID:             dev.ID,
			Name:           dev.Name,
			RSSI:           dev.RSSI,
			Connectable:    dev.Connectable,
			ServiceUUIDs:   uuids,
			Manufacturer:   mfg,
			ManufacturerID: dev.ManufacturerID,
			RiskLevel:      risk,
			Reasons:        reasons,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		ri, rj := deviceRiskRank(out[i].RiskLevel), deviceRiskRank(out[j].RiskLevel)
		if ri != rj {
			return ri < rj
		}
		return out[i].RSSI > out[j].RSSI
	})
	if len(out) > 50 {
		out = out[:50]
	}
	return out
}

func containsAnyKeyword(text string, keywords []string) bool {
	lower := strings.ToLower(text)
	for _, kw := range keywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func buildCameraGuardSummary(
	deviceCount, unknownCount, highCount, medCount int,
	aps []SuspiciousAP,
	bles []SuspiciousBLE,
	apIsolation bool,
) string {
	suspAPs := 0
	for _, ap := range aps {
		if ap.RiskLevel == "high" || ap.RiskLevel == "medium" {
			suspAPs++
		}
	}
	suspBLEs := 0
	for _, b := range bles {
		if b.RiskLevel == "medium" {
			suspBLEs++
		}
	}

	if apIsolation && deviceCount <= 2 {
		return fmt.Sprintf("局域网仅发现 %d 台设备（疑似开启 AP 隔离），建议重点结合「热点与蓝牙」及「物理排查清单」进行光学/红外检查。", deviceCount)
	}
	if highCount > 0 {
		return fmt.Sprintf("共发现 %d 台局域网设备（陌生 %d 台），其中 %d 台存在高风险视频/摄像头特征，请核对物理位置并按清单留证！", deviceCount, unknownCount, highCount)
	}
	if medCount > 0 || suspAPs > 0 || suspBLEs > 0 {
		return fmt.Sprintf("未发现明确高风险 RTSP/ONVIF 设备，但检测到 %d 台局域网中风险 IoT 设备、%d 个疑似热点与 %d 个可疑蓝牙广播，建议逐一核查。", medCount, suspAPs, suspBLEs)
	}
	return fmt.Sprintf("共排查 %d 台局域网设备（陌生 %d 台），暂未发现开放摄像头流媒体端口或明显可疑热点，仍建议完成关灯红外物理排查。", deviceCount, unknownCount)
}

// FormatCameraGuardMarkdown generates a timestamped Markdown evidence/inspection report.
func FormatCameraGuardMarkdown(rep CameraGuardReport) string {
	var b strings.Builder
	b.WriteString("# NetLens 隐藏设备与环境安全排查报告\n\n")
	b.WriteString(fmt.Sprintf("- **排查时间**: %s\n", rep.Timestamp.Format("2006-01-02 15:04:05")))
	b.WriteString(fmt.Sprintf("- **物理接口与子网**: `%s` · `%s`\n", rep.Interface, rep.Subnet))
	b.WriteString(fmt.Sprintf("- **本机 IP / 网关**: `%s` / `%s` (`%s`)\n", rep.LocalIP, rep.GatewayIP, rep.GatewayMAC))
	b.WriteString(fmt.Sprintf("- **结论摘要**: %s\n\n", rep.Summary))

	b.WriteString("## 1. 局域网设备与端口探测\n\n")
	if len(rep.Devices) == 0 {
		b.WriteString("未发现局域网活跃设备（请检查本地网络权限或是否开启 AP 隔离）。\n\n")
	} else {
		b.WriteString("| 风险 | IP | MAC | 厂商 | 主机名 | 开放端口 / Banner | 判定依据 |\n")
		b.WriteString("|---|---|---|---|---|---|---|\n")
		for _, d := range rep.Devices {
			ports := make([]string, 0, len(d.OpenPorts))
			for _, p := range d.OpenPorts {
				item := fmt.Sprintf("%d(%s)", p.Port, p.Service)
				if p.Title != "" {
					item += " [" + p.Title + "]"
				} else if p.Banner != "" {
					item += " [" + p.Banner + "]"
				}
				ports = append(ports, item)
			}
			portStr := strings.Join(ports, ", ")
			if portStr == "" {
				portStr = "-"
			}
			reasonStr := strings.Join(d.Reasons, "；")
			if reasonStr == "" {
				reasonStr = "-"
			}
			host := d.Hostname
			if host == "" {
				host = "-"
			}
			b.WriteString(fmt.Sprintf("| %s | `%s` | `%s` | %s | `%s` | %s | %s |\n",
				d.RiskLevel, d.IP, d.MAC, d.Vendor, host, portStr, reasonStr))
		}
		b.WriteString("\n")
	}

	if rep.WiFiScanned {
		b.WriteString("## 2. 附近可疑 Wi-Fi 热点排查\n\n")
		if rep.LocationRedacted {
			b.WriteString("未授予 macOS 定位权限，系统隐藏了周边热点名称与 BSSID。\n\n")
		} else {
			susp := 0
			for _, ap := range rep.WiFiAPs {
				if ap.RiskLevel == "high" || ap.RiskLevel == "medium" {
					susp++
					name := ap.SSID
					if name == "" {
						name = "<隐藏 SSID>"
					}
					b.WriteString(fmt.Sprintf("- **[%s]** `%s` (`%s`) · `%d dBm` · %s · 依据: %s\n",
						ap.RiskLevel, name, ap.BSSID, ap.RSSI, ap.Vendor, strings.Join(ap.Reasons, "；")))
				}
			}
			if susp == 0 {
				b.WriteString("未检测到明显匹配摄像头热词或隐藏 SSID 的周边热点。\n")
			}
			b.WriteString("\n")
		}
	}

	if rep.BLEScanned {
		b.WriteString("## 3. 附近 BLE 蓝牙广播排查\n\n")
		if rep.BLEError != "" {
			b.WriteString(fmt.Sprintf("蓝牙扫描提示: %s\n\n", rep.BLEError))
		} else {
			susp := 0
			for _, dev := range rep.BLEDevices {
				if dev.RiskLevel == "medium" {
					susp++
					name := dev.Name
					if name == "" {
						name = "<未广播名称>"
					}
					b.WriteString(fmt.Sprintf("- **[%s]** `%s` (`%s`) · `%d dBm` · %s · %s\n",
						dev.RiskLevel, name, dev.ID, dev.RSSI, dev.Manufacturer, strings.Join(dev.Reasons, "；")))
				}
			}
			if susp == 0 {
				b.WriteString("未检测到明显可疑 IoT/摄像头 BLE 广播。\n")
			}
			b.WriteString("\n")
		}
	}

	b.WriteString("## 4. 局限性与处置提示\n\n")
	b.WriteString("- 4G SIM 卡、纯本地 SD 卡、不开放 554 的纯 P2P 云摄像头或开启 AP 隔离的路由器可能无法通过局域网扫描发现。\n")
	b.WriteString("- 开放 554 端口不代表 100% 为偷拍设备（合法电视盒、NAS、门口监控也可能开放），需结合物理与红外排查。\n")
	b.WriteString("- 若确认存在非法隐蔽摄像头，请先拍照录像留证、遮挡镜头但避免破坏原始设备，及时退房并报警。\n")
	return b.String()
}

// StreamSignalTrack continuously polls CoreWLAN or CoreBluetooth RSSI for a selected target.
func StreamSignalTrack(ctx context.Context, req SignalTrackRequest, onSample func(SignalSample) bool) error {
	interval := req.IntervalSec
	if interval < 1 {
		interval = 2
	}
	if interval > 10 {
		interval = 10
	}
	maxSamples := req.MaxSamples
	if maxSamples < 10 {
		maxSamples = 90
	}
	if maxSamples > 300 {
		maxSamples = 300
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	target := strings.TrimSpace(req.TargetID)
	if target == "" {
		return fmt.Errorf("请先选择要追踪的 Wi-Fi 热点或蓝牙设备")
	}

	ticker := time.NewTicker(time.Duration(interval) * time.Second)
	defer ticker.Stop()

	for seq := 1; seq <= maxSamples; seq++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		sample := SignalSample{
			Seq:       seq,
			Timestamp: time.Now(),
		}

		switch mode {
		case "ble":
			bleRes, err := wifi.ScanBLE(ctx, 1500*time.Millisecond, target)
			if err != nil {
				sample.Note = err.Error()
			} else if bleRes.Error != "" {
				sample.Note = bleRes.Error
			} else if len(bleRes.Devices) > 0 {
				sample.Found = true
				sample.RSSI = bleRes.Devices[0].RSSI
			} else {
				sample.Note = "本轮未收到该蓝牙设备广播"
			}
		default: // "wifi"
			raw, err := wifi.Scan(ctx)
			if err != nil && len(raw.Networks) == 0 {
				sample.Note = err.Error()
			} else {
				for _, ap := range raw.Networks {
					if (ap.BSSID != "" && strings.EqualFold(ap.BSSID, target)) ||
						(ap.SSID != "" && strings.EqualFold(ap.SSID, target)) {
						sample.Found = true
						sample.RSSI = ap.RSSI
						sample.Noise = ap.Noise
						break
					}
				}
				if !sample.Found {
					if raw.LocationRedacted {
						sample.Note = "缺少定位权限，无法匹配热点 BSSID/SSID"
					} else {
						sample.Note = "本轮未扫描到目标热点"
					}
				}
			}
		}

		if onSample != nil && !onSample(sample) {
			return nil
		}

		if seq == maxSamples {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
	return nil
}
