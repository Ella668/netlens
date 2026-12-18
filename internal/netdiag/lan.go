package netdiag

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// LANDevice represents an active neighbor discovered in the local subnet ARP table.
type LANDevice struct {
	IP         string `json:"ip"`
	MAC        string `json:"mac"`
	Vendor     string `json:"vendor"`
	Hostname   string `json:"hostname"`
	Role       string `json:"role"` // "本机 Mac" | "路由器网关" | "局域网设备"
	PrivateMAC bool   `json:"privateMac"`
	Permanent  bool   `json:"permanent"`
	Conflict   bool   `json:"conflict"`
}

// ARPConflict describes a duplicate-MAC or gateway-MAC-change anomaly.
type ARPConflict struct {
	Type     string `json:"type"`     // "duplicate_mac" | "gateway_mac_changed"
	Severity string `json:"severity"` // "critical" | "warning"
	Detail   string `json:"detail"`
}

// LANScanReport summarizes active LAN neighbors and ARP integrity checks.
type LANScanReport struct {
	Timestamp   time.Time     `json:"timestamp"`
	Interface   string        `json:"interface"`
	Subnet      string        `json:"subnet"`
	LocalIP     string        `json:"localIp"`
	GatewayIP   string        `json:"gatewayIp"`
	GatewayMAC  string        `json:"gatewayMac"`
	DeviceCount int           `json:"deviceCount"`
	Devices     []LANDevice   `json:"devices"`
	Conflicts   []ARPConflict `json:"conflicts"`
	Summary     string        `json:"summary"`
}

var reARPLine = regexp.MustCompile(`\?\s+\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+|\(incomplete\))\s+on\s+(\S+)(.*)`)

// ScanLAN sweeps the local /24 subnet via lightweight UDP probes to refresh kernel ARP entries,
// then parses `arp -an`, identifies vendors / randomized MACs, and checks for ARP conflicts.
func ScanLAN(ctx context.Context, proxyState ProxyState, prevGatewayMAC string) LANScanReport {
	physIface := proxyState.Routing.PhysicalInterface
	if physIface == "" {
		physIface = "en0"
	}
	localIP := proxyState.Routing.PhysicalIP
	gwIP := proxyState.Routing.PhysicalGateway

	subnetLabel, hostIPs := resolveInterfaceSubnet(physIface, localIP, gwIP)
	if len(hostIPs) > 0 {
		sweepSubnetARP(ctx, physIface, hostIPs)
	}

	arpOut, _ := runCmd(ctx, "/usr/sbin/arp", "-an")
	devices := parseARPOutput(string(arpOut), physIface, localIP, gwIP)

	// Best-effort quick reverse DNS lookup for local hostnames
	var wg sync.WaitGroup
	for i := range devices {
		if devices[i].Hostname != "" {
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rCtx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
			defer cancel()
			if names, err := net.DefaultResolver.LookupAddr(rCtx, devices[idx].IP); err == nil && len(names) > 0 {
				devices[idx].Hostname = strings.TrimSuffix(names[0], ".")
			}
		}(i)
	}
	wg.Wait()

	gwMAC := ""
	for _, d := range devices {
		if d.IP == gwIP {
			gwMAC = d.MAC
			break
		}
	}

	conflicts := detectARPConflicts(devices, gwIP, gwMAC, prevGatewayMAC)

	if subnetLabel == "" {
		subnetLabel = "-"
	}

	summary := fmt.Sprintf("子网 %s（%s）当前活跃设备 %d 台，未发现 ARP 欺骗或地址冲突。", subnetLabel, physIface, len(devices))
	if len(devices) == 0 {
		summary = fmt.Sprintf("未读取到 %s 的 ARP 邻居表（若已连接局域网仍显示 0 台，请在「系统设置 → 隐私与安全性 → 本地网络」中允许 NetLens 访问本地网络）。", physIface)
	} else if len(conflicts) > 0 {
		summary = fmt.Sprintf("子网 %s 发现 %d 台设备，检测到 %d 项 ARP 异常，请核查！", subnetLabel, len(devices), len(conflicts))
	}

	return LANScanReport{
		Timestamp:   time.Now(),
		Interface:   physIface,
		Subnet:      subnetLabel,
		LocalIP:     localIP,
		GatewayIP:   gwIP,
		GatewayMAC:  gwMAC,
		DeviceCount: len(devices),
		Devices:     devices,
		Conflicts:   conflicts,
		Summary:     summary,
	}
}

func resolveInterfaceSubnet(ifName, localIP, gwIP string) (string, []string) {
	parsedLocal := net.ParseIP(strings.TrimSpace(localIP)).To4()
	if ifName != "" {
		if iface, err := net.InterfaceByName(ifName); err == nil && iface != nil {
			if addrs, err := iface.Addrs(); err == nil {
				for _, addr := range addrs {
					ipNet, ok := addr.(*net.IPNet)
					if !ok || ipNet == nil {
						continue
					}
					v4 := ipNet.IP.To4()
					if v4 == nil {
						continue
					}
					if parsedLocal != nil && !ipNet.Contains(parsedLocal) {
						continue
					}
					return enumerateSubnetIPs(ipNet, localIP, gwIP, 512)
				}
			}
		}
	}
	if parsedLocal != nil {
		fallbackNet := &net.IPNet{
			IP:   net.IPv4(parsedLocal[0], parsedLocal[1], parsedLocal[2], 0),
			Mask: net.CIDRMask(24, 32),
		}
		return enumerateSubnetIPs(fallbackNet, localIP, gwIP, 512)
	}
	return "", nil
}

func enumerateSubnetIPs(ipNet *net.IPNet, localIP, gwIP string, maxHosts int) (string, []string) {
	if maxHosts <= 0 {
		maxHosts = 512
	}
	if ipNet == nil || ipNet.IP == nil || ipNet.IP.To4() == nil {
		if parsedLocal := net.ParseIP(strings.TrimSpace(localIP)).To4(); parsedLocal != nil {
			prefix := fmt.Sprintf("%d.%d.%d", parsedLocal[0], parsedLocal[1], parsedLocal[2])
			hosts := make([]string, 0, 254)
			for h := 1; h <= 254; h++ {
				hosts = append(hosts, fmt.Sprintf("%s.%d", prefix, h))
			}
			return prefix + ".0/24", hosts
		}
		return "", nil
	}

	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones < 0 || ones > 32 {
		return "", nil
	}
	netIP := ipNet.IP.To4().Mask(ipNet.Mask)
	label := fmt.Sprintf("%s/%d", netIP.String(), ones)
	if ones >= 31 {
		return label, nil
	}

	totalAddrs := uint64(1) << uint(32-ones)
	if totalAddrs <= 2 {
		return label, nil
	}
	totalHosts := totalAddrs - 2
	netU32 := ipToUint32(netIP.String())

	if totalHosts <= uint64(maxHosts) {
		hosts := make([]string, 0, totalHosts)
		for offset := uint64(1); offset <= totalHosts; offset++ {
			hosts = append(hosts, uint32ToIP(netU32+uint32(offset)))
		}
		return label, hosts
	}

	// Larger subnet (e.g. /22, /16): scan the /24 containing localIP (and gwIP if different), capped at maxHosts.
	hosts := make([]string, 0, maxHosts)
	seen := make(map[string]bool, maxHosts)
	addSlash24 := func(ipStr string) {
		v4 := net.ParseIP(strings.TrimSpace(ipStr)).To4()
		if v4 == nil {
			return
		}
		prefix := fmt.Sprintf("%d.%d.%d", v4[0], v4[1], v4[2])
		for h := 1; h <= 254 && len(hosts) < maxHosts; h++ {
			candidate := fmt.Sprintf("%s.%d", prefix, h)
			if !seen[candidate] {
				seen[candidate] = true
				hosts = append(hosts, candidate)
			}
		}
	}
	addSlash24(localIP)
	addSlash24(gwIP)
	if len(hosts) == 0 {
		for offset := uint64(1); offset <= uint64(maxHosts) && offset <= totalHosts; offset++ {
			hosts = append(hosts, uint32ToIP(netU32+uint32(offset)))
		}
	}
	return fmt.Sprintf("%s (本段 /24)", label), hosts
}

func sweepSubnetARP(ctx context.Context, physIface string, hostIPs []string) {
	if len(hostIPs) == 0 {
		return
	}
	dialer := PhysicalDialer(physIface, 80*time.Millisecond, "")
	jobs := make(chan string, len(hostIPs))
	for _, hostIP := range hostIPs {
		jobs <- net.JoinHostPort(hostIP, "9")
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < 64; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for addr := range jobs {
				if ctx.Err() != nil {
					return
				}
				conn, err := dialer.DialContext(ctx, "udp4", addr)
				if err == nil {
					_, _ = conn.Write([]byte{0})
					_ = conn.Close()
				}
			}
		}()
	}
	wg.Wait()

	select {
	case <-ctx.Done():
	case <-time.After(100 * time.Millisecond):
	}
}

func parseARPOutput(out, targetIface, localIP, gwIP string) []LANDevice {
	var devices []LANDevice
	seenIP := make(map[string]bool)

	for _, line := range strings.Split(out, "\n") {
		m := reARPLine.FindStringSubmatch(line)
		if len(m) != 5 {
			continue
		}
		ipStr := m[1]
		rawMAC := m[2]
		iface := m[3]
		tail := m[4]

		if targetIface != "" && iface != targetIface {
			continue
		}
		if rawMAC == "(incomplete)" || strings.EqualFold(rawMAC, "ff:ff:ff:ff:ff:ff") {
			continue
		}
		ip := net.ParseIP(ipStr).To4()
		if ip == nil || ip.IsMulticast() || ip[3] == 255 || ip[3] == 0 {
			continue
		}
		if seenIP[ipStr] {
			continue
		}
		seenIP[ipStr] = true

		normMAC := normalizeMAC(rawMAC)
		privMAC := isLocallyAdministeredMAC(normMAC)
		vendor := lookupOUIVendor(normMAC, privMAC)

		role := "局域网设备"
		if ipStr == localIP {
			role = "本机 Mac"
		} else if ipStr == gwIP {
			role = "路由器网关"
		}

		devices = append(devices, LANDevice{
			IP:         ipStr,
			MAC:        normMAC,
			Vendor:     vendor,
			Role:       role,
			PrivateMAC: privMAC,
			Permanent:  strings.Contains(tail, "permanent"),
		})
	}

	sort.Slice(devices, func(i, j int) bool {
		// Gateway first, Local Mac second, then IP numeric order
		rank := func(d LANDevice) int {
			if d.Role == "路由器网关" {
				return 0
			}
			if d.Role == "本机 Mac" {
				return 1
			}
			return 2
		}
		ri, rj := rank(devices[i]), rank(devices[j])
		if ri != rj {
			return ri < rj
		}
		return ipToUint32(devices[i].IP) < ipToUint32(devices[j].IP)
	})

	return devices
}

func detectARPConflicts(devices []LANDevice, gwIP, gwMAC, prevGatewayMAC string) []ARPConflict {
	var conflicts []ARPConflict

	if prevGatewayMAC != "" && gwMAC != "" && !strings.EqualFold(prevGatewayMAC, gwMAC) {
		conflicts = append(conflicts, ARPConflict{
			Type:     "gateway_mac_changed",
			Severity: "critical",
			Detail:   fmt.Sprintf("网关 %s 的 MAC 地址发生变化（%s → %s），请警惕 ARP 欺骗或确认是否刚更换了路由器。", gwIP, prevGatewayMAC, gwMAC),
		})
	}

	macToIPs := make(map[string][]int)
	for i, d := range devices {
		macToIPs[d.MAC] = append(macToIPs[d.MAC], i)
	}

	for mac, idxs := range macToIPs {
		if len(idxs) <= 1 {
			continue
		}
		var ips []string
		includesGateway := false
		for _, idx := range idxs {
			devices[idx].Conflict = true
			ips = append(ips, devices[idx].IP)
			if devices[idx].IP == gwIP {
				includesGateway = true
			}
		}
		sev := "warning"
		note := fmt.Sprintf("多个 IP（%s）共用同一 MAC %s，可能是代理设备、虚拟机桥接或 ARP 冲突。", strings.Join(ips, ", "), mac)
		if includesGateway {
			sev = "critical"
			note = fmt.Sprintf("普通局域网 IP 与网关 %s 共用了相同 MAC %s（%s），存在 ARP 代理或 ARP 欺骗风险！", gwIP, mac, strings.Join(ips, ", "))
		}
		conflicts = append(conflicts, ARPConflict{
			Type:     "duplicate_mac",
			Severity: sev,
			Detail:   note,
		})
	}

	return conflicts
}

func normalizeMAC(mac string) string {
	parts := strings.Split(strings.TrimSpace(mac), ":")
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		}
		parts[i] = strings.ToLower(parts[i])
	}
	return strings.Join(parts, ":")
}

func isLocallyAdministeredMAC(normMAC string) bool {
	parts := strings.Split(normMAC, ":")
	if len(parts) < 1 {
		return false
	}
	b, err := strconv.ParseUint(parts[0], 16, 8)
	if err != nil {
		return false
	}
	return (b & 0x02) != 0
}

type ouiEntry struct {
	vendor   string
	category string // "" | "camera" | "iot" | "router" | "apple" | "media" | "nas"
}

var ouiTable = map[string]ouiEntry{
	// Routers / Networking
	"fc:8d:13": {vendor: "TP-Link / 普联", category: "router"},
	"50:d4:f7": {vendor: "TP-Link", category: "router"},
	"ec:26:ca": {vendor: "TP-Link", category: "router"},
	"98:da:c4": {vendor: "TP-Link", category: "router"},
	"b0:95:75": {vendor: "TP-Link", category: "router"},
	"04:d9:f5": {vendor: "ASUS 华硕", category: "router"},
	"2c:fd:a1": {vendor: "ASUS 华硕", category: "router"},
	"74:d0:2b": {vendor: "ASUS 华硕", category: "router"},
	"24:4b:fe": {vendor: "ASUS 华硕", category: "router"},
	"1c:87:2c": {vendor: "ASUS 华硕", category: "router"},
	"78:45:58": {vendor: "Ubiquiti UniFi", category: "router"},
	"fc:ec:da": {vendor: "Ubiquiti", category: "router"},
	"24:5a:4c": {vendor: "Ubiquiti", category: "router"},
	"e4:38:83": {vendor: "Ubiquiti", category: "router"},
	"c0:56:27": {vendor: "Belkin / Linksys", category: "router"},
	"28:6c:07": {vendor: "Xiaomi 小米", category: "iot"},
	"64:09:80": {vendor: "Xiaomi 小米", category: "iot"},
	"50:64:2b": {vendor: "Xiaomi 小米", category: "iot"},
	"78:11:dc": {vendor: "Xiaomi / 创米摄像机", category: "camera"},
	"04:cf:8c": {vendor: "Xiaomi / 米家智能", category: "iot"},
	"54:48:e6": {vendor: "Xiaomi / 智能家居", category: "iot"},
	// Dedicated IP Cameras / NVRs / Security Vendors
	"c0:56:e3": {vendor: "Hikvision 海康威视", category: "camera"},
	"44:19:b6": {vendor: "Hikvision 海康威视", category: "camera"},
	"bc:ad:28": {vendor: "Hikvision 海康威视", category: "camera"},
	"54:c4:15": {vendor: "Hikvision 海康威视", category: "camera"},
	"28:57:be": {vendor: "Hikvision 海康威视", category: "camera"},
	"80:7c:62": {vendor: "Hikvision 海康威视", category: "camera"},
	"c4:2f:90": {vendor: "Hikvision / EZVIZ 萤石", category: "camera"},
	"3c:ef:8c": {vendor: "Dahua 大华", category: "camera"},
	"90:02:a9": {vendor: "Dahua 大华", category: "camera"},
	"e0:50:8b": {vendor: "Dahua / Imou 乐橙", category: "camera"},
	"a0:bd:1d": {vendor: "Dahua / 雄迈安防", category: "camera"},
	"9c:8e:cd": {vendor: "Amcrest / Dahua", category: "camera"},
	"ec:71:db": {vendor: "Reolink 睿联安防", category: "camera"},
	"b8:a4:4f": {vendor: "Axis Communications 安防", category: "camera"},
	"ac:cc:8e": {vendor: "Axis Communications 安防", category: "camera"},
	"00:40:8c": {vendor: "Axis Communications 安防", category: "camera"},
	"00:62:6e": {vendor: "Foscam 萤火虫监控", category: "camera"},
	"c0:e7:bf": {vendor: "Foscam / 安防摄像头", category: "camera"},
	"2c:aa:8e": {vendor: "Wyze Cam", category: "camera"},
	"d0:3f:27": {vendor: "Wyze Labs", category: "camera"},
	"7c:78:b2": {vendor: "Wyze / 摄像头模组", category: "camera"},
	"b0:a7:b9": {vendor: "TP-Link Tapo / Kasa", category: "camera"},
	"5c:a6:e6": {vendor: "TP-Link Tapo", category: "camera"},
	"3c:84:6a": {vendor: "TP-Link Tapo", category: "camera"},
	"8c:85:90": {vendor: "Eufy / Anker", category: "camera"},
	"98:8e:79": {vendor: "Eufy Security", category: "camera"},
	"34:3e:a4": {vendor: "Ring (Amazon)", category: "camera"},
	"54:e0:19": {vendor: "Ring (Amazon)", category: "camera"},
	"18:b4:30": {vendor: "Google Nest Cam", category: "camera"},
	"64:16:66": {vendor: "Google Nest", category: "camera"},
	"9c:65:f9": {vendor: "Arlo 爱洛", category: "camera"},
	"54:ef:44": {vendor: "Aqara 绿米智能", category: "iot"},
	"00:12:12": {vendor: "Xiongmai 雄迈方案", category: "camera"},
	"00:12:16": {vendor: "Xiongmai 雄迈方案", category: "camera"},
	"7c:a7:b0": {vendor: "Bilian 必联 (常见针孔/Wi-Fi模组)", category: "iot"},
	"00:e0:4c": {vendor: "Realtek (常见低成本摄像头/网卡)", category: "iot"},
	// IoT / Wi-Fi SoC Modules (common in mini/pinhole cameras & smart plugs)
	"18:fe:34": {vendor: "Espressif IoT (ESP8266/ESP32)", category: "iot"},
	"24:0a:c4": {vendor: "Espressif IoT (ESP32)", category: "iot"},
	"30:ae:a4": {vendor: "Espressif IoT (ESP32)", category: "iot"},
	"7c:df:a1": {vendor: "Espressif IoT (ESP32)", category: "iot"},
	"84:cc:a8": {vendor: "Espressif IoT", category: "iot"},
	"a4:cf:12": {vendor: "Espressif IoT", category: "iot"},
	"cc:50:e3": {vendor: "Espressif IoT", category: "iot"},
	"d8:f1:5b": {vendor: "Espressif IoT", category: "iot"},
	"10:d5:61": {vendor: "Tuya Smart 涂鸦智能", category: "iot"},
	"68:57:2d": {vendor: "Tuya Smart 涂鸦智能", category: "iot"},
	"70:89:76": {vendor: "Tuya Smart 涂鸦智能", category: "iot"},
	"84:e3:42": {vendor: "Tuya Smart 涂鸦智能", category: "iot"},
	"d8:1f:12": {vendor: "Tuya Smart 涂鸦智能", category: "iot"},
	"ac:cf:23": {vendor: "Hi-Flying 汉枫 IoT 模组", category: "iot"},
	"b4:43:0d": {vendor: "BroadLink 博联 IoT", category: "iot"},
	"34:ea:34": {vendor: "BroadLink 博联 IoT", category: "iot"},
	"dc:a6:32": {vendor: "Raspberry Pi", category: "iot"},
	"b8:27:eb": {vendor: "Raspberry Pi", category: "iot"},
	"e4:5f:01": {vendor: "Raspberry Pi", category: "iot"},
	"44:56:e2": {vendor: "智能设备 / 网络终端", category: "iot"},
	// NAS / Consumer / Media Devices
	"00:11:32": {vendor: "Synology 群晖", category: "nas"},
	"24:5e:be": {vendor: "QNAP 威联通", category: "nas"},
	"a4:f6:e8": {vendor: "Apple / 设备", category: "apple"},
	"f0:18:98": {vendor: "Apple", category: "apple"},
	"3c:22:fb": {vendor: "Apple", category: "apple"},
	"dc:a9:04": {vendor: "Apple", category: "apple"},
	"14:7d:da": {vendor: "Apple", category: "apple"},
	"a8:5c:2c": {vendor: "Apple", category: "apple"},
	"d8:31:34": {vendor: "Roku 流媒体电视", category: "media"},
	"b0:a7:37": {vendor: "Roku 流媒体电视", category: "media"},
	"68:54:fd": {vendor: "Amazon Fire TV / Echo", category: "media"},
	"f0:f0:a4": {vendor: "Amazon 设备", category: "media"},
	"f4:f5:d8": {vendor: "Google Chromecast / Home", category: "media"},
	"54:60:09": {vendor: "Google 设备", category: "media"},
	"8c:79:f5": {vendor: "Samsung 三星电视/设备", category: "media"},
	"d0:66:7b": {vendor: "Samsung 三星设备", category: "media"},
	"a8:23:fe": {vendor: "LG 智能电视/设备", category: "media"},
	"cc:2d:8c": {vendor: "LG 智能电视/设备", category: "media"},
	"04:5d:4b": {vendor: "Sony 索尼设备", category: "media"},
	"00:e0:91": {vendor: "Huawei 华为设备", category: ""},
	"48:46:fb": {vendor: "Huawei 华为设备", category: ""},
}

func lookupOUIInfo(normMAC string, privMAC bool) (string, string) {
	if privMAC {
		return "随机/私有 MAC (隐私保护)", ""
	}
	if len(normMAC) < 8 {
		return "未知厂商", ""
	}
	oui := normMAC[:8]
	if entry, ok := ouiTable[oui]; ok {
		return entry.vendor, entry.category
	}
	return "标准 OUI (" + strings.ToUpper(oui) + ")", ""
}

func lookupOUIVendor(normMAC string, privMAC bool) string {
	vendor, _ := lookupOUIInfo(normMAC, privMAC)
	return vendor
}

func ipToUint32(ipStr string) uint32 {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return 0
	}
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

func uint32ToIP(v uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}
