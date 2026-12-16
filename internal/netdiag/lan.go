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

	subnetPrefix := ""
	if ip := net.ParseIP(localIP).To4(); ip != nil {
		subnetPrefix = fmt.Sprintf("%d.%d.%d", ip[0], ip[1], ip[2])
		sweepSubnetARP(ctx, physIface, subnetPrefix)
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

	subnetLabel := "-"
	if subnetPrefix != "" {
		subnetLabel = subnetPrefix + ".0/24"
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

func sweepSubnetARP(ctx context.Context, physIface, prefix string) {
	dialer := PhysicalDialer(physIface, 80*time.Millisecond, "")
	jobs := make(chan string, 254)
	for host := 1; host <= 254; host++ {
		jobs <- fmt.Sprintf("%s.%d:9", prefix, host)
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

func lookupOUIVendor(normMAC string, privMAC bool) string {
	if privMAC {
		return "随机/私有 MAC (隐私保护)"
	}
	if len(normMAC) < 8 {
		return "未知厂商"
	}
	oui := normMAC[:8]
	vendors := map[string]string{
		"fc:8d:13": "TP-Link / 普联",
		"50:d4:f7": "TP-Link",
		"ec:26:ca": "TP-Link",
		"a4:f6:e8": "Apple / 设备",
		"f0:18:98": "Apple",
		"dc:a6:32": "Raspberry Pi",
		"b8:27:eb": "Raspberry Pi",
		"28:6c:07": "Xiaomi 小米",
		"64:09:80": "Xiaomi 小米",
		"50:64:2b": "Xiaomi 小米",
		"00:11:32": "Synology 群晖",
		"04:d9:f5": "ASUS 华硕",
		"2c:fd:a1": "ASUS 华硕",
		"74:d0:2b": "ASUS 华硕",
		"18:fe:34": "Espressif IoT",
		"24:0a:c4": "Espressif IoT",
		"44:56:e2": "智能设备 / 网络终端",
	}
	if v, ok := vendors[oui]; ok {
		return v
	}
	return "标准 OUI (" + strings.ToUpper(oui) + ")"
}

func ipToUint32(ipStr string) uint32 {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return 0
	}
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}
