package netdiag

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"netlens/internal/wifi"
)

// RFCoexReport summarizes macOS 2.4GHz USB 3.0 & Bluetooth RF coexistence interference status.
type RFCoexReport struct {
	Timestamp           time.Time `json:"timestamp"`
	Status              string    `json:"status"` // "clear" | "advisory" | "warning" | "not_applicable"
	Affected            bool      `json:"affected"`
	WiFiBand            string    `json:"wifiBand"`
	NoiseDBm            int       `json:"noiseDbm"`
	SNRDB               int       `json:"snrDb"`
	USBDesenseSupported bool      `json:"usbDesenseSupported"`
	USBDesenseActive    bool      `json:"usbDesenseActive"`
	USB3Devices         []string  `json:"usb3Devices"`
	BluetoothAudioInUse bool      `json:"bluetoothAudioInUse"`
	BluetoothPaging     bool      `json:"bluetoothPaging"`
	ElevatedNoiseFloor  bool      `json:"elevatedNoiseFloor"`
	Title               string    `json:"title"`
	Summary             string    `json:"summary"`
	Recommendations     []string  `json:"recommendations"`
}

type scutilRFState struct {
	USBDesenseSupported bool
	USBDesenseActive    bool
	BluetoothAudioInUse bool
	BluetoothPaging     bool
}

// DetectRFCoexistence checks macOS SmartCCA USB 3.0 desense, active Bluetooth audio/paging, and 2.4GHz noise floor.
func DetectRFCoexistence(ctx context.Context, wifiIface wifi.InterfaceInfo) RFCoexReport {
	if !wifiIface.PowerOn || !wifiIface.Connected {
		return RFCoexReport{
			Timestamp: time.Now(),
			Status:    "not_applicable",
			Title:     "未连接 Wi-Fi，跳过 USB 3.0 / 蓝牙共存检测",
			Summary:   "当前 Wi-Fi 未连接热点。",
		}
	}

	ifName := wifiIface.InterfaceName
	if ifName == "" {
		ifName = "en0"
	}

	qCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	var (
		scOut  []byte
		usbOut []byte
		wg     sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		scOut, _ = runCmdWithInput(qCtx, fmt.Sprintf("show State:/Network/Interface/%s/AirPort\n", ifName), "scutil")
	}()
	go func() {
		defer wg.Done()
		usbOut, _ = runCmd(qCtx, "ioreg", "-p", "IOUSB", "-l", "-w", "0")
	}()
	wg.Wait()

	scState := parseScutilRFState(string(scOut))
	usb3Devs := parseIOUSB3Devices(string(usbOut))
	return evaluateRFCoexistence(wifiIface, scState, usb3Devs)
}

func parseScutilRFState(out string) scutilRFState {
	var st scutilRFState
	for _, line := range strings.Split(out, "\n") {
		m := reScutilVal.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		isTrue := strings.EqualFold(strings.TrimSpace(m[2]), "TRUE") || strings.TrimSpace(m[2]) == "1"
		switch m[1] {
		case "SmartCCADesenseSupported":
			st.USBDesenseSupported = isTrue
		case "SmartCCADesenseUSBPresence":
			st.USBDesenseActive = isTrue
		case "BluetoothAudioInUse":
			st.BluetoothAudioInUse = isTrue
		case "BluetoothPagingInProgress":
			st.BluetoothPaging = isTrue
		}
	}
	return st
}

func parseIOUSB3Devices(out string) []string {
	var devices []string
	seen := make(map[string]bool)

	var curName string
	var curBCD int
	var curSpeed int

	flush := func() {
		if curName == "" {
			curBCD = 0
			curSpeed = 0
			return
		}
		// USB 3.0+ uses bcdUSB >= 0x0300 (768) or Device Speed >= 3 (SuperSpeed)
		if curBCD >= 768 || curSpeed >= 3 {
			if !seen[curName] {
				seen[curName] = true
				devices = append(devices, curName)
			}
		}
		curName = ""
		curBCD = 0
		curSpeed = 0
	}

	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "+-o ") {
			flush()
			continue
		}
		trim := strings.TrimSpace(strings.TrimLeft(line, "| "))
		if strings.HasPrefix(trim, `"USB Product Name"`) {
			if idx := strings.Index(trim, "="); idx >= 0 {
				curName = strings.Trim(strings.TrimSpace(trim[idx+1:]), `"`)
			}
		} else if strings.HasPrefix(trim, `"bcdUSB"`) {
			if idx := strings.Index(trim, "="); idx >= 0 {
				curBCD, _ = strconv.Atoi(strings.TrimSpace(trim[idx+1:]))
			}
		} else if strings.HasPrefix(trim, `"Device Speed"`) {
			if idx := strings.Index(trim, "="); idx >= 0 {
				curSpeed, _ = strconv.Atoi(strings.TrimSpace(trim[idx+1:]))
			}
		}
	}
	flush()
	return devices
}

func evaluateRFCoexistence(wifiIface wifi.InterfaceInfo, sc scutilRFState, usb3Devs []string) RFCoexReport {
	snr := wifiIface.SNR
	if snr == 0 && wifiIface.RSSI != 0 && wifiIface.Noise != 0 {
		snr = wifiIface.RSSI - wifiIface.Noise
	}

	rep := RFCoexReport{
		Timestamp:           time.Now(),
		WiFiBand:            wifiIface.Band,
		NoiseDBm:            wifiIface.Noise,
		SNRDB:               snr,
		USBDesenseSupported: sc.USBDesenseSupported,
		USBDesenseActive:    sc.USBDesenseActive,
		USB3Devices:         usb3Devs,
		BluetoothAudioInUse: sc.BluetoothAudioInUse,
		BluetoothPaging:     sc.BluetoothPaging,
	}

	// 5GHz and 6GHz operate far away from 2.4GHz USB 3.0 / Bluetooth ISM band.
	if wifiIface.Band == "5GHz" || wifiIface.Band == "6GHz" {
		rep.Status = "clear"
		rep.Affected = false
		rep.Title = fmt.Sprintf("当前处于 %s，免疫 2.4GHz USB 3.0 / 蓝牙干扰", wifiIface.Band)
		if sc.USBDesenseActive || len(usb3Devs) > 0 {
			rep.Summary = fmt.Sprintf("检测到本机存在 USB 设备干扰补偿/外设信号（底噪 %d dBm），但 %s 频段不受 2.4GHz 射频屏蔽问题影响。",
				wifiIface.Noise, wifiIface.Band)
		} else {
			rep.Summary = fmt.Sprintf("%s 频段与蓝牙及 USB 3.0 频谱完全隔离，当前底噪 %d dBm 正常。", wifiIface.Band, wifiIface.Noise)
		}
		return rep
	}

	elevatedNoise := (wifiIface.Noise != 0 && wifiIface.Noise > -85) || (snr > 0 && snr < 20)
	rep.ElevatedNoiseFloor = elevatedNoise
	hasSource := sc.USBDesenseActive || len(usb3Devs) > 0 || sc.BluetoothAudioInUse || sc.BluetoothPaging

	if hasSource && elevatedNoise {
		rep.Status = "warning"
		rep.Affected = true
		var sources []string
		if sc.USBDesenseActive || len(usb3Devs) > 0 {
			if len(usb3Devs) > 0 {
				sources = append(sources, fmt.Sprintf("USB 3.0 设备 (%s)", strings.Join(usb3Devs, ", ")))
			} else {
				sources = append(sources, "USB 扩展坞/高速外设 (SmartCCA USBDesense)")
			}
		}
		if sc.BluetoothAudioInUse || sc.BluetoothPaging {
			sources = append(sources, "蓝牙音频/寻呼占空比")
		}
		rep.Title = "2.4GHz Wi-Fi 疑似受 USB 3.0 扩展坞或蓝牙同频干扰"
		rep.Summary = fmt.Sprintf("当前运行在 2.4GHz 且底噪偏高（%d dBm，SNR %d dB），同时检测到 %s 活跃，容易造成无线卡顿、速率下降或蓝牙断续。",
			wifiIface.Noise, snr, strings.Join(sources, " 与 "))
		rep.Recommendations = []string{
			"优先将 Mac 连接至路由器的 5GHz Wi-Fi，彻底避开 2.4GHz 频段干扰。",
			"若必须使用 2.4GHz，请将未充分屏蔽的 USB-C 扩展坞/移动硬盘插到机身另一侧接口或使用延长线远离屏幕转轴天线。",
		}
		return rep
	}

	if hasSource {
		rep.Status = "advisory"
		rep.Affected = false
		rep.Title = "2.4GHz 环境存在 USB/蓝牙共存活动，但当前底噪尚可"
		rep.Summary = fmt.Sprintf("检测到 USB/蓝牙共存状态，当前底噪 %d dBm（SNR %d dB）仍在正常范围，暂不影响连接稳定。", wifiIface.Noise, snr)
		return rep
	}

	rep.Status = "clear"
	rep.Affected = false
	rep.Title = "未检测到 USB 3.0 / 蓝牙射频共存干扰"
	rep.Summary = fmt.Sprintf("当前底噪 %d dBm（SNR %d dB），无明显外设射频压制。", wifiIface.Noise, snr)
	return rep
}
