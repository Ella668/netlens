package wifi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/egoist/mygo"
)

type helperPayload struct {
	LocationStatus string        `json:"locationStatus"`
	Interface      *InterfaceInfo `json:"interface"`
	Networks       []NetworkAP   `json:"networks"`
	Error          string        `json:"error"`
}

// FindHelper locates the compiled netlens-wifi Swift helper executable.
func FindHelper() (string, error) {
	var candidates []string

	if resDir, err := mygo.App.Path(mygo.PathResources); err == nil && resDir != "" {
		candidates = append(candidates,
			filepath.Join(resDir, "netlens-wifi"),
			filepath.Join(resDir, "darwin-arm64", "netlens-wifi"),
		)
	}

	if exePath, err := os.Executable(); err == nil && exePath != "" {
		exeDir := filepath.Dir(exePath)
		candidates = append(candidates,
			filepath.Join(exeDir, "netlens-wifi"),
			filepath.Join(exeDir, "..", "Resources", "netlens-wifi"),
			filepath.Join(exeDir, "..", "Resources", "darwin-arm64", "netlens-wifi"),
		)
	}

	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		candidates = append(candidates,
			filepath.Join(cwd, "resources", "darwin-arm64", "netlens-wifi"),
			filepath.Join(cwd, "resources", "netlens-wifi"),
		)
	}

	for _, p := range candidates {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0111 != 0 {
			return p, nil
		}
	}

	return "", fmt.Errorf("未找到 netlens-wifi 扫描辅助程序 (已查找 %d 个路径)", len(candidates))
}

// Scan runs the native CoreWLAN helper and enriches metadata with system_profiler.
func Scan(ctx context.Context) (RawScan, error) {
	scanCtx, cancel := context.WithTimeout(ctx, 14*time.Second)
	defer cancel()

	raw := RawScan{
		Timestamp:      time.Now(),
		LocationStatus: "unknown",
	}

	helperErr := error(nil)
	if binPath, err := FindHelper(); err == nil {
		out, err := runHelperCmd(scanCtx, binPath)
		if err != nil {
			helperErr = fmt.Errorf("执行 Wi-Fi 扫描器失败: %w", err)
		} else {
			var payload helperPayload
			if uerr := json.Unmarshal(out, &payload); uerr != nil {
				helperErr = fmt.Errorf("解析 Wi-Fi 扫描结果失败: %w", uerr)
			} else {
				raw.Source = "corewlan"
				if payload.LocationStatus != "" {
					raw.LocationStatus = payload.LocationStatus
				}
				if payload.Interface != nil {
					raw.Interface = *payload.Interface
				}
				raw.Networks = payload.Networks
				if payload.Error != "" {
					raw.ScanError = payload.Error
				}
			}
		}
	} else {
		helperErr = err
	}

	// Only fall back to system_profiler when netlens-wifi failed/missing or returned empty scan data.
	needFallback := raw.Source == "" || (!raw.Interface.Connected && len(raw.Networks) == 0)
	if needFallback {
		if sp, err := querySystemProfiler(scanCtx); err == nil {
			if raw.Source == "" {
				raw = sp
				if helperErr != nil && raw.ScanError == "" {
					raw.ScanError = helperErr.Error()
				}
			} else {
				enrichFromSystemProfiler(&raw, sp)
			}
		} else if raw.Source == "" {
			if helperErr != nil {
				return raw, errors.Join(helperErr, err)
			}
			return raw, err
		}
	}

	finalizeRawScan(&raw)
	return raw, nil
}

// ReadCurrentInterface queries only the active Wi-Fi association (no neighbor scan) for low-latency roaming polling.
func ReadCurrentInterface(ctx context.Context) (InterfaceInfo, error) {
	qCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	if binPath, err := FindHelper(); err == nil {
		out, err := runHelperCmd(qCtx, binPath, "--current-only")
		if err == nil {
			var payload helperPayload
			if uerr := json.Unmarshal(out, &payload); uerr == nil && payload.Interface != nil {
				iface := *payload.Interface
				if iface.RSSI != 0 && iface.Noise != 0 {
					iface.SNR = iface.RSSI - iface.Noise
				}
				if iface.ChannelWidth == 0 && iface.Connected {
					iface.ChannelWidth = 20
				}
				if iface.CountryCode == "" {
					iface.CountryCode = "CN"
				}
				return iface, nil
			}
		}
	}

	sp, err := querySystemProfiler(qCtx)
	if err != nil {
		return InterfaceInfo{}, err
	}
	finalizeRawScan(&sp)
	return sp.Interface, nil
}

func runHelperCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 300 * time.Millisecond
	return cmd.Output()
}

func finalizeRawScan(raw *RawScan) {
	iface := &raw.Interface
	if iface.RSSI != 0 && iface.Noise != 0 {
		iface.SNR = iface.RSSI - iface.Noise
	}
	if iface.ChannelWidth == 0 && iface.Connected {
		iface.ChannelWidth = 20
	}
	if iface.CountryCode == "" {
		iface.CountryCode = "CN"
	}

	for i := range raw.Networks {
		ap := &raw.Networks[i]
		if ap.ChannelWidth == 0 {
			ap.ChannelWidth = 20
		}
		if ap.Noise != 0 && ap.RSSI != 0 {
			ap.SNR = ap.RSSI - ap.Noise
		}
		if ap.Band == "" || ap.Band == "unknown" {
			ap.Band = InferBandFromChannel(ap.Channel)
		}
		center, lo, hi := ChannelFreqRange(ap.Band, ap.Channel, ap.ChannelWidth)
		ap.CenterFreqMHz = center
		ap.LowFreqMHz = lo
		ap.HighFreqMHz = hi
	}

	// Detect if macOS Location Services is redacting SSID/BSSID.
	redacted := raw.LocationStatus == "denied" || raw.LocationStatus == "restricted" || raw.LocationStatus == "notDetermined"
	if iface.Connected && (iface.SSID == "" || iface.SSID == "<redacted>") {
		redacted = true
	}
	if len(raw.Networks) > 0 {
		allEmpty := true
		for _, ap := range raw.Networks {
			if ap.SSID != "" && ap.SSID != "<redacted>" {
				allEmpty = false
				break
			}
		}
		if allEmpty {
			redacted = true
		}
	}
	raw.LocationRedacted = redacted
}

func enrichFromSystemProfiler(raw *RawScan, sp RawScan) {
	if raw.Interface.CountryCode == "" && sp.Interface.CountryCode != "" {
		raw.Interface.CountryCode = sp.Interface.CountryCode
	}
	if raw.Interface.MCS == 0 && sp.Interface.MCS != 0 {
		raw.Interface.MCS = sp.Interface.MCS
	}
	if (raw.Interface.PHYMode == "" || raw.Interface.PHYMode == "None") && sp.Interface.PHYMode != "" {
		raw.Interface.PHYMode = sp.Interface.PHYMode
	}
	if raw.Interface.SSID == "" && sp.Interface.SSID != "" && sp.Interface.SSID != "<redacted>" {
		raw.Interface.SSID = sp.Interface.SSID
	}
	if len(raw.Networks) == 0 && len(sp.Networks) > 0 {
		raw.Networks = sp.Networks
	}
}

type spRoot struct {
	AirPort []struct {
		Interfaces []struct {
			Name        string `json:"_name"`
			CountryCode string `json:"spairport_wireless_country_code"`
			Current     *struct {
				Name     string `json:"_name"`
				Channel  string `json:"spairport_network_channel"`
				Country  string `json:"spairport_network_country_code"`
				MCS      int    `json:"spairport_network_mcs"`
				PHYMode  string `json:"spairport_network_phymode"`
				Rate     int    `json:"spairport_network_rate"`
				Security string `json:"spairport_security_mode"`
				SigNoise string `json:"spairport_signal_noise"`
			} `json:"spairport_current_network_information"`
			Others []struct {
				Name     string `json:"_name"`
				Channel  string `json:"spairport_network_channel"`
				PHYMode  string `json:"spairport_network_phymode"`
				Security string `json:"spairport_security_mode"`
				SigNoise string `json:"spairport_signal_noise"`
			} `json:"spairport_airport_other_local_wireless_networks"`
		} `json:"spairport_airport_interfaces"`
	} `json:"SPAirPortDataType"`
}

var (
	reChannel = regexp.MustCompile(`(\d+)\s*\(([^,]+),\s*(\d+)MHz\)`)
	reSig     = regexp.MustCompile(`(-?\d+)\s*dBm\s*/\s*(-?\d+)\s*dBm`)
)

func querySystemProfiler(ctx context.Context) (RawScan, error) {
	out, err := runHelperCmd(ctx, "system_profiler", "SPAirPortDataType", "-json")
	if err != nil {
		return RawScan{}, fmt.Errorf("system_profiler 执行失败: %w", err)
	}
	var root spRoot
	if err := json.Unmarshal(out, &root); err != nil {
		return RawScan{}, fmt.Errorf("解析 system_profiler 输出失败: %w", err)
	}
	res := RawScan{
		Timestamp: time.Now(),
		Source:    "system_profiler",
	}
	if len(root.AirPort) == 0 || len(root.AirPort[0].Interfaces) == 0 {
		return res, fmt.Errorf("未找到 Wi-Fi 接口信息")
	}
	iface := root.AirPort[0].Interfaces[0]
	res.Interface.InterfaceName = iface.Name
	res.Interface.PowerOn = true
	res.Interface.CountryCode = iface.CountryCode

	if iface.Current != nil {
		cur := iface.Current
		res.Interface.Connected = true
		if cur.Name != "<redacted>" {
			res.Interface.SSID = cur.Name
		}
		if cur.Country != "" {
			res.Interface.CountryCode = cur.Country
		}
		res.Interface.MCS = cur.MCS
		res.Interface.PHYMode = cur.PHYMode
		res.Interface.TxRate = float64(cur.Rate)
		res.Interface.Security = cur.Security
		res.Interface.Channel, res.Interface.Band, res.Interface.ChannelWidth = parseSPChannel(cur.Channel)
		res.Interface.RSSI, res.Interface.Noise = parseSPSigNoise(cur.SigNoise)
	}

	for _, o := range iface.Others {
		ch, band, width := parseSPChannel(o.Channel)
		rssi, noise := parseSPSigNoise(o.SigNoise)
		if rssi == 0 {
			rssi = -85
		}
		ssid := o.Name
		if ssid == "<redacted>" {
			ssid = ""
		}
		res.Networks = append(res.Networks, NetworkAP{
			SSID:         ssid,
			Channel:      ch,
			Band:         band,
			ChannelWidth: width,
			RSSI:         rssi,
			Noise:        noise,
			Security:     o.Security,
		})
	}
	return res, nil
}

func parseSPChannel(s string) (channel int, band string, width int) {
	m := reChannel.FindStringSubmatch(s)
	if len(m) == 4 {
		channel, _ = strconv.Atoi(m[1])
		b := strings.TrimSpace(m[2])
		switch {
		case strings.Contains(b, "2"):
			band = "2.4GHz"
		case strings.Contains(b, "5"):
			band = "5GHz"
		case strings.Contains(b, "6"):
			band = "6GHz"
		}
		width, _ = strconv.Atoi(m[3])
		return
	}
	fields := strings.Fields(s)
	if len(fields) > 0 {
		channel, _ = strconv.Atoi(fields[0])
		band = InferBandFromChannel(channel)
		width = 20
	}
	return
}

func parseSPSigNoise(s string) (rssi, noise int) {
	m := reSig.FindStringSubmatch(s)
	if len(m) == 3 {
		rssi, _ = strconv.Atoi(m[1])
		noise, _ = strconv.Atoi(m[2])
	}
	return
}
