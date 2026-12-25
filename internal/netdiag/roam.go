package netdiag

import (
	"context"
	"fmt"
	"strings"
	"time"

	"netlens/internal/wifi"
)

// WiFiRoamEvent marks a BSSID handoff, band change, disconnect, or sticky-client warning during live walk testing.
type WiFiRoamEvent struct {
	Seq       int       `json:"seq"`
	Timestamp time.Time `json:"timestamp"`
	Type      string    `json:"type"`     // "roam_bssid" | "band_drop_24g" | "band_upgrade_5g" | "channel_change" | "sticky_client" | "disconnect" | "reconnect"
	Severity  string    `json:"severity"` // "info" | "warn" | "ok"
	Detail    string    `json:"detail"`
}

// WiFiRoamSample is one 1.5s live association telemetry point for Mesh roaming & room signal mapping.
type WiFiRoamSample struct {
	Seq          int            `json:"seq"`
	Timestamp    time.Time      `json:"timestamp"`
	Connected    bool           `json:"connected"`
	SSID         string         `json:"ssid"`
	BSSID        string         `json:"bssid"`
	Band         string         `json:"band"`
	Channel      int            `json:"channel"`
	ChannelWidth int            `json:"channelWidth"`
	RSSI         int            `json:"rssi"`
	Noise        int            `json:"noise"`
	SNR          int            `json:"snr"`
	TxRate       float64        `json:"txRate"`
	PHYMode      string         `json:"phyMode"`
	StickyWarn   bool           `json:"stickyWarn"`
	Event        *WiFiRoamEvent `json:"event,omitempty"`
}

// StreamWiFiRoamMonitor streams live current-interface Wi-Fi telemetry without triggering expensive neighbor scans.
func StreamWiFiRoamMonitor(ctx context.Context, durationSec int, onSample func(WiFiRoamSample) bool) error {
	if durationSec < 15 {
		durationSec = 120
	}
	if durationSec > 300 {
		durationSec = 300
	}

	const interval = 1500 * time.Millisecond
	maxSamples := maxInt(1, int(time.Duration(durationSec)*time.Second/interval))

	var (
		prev          *WiFiRoamSample
		weakStreak    int
		stickyEmitted bool
	)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for seq := 1; seq <= maxSamples; seq++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		iface, err := wifi.ReadCurrentInterface(ctx)
		sample := WiFiRoamSample{
			Seq:       seq,
			Timestamp: time.Now(),
		}
		if err == nil {
			sample.Connected = iface.Connected
			sample.SSID = iface.SSID
			sample.BSSID = iface.BSSID
			sample.Band = iface.Band
			sample.Channel = iface.Channel
			sample.ChannelWidth = iface.ChannelWidth
			sample.RSSI = iface.RSSI
			sample.Noise = iface.Noise
			sample.SNR = iface.SNR
			sample.TxRate = iface.TxRate
			sample.PHYMode = iface.PHYMode
		}

		var ev *WiFiRoamEvent
		ev, weakStreak, stickyEmitted = detectRoamEvent(seq, prev, &sample, weakStreak, stickyEmitted)
		sample.Event = ev

		if onSample != nil && !onSample(sample) {
			return nil
		}
		copySample := sample
		prev = &copySample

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

func detectRoamEvent(
	seq int,
	prev *WiFiRoamSample,
	cur *WiFiRoamSample,
	weakStreak int,
	stickyEmitted bool,
) (*WiFiRoamEvent, int, bool) {
	if cur == nil {
		return nil, weakStreak, stickyEmitted
	}

	if prev == nil {
		if cur.Connected && cur.RSSI != 0 && cur.RSSI <= -75 {
			weakStreak = 1
		}
		return nil, weakStreak, stickyEmitted
	}

	if prev.Connected && !cur.Connected {
		return &WiFiRoamEvent{
			Seq:       seq,
			Timestamp: cur.Timestamp,
			Type:      "disconnect",
			Severity:  "warn",
			Detail:    "Wi-Fi 连接已断开",
		}, 0, false
	}

	if !prev.Connected && cur.Connected {
		return &WiFiRoamEvent{
			Seq:       seq,
			Timestamp: cur.Timestamp,
			Type:      "reconnect",
			Severity:  "ok",
			Detail:    fmt.Sprintf("重新接入 %s Ch %d (%d dBm)", cur.Band, cur.Channel, cur.RSSI),
		}, 0, false
	}

	if !cur.Connected {
		return nil, 0, false
	}

	// Detect BSSID roaming, band drop, band upgrade, or channel change
	bssidChanged := prev.BSSID != "" && cur.BSSID != "" && !strings.EqualFold(prev.BSSID, cur.BSSID)
	if bssidChanged {
		return &WiFiRoamEvent{
			Seq:       seq,
			Timestamp: cur.Timestamp,
			Type:      "roam_bssid",
			Severity:  "ok",
			Detail:    fmt.Sprintf("发生 Mesh 漫游：%s → %s（%s Ch %d，信号 %d dBm）", prev.BSSID, cur.BSSID, cur.Band, cur.Channel, cur.RSSI),
		}, 0, false
	}

	if prev.Band != "" && cur.Band != "" && prev.Band != cur.Band {
		if cur.Band == "2.4GHz" {
			return &WiFiRoamEvent{
				Seq:       seq,
				Timestamp: cur.Timestamp,
				Type:      "band_drop_24g",
				Severity:  "warn",
				Detail:    fmt.Sprintf("从 %s Ch %d 回落至较慢的 2.4GHz Ch %d (%d dBm)", prev.Band, prev.Channel, cur.Channel, cur.RSSI),
			}, 0, false
		}
		return &WiFiRoamEvent{
			Seq:       seq,
			Timestamp: cur.Timestamp,
			Type:      "band_upgrade_5g",
			Severity:  "ok",
			Detail:    fmt.Sprintf("升频至 %s Ch %d (%dMHz，信号 %d dBm)", cur.Band, cur.Channel, cur.ChannelWidth, cur.RSSI),
		}, 0, false
	}

	if prev.Channel != 0 && cur.Channel != 0 && prev.Channel != cur.Channel {
		return &WiFiRoamEvent{
			Seq:       seq,
			Timestamp: cur.Timestamp,
			Type:      "channel_change",
			Severity:  "info",
			Detail:    fmt.Sprintf("AP 切换信道：Ch %d → Ch %d (%s)", prev.Channel, cur.Channel, cur.Band),
		}, 0, false
	}

	// Track sticky client warning when RSSI stays <= -75 dBm for >= 4 consecutive samples without roaming
	if cur.RSSI != 0 && cur.RSSI <= -75 {
		weakStreak++
		if weakStreak >= 4 {
			cur.StickyWarn = true
			if !stickyEmitted {
				return &WiFiRoamEvent{
					Seq:       seq,
					Timestamp: cur.Timestamp,
					Type:      "sticky_client",
					Severity:  "warn",
					Detail:    fmt.Sprintf("检测到「粘滞客户端」倾向：信号持续低于 -75 dBm（当前 %d dBm）仍未切换至更近节点", cur.RSSI),
				}, weakStreak, true
			}
		}
	} else {
		weakStreak = 0
		stickyEmitted = false
	}

	return nil, weakStreak, stickyEmitted
}
