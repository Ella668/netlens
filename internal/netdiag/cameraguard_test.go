package netdiag

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"netlens/internal/wifi"
)

func TestScoreCameraDevice(t *testing.T) {
	t.Run("trusted device always zero score", func(t *testing.T) {
		d := CameraSuspectDevice{
			IP:       "192.168.1.50",
			MAC:      "c0:56:e3:11:22:33",
			Category: "camera",
			Trusted:  true,
			OpenPorts: []OpenPortInfo{
				{Port: 554, Service: "RTSP", Banner: "RTSP/1.0 200 OK"},
			},
		}
		scoreCameraDevice(&d)
		if d.RiskLevel != "trusted" || d.RiskScore != 0 {
			t.Fatalf("expected trusted/0, got %s/%d", d.RiskLevel, d.RiskScore)
		}
	})

	t.Run("RTSP banner high risk", func(t *testing.T) {
		d := CameraSuspectDevice{
			IP: "192.168.1.51",
			OpenPorts: []OpenPortInfo{
				{Port: 554, Service: "RTSP", Banner: "RTSP/1.0 200 OK · Hikvision"},
			},
		}
		scoreCameraDevice(&d)
		if d.RiskLevel != "high" || d.RiskScore < 50 {
			t.Fatalf("expected high risk >= 50, got %s/%d (%v)", d.RiskLevel, d.RiskScore, d.Reasons)
		}
	})

	t.Run("ONVIF discovery high risk", func(t *testing.T) {
		d := CameraSuspectDevice{
			IP:       "192.168.1.52",
			Services: []string{"ONVIF"},
		}
		scoreCameraDevice(&d)
		if d.RiskLevel != "high" || d.RiskScore < 50 {
			t.Fatalf("expected high risk for ONVIF, got %s/%d", d.RiskLevel, d.RiskScore)
		}
	})

	t.Run("HTTP title camera keyword high risk", func(t *testing.T) {
		d := CameraSuspectDevice{
			IP:       "192.168.1.53",
			Category: "iot",
			OpenPorts: []OpenPortInfo{
				{Port: 80, Service: "HTTP", Title: "IP Camera Web UI", Banner: "GoAhead-Webs"},
			},
		}
		scoreCameraDevice(&d)
		if d.RiskLevel != "high" || d.RiskScore < 50 {
			t.Fatalf("expected high risk for HTTP camera title, got %s/%d", d.RiskLevel, d.RiskScore)
		}
	})

	t.Run("Xiongmai and Dahua ports with OUI", func(t *testing.T) {
		d := CameraSuspectDevice{
			IP:       "192.168.1.54",
			Vendor:   "Dahua 大华",
			Category: "camera",
			OpenPorts: []OpenPortInfo{
				{Port: 37777, Service: "Dahua"},
			},
		}
		scoreCameraDevice(&d)
		if d.RiskLevel != "high" || d.RiskScore < 75 {
			t.Fatalf("expected high risk >= 75, got %s/%d", d.RiskLevel, d.RiskScore)
		}
	})

	t.Run("IoT OUI with 6668 medium risk", func(t *testing.T) {
		d := CameraSuspectDevice{
			IP:       "192.168.1.55",
			Vendor:   "Tuya Smart 涂鸦智能",
			Category: "iot",
			OpenPorts: []OpenPortInfo{
				{Port: 6668, Service: "Tuya"},
			},
		}
		scoreCameraDevice(&d)
		if d.RiskLevel != "medium" || d.RiskScore < 20 || d.RiskScore >= 50 {
			t.Fatalf("expected medium risk, got %s/%d", d.RiskLevel, d.RiskScore)
		}
	})

	t.Run("normal device low risk", func(t *testing.T) {
		d := CameraSuspectDevice{
			IP:     "192.168.1.56",
			Vendor: "Apple",
		}
		scoreCameraDevice(&d)
		if d.RiskLevel != "low" || d.RiskScore != 0 {
			t.Fatalf("expected low/0, got %s/%d", d.RiskLevel, d.RiskScore)
		}
	})
}

func TestClassifySuspiciousAPs(t *testing.T) {
	t.Run("redacted returns empty slice", func(t *testing.T) {
		raw := wifi.RawScan{
			LocationRedacted: true,
			Networks: []wifi.NetworkAP{
				{SSID: "", BSSID: "c0:56:e3:00:00:01", RSSI: -45},
			},
		}
		got := classifySuspiciousAPs(raw)
		if got == nil || len(got) != 0 {
			t.Fatalf("expected non-nil empty slice when redacted, got %+v", got)
		}
	})

	t.Run("detects P2P ID, IPC prefix, hidden SSID, normal SSID", func(t *testing.T) {
		raw := wifi.RawScan{
			LocationRedacted: false,
			Interface:        wifi.InterfaceInfo{BSSID: "50:d4:f7:11:22:33"},
			Networks: []wifi.NetworkAP{
				{SSID: "HomeRouter_5G", BSSID: "50:d4:f7:11:22:33", RSSI: -40, Security: "WPA2 Personal"},
				{SSID: "IPC-123456", BSSID: "02:aa:bb:cc:dd:01", RSSI: -52, Security: "Open"},
				{SSID: "MV-884920-ABCDE", BSSID: "02:aa:bb:cc:dd:02", RSSI: -58, Security: "WPA2 Personal"},
				{SSID: "", BSSID: "18:fe:34:00:00:01", RSSI: -62, Security: "WPA2 Personal"},
			},
		}
		got := classifySuspiciousAPs(raw)
		if len(got) != 4 {
			t.Fatalf("expected 4 APs, got %d", len(got))
		}
		bySSID := map[string]SuspiciousAP{}
		for _, ap := range got {
			bySSID[ap.SSID] = ap
		}
		if bySSID["IPC-123456"].RiskLevel != "high" {
			t.Fatalf("expected IPC-123456 high risk, got %+v", bySSID["IPC-123456"])
		}
		if bySSID["MV-884920-ABCDE"].RiskLevel != "high" {
			t.Fatalf("expected P2P ID high risk, got %+v", bySSID["MV-884920-ABCDE"])
		}
		if bySSID[""].RiskLevel != "medium" {
			t.Fatalf("expected hidden SSID medium risk, got %+v", bySSID[""])
		}
		if bySSID["HomeRouter_5G"].RiskLevel != "low" || !bySSID["HomeRouter_5G"].IsCurrent {
			t.Fatalf("expected current HomeRouter_5G low risk & IsCurrent, got %+v", bySSID["HomeRouter_5G"])
		}
	})
}

func TestClassifyBLEDevices(t *testing.T) {
	devs := []wifi.BLEDevice{
		{ID: "UUID-1", Name: "AirPods", RSSI: -50, ManufacturerID: 0x004C},
		{ID: "UUID-2", Name: "", RSSI: -65, ManufacturerID: 0x07D0},
		{ID: "UUID-3", Name: "V380_Cam_Setup", RSSI: -52, ManufacturerID: 0x02E5},
	}
	got := classifyBLEDevices(devs)
	if len(got) != 3 {
		t.Fatalf("expected 3 BLE devices, got %d", len(got))
	}
	byID := map[string]SuspiciousBLE{}
	for _, d := range got {
		byID[d.ID] = d
	}
	if byID["UUID-1"].RiskLevel != "low" || byID["UUID-1"].Manufacturer != "Apple" {
		t.Fatalf("unexpected UUID-1: %+v", byID["UUID-1"])
	}
	if byID["UUID-2"].RiskLevel != "medium" || !strings.Contains(byID["UUID-2"].Manufacturer, "Tuya") {
		t.Fatalf("unexpected UUID-2: %+v", byID["UUID-2"])
	}
	if byID["UUID-3"].RiskLevel != "medium" {
		t.Fatalf("unexpected UUID-3: %+v", byID["UUID-3"])
	}
}

func TestProbeRTSPBanner(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 512)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Hikvision RTSP Server\r\nPublic: OPTIONS, DESCRIBE\r\n\r\n"))
	}()

	addr := ln.Addr().(*net.TCPAddr)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	banner := probeRTSPBanner(ctx, &net.Dialer{Timeout: 600 * time.Millisecond}, "127.0.0.1", addr.Port)
	if !strings.Contains(banner, "RTSP/1.0 200 OK") || !strings.Contains(banner, "Hikvision") {
		t.Fatalf("unexpected RTSP banner: %q", banner)
	}
}

func TestProbeHTTPBanner(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 512)
		_, _ = conn.Read(buf)
		resp := fmt.Sprintf("HTTP/1.0 200 OK\r\nServer: GoAhead-Webs\r\nWWW-Authenticate: Basic realm=\"IPCamera\"\r\n\r\n<html><head><title>  Network   Camera  </title></head><body>ok</body></html>")
		_, _ = conn.Write([]byte(resp))
	}()

	addr := ln.Addr().(*net.TCPAddr)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	banner, title := probeHTTPBanner(ctx, &net.Dialer{Timeout: 600 * time.Millisecond}, "127.0.0.1", addr.Port)
	if !strings.Contains(banner, "GoAhead-Webs") || !strings.Contains(banner, "IPCamera") {
		t.Fatalf("unexpected HTTP banner: %q", banner)
	}
	if title != "Network Camera" {
		t.Fatalf("expected title 'Network Camera', got %q", title)
	}
}

func TestEnumerateSubnetIPs(t *testing.T) {
	t.Run("/24 subnet", func(t *testing.T) {
		_, ipNet, _ := net.ParseCIDR("192.168.10.25/24")
		label, hosts := enumerateSubnetIPs(ipNet, "192.168.10.25", "192.168.10.1", 512)
		if label != "192.168.10.0/24" || len(hosts) != 254 {
			t.Fatalf("expected 192.168.10.0/24 with 254 hosts, got %s (%d)", label, len(hosts))
		}
	})

	t.Run("/30 subnet", func(t *testing.T) {
		_, ipNet, _ := net.ParseCIDR("10.0.0.2/30")
		label, hosts := enumerateSubnetIPs(ipNet, "10.0.0.2", "10.0.0.1", 512)
		if label != "10.0.0.0/30" || len(hosts) != 2 || hosts[0] != "10.0.0.1" || hosts[1] != "10.0.0.2" {
			t.Fatalf("unexpected /30 result: %s %v", label, hosts)
		}
	})

	t.Run("/16 subnet capped to /24 slices", func(t *testing.T) {
		_, ipNet, _ := net.ParseCIDR("172.16.5.42/16")
		label, hosts := enumerateSubnetIPs(ipNet, "172.16.5.42", "172.16.0.1", 512)
		if !strings.Contains(label, "172.16.0.0/16") || len(hosts) != 508 {
			t.Fatalf("expected capped 508 hosts across local/gw /24s, got %s (%d)", label, len(hosts))
		}
	})
}
