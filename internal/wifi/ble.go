package wifi

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// BLEDevice represents a nearby Bluetooth Low Energy peripheral discovered by CoreBluetooth.
type BLEDevice struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	RSSI            int      `json:"rssi"`
	Connectable     bool     `json:"connectable"`
	ServiceUUIDs    []string `json:"serviceUUIDs"`
	ManufacturerHex string   `json:"manufacturerHex"`
	ManufacturerID  int      `json:"manufacturerId"`
	SeenCount       int      `json:"seenCount"`
}

// BLEScanResult summarizes a CoreBluetooth LE scan via the native helper binary.
type BLEScanResult struct {
	BluetoothStatus string      `json:"bluetoothStatus"`
	BluetoothState  string      `json:"bluetoothState"`
	Devices         []BLEDevice `json:"devices"`
	Error           string      `json:"error,omitempty"`
}

type bleHelperPayload struct {
	BluetoothStatus string      `json:"bluetoothStatus"`
	BluetoothState  string      `json:"bluetoothState"`
	Devices         []BLEDevice `json:"devices"`
	Error           string      `json:"error"`
}

// ScanBLE runs the native CoreBluetooth helper to discover nearby BLE peripherals and RSSI values.
func ScanBLE(ctx context.Context, duration time.Duration, targetID string) (BLEScanResult, error) {
	if duration <= 0 {
		duration = 2500 * time.Millisecond
	}
	if duration < 800*time.Millisecond {
		duration = 800 * time.Millisecond
	}
	if duration > 10*time.Second {
		duration = 10 * time.Second
	}

	res := BLEScanResult{
		BluetoothStatus: "unknown",
		BluetoothState:  "unknown",
		Devices:         []BLEDevice{},
	}

	binPath, err := FindHelper()
	if err != nil {
		res.Error = err.Error()
		return res, err
	}

	scanCtx, cancel := context.WithTimeout(ctx, duration+6*time.Second)
	defer cancel()

	args := []string{
		"--ble",
		"--duration", strconv.FormatFloat(duration.Seconds(), 'f', 2, 64),
	}
	if trimmed := strings.TrimSpace(targetID); trimmed != "" {
		args = append(args, "--target", trimmed)
	}

	out, err := runHelperCmd(scanCtx, binPath, args...)
	if err != nil {
		lowerErr := strings.ToLower(err.Error())
		errMsg := fmt.Sprintf("执行蓝牙扫描器失败: %v", err)
		if strings.Contains(lowerErr, "abort") || strings.Contains(lowerErr, "signal 6") || strings.Contains(lowerErr, "134") {
			errMsg = "系统隐私权限拦截了蓝牙扫描（请通过打包后的 NetLens.app 运行并在「系统设置 → 隐私与安全性 → 蓝牙」中授权）"
		}
		res.Error = errMsg
		return res, fmt.Errorf("%s", errMsg)
	}

	var payload bleHelperPayload
	if uerr := json.Unmarshal(out, &payload); uerr != nil {
		errMsg := fmt.Sprintf("解析蓝牙扫描结果失败: %v", uerr)
		res.Error = errMsg
		return res, fmt.Errorf("%s", errMsg)
	}

	if payload.BluetoothStatus != "" {
		res.BluetoothStatus = payload.BluetoothStatus
	}
	if payload.BluetoothState != "" {
		res.BluetoothState = payload.BluetoothState
	}
	if payload.Devices != nil {
		for i := range payload.Devices {
			if payload.Devices[i].ServiceUUIDs == nil {
				payload.Devices[i].ServiceUUIDs = []string{}
			}
		}
		res.Devices = payload.Devices
	}
	if payload.Error != "" {
		res.Error = payload.Error
	}

	return res, nil
}
