import { defineConfig } from "mygo-cli";

export default defineConfig({
  name: "NetLens",
  identifier: "local.netlens",
  version: "1.1.0",
  copyright: "© 2026 NetLens",
  devUrl: "http://localhost:5173",
  devCommand: "bun run dev:web",
  buildCommand: "bun run build:all",
  frontendDist: "dist",
  bindings: "src/mygo.ts",
  out: "build",
  macos: {
    minimumSystemVersion: "14.0",
    infoPlist: {
      CFBundleDevelopmentRegion: "zh_CN",
      NSLocationWhenInUseUsageDescription:
        "NetLens 需要定位权限以读取附近 Wi-Fi 的完整 SSID 与 BSSID 信息，用于精准信道干扰分析。",
      NSLocalNetworkUsageDescription:
        "NetLens 需要访问本地网络以检测路由器网关延迟、DNS 响应与代理配置。",
      NSBluetoothAlwaysUsageDescription:
        "NetLens 仅在您使用隐藏设备排查的蓝牙扫描与信号追踪功能时，用于发现附近低功耗蓝牙 (BLE) 设备并读取信号强度 (RSSI)。",
    },
  },
});
