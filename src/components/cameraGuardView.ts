import type {
  CameraGuardProgress,
  CameraGuardReport,
  CameraSuspectDevice,
  PublicWiFiReport,
  SignalSample,
  SuspiciousAP,
  SuspiciousBLE,
} from "../mygo";
import { esc, fmtTime } from "./helpers";
import { UI_ICONS } from "./icons";

export type CameraGuardSubTab = "lan" | "wireless" | "publicwifi" | "tracker" | "checklist";

export interface DeviceOrigRisk {
  riskLevel: string;
  riskScore: number;
  reasons: string[];
}

export interface CameraGuardViewState {
  subTab: CameraGuardSubTab;
  scanning: boolean;
  progress: CameraGuardProgress;
  includeWifi: boolean;
  includeBle: boolean;
  report: CameraGuardReport | null;
  origRiskMap: Record<string, DeviceOrigRisk>;
  lanFilter: "all" | "unknown";
  apFilter: "suspicious" | "all";
  bleFilter: "suspicious" | "all";
  trustedMacs: string[];
  checkedItems: Record<string, boolean>;
  tracking: boolean;
  trackMode: "wifi" | "ble";
  trackTargetId: string;
  trackTargetName: string;
  trackSamples: SignalSample[];
  publicWifiRunning: boolean;
  publicWifiReport: PublicWiFiReport | null;
}

export interface CameraGuardHandlers {
  onSubTab: (sub: CameraGuardSubTab) => void;
  onToggleIncludeWifi: (val: boolean) => void;
  onToggleIncludeBle: (val: boolean) => void;
  onRunScan: () => void;
  onCopyMarkdown: () => void;
  onExportMarkdown: () => void;
  onSetLanFilter: (f: "all" | "unknown") => void;
  onSetApFilter: (f: "suspicious" | "all") => void;
  onSetBleFilter: (f: "suspicious" | "all") => void;
  onToggleTrustedMac: (mac: string) => void;
  onClearTrustedMacs: () => void;
  onToggleChecklist: (id: string) => void;
  onResetChecklist: () => void;
  onStartTrack: (mode: "wifi" | "ble", targetId: string, targetName: string) => void;
  onStopTrack: () => void;
  onSelectTrackTarget: (mode: "wifi" | "ble", targetId: string, targetName: string) => void;
  onOpenLocationSettings: () => void;
  onOpenBluetoothSettings: () => void;
  onOpenLocalNetworkSettings: () => void;
  onRunPublicWiFi: () => void;
}

export interface ChecklistItemDef {
  id: string;
  group: "optics" | "spots" | "response";
  title: string;
  detail: string;
}

export const CAMERA_CHECKLIST_ITEMS: ChecklistItemDef[] = [
  {
    id: "ir_lights_off",
    group: "optics",
    title: "拉上窗帘并完全关灯，用手机摄像头环视房间",
    detail: "部分手机主摄带有红外滤光片，可同时测试前置摄像头；若在暗处看到异常紫白色/红紫色光点，可能是夜视红外补光灯。",
  },
  {
    id: "flashlight_lens",
    group: "optics",
    title: "打开手机手电筒，斜角照射可疑孔洞与镜面",
    detail: "微型光学镜头在斜向强光下通常会出现明显的蓝紫色或彩色圆点反光，重点扫视面向床铺和浴室的方向。",
  },
  {
    id: "spot_smoke_ceiling",
    group: "spots",
    title: "检查正对床铺的天花板、烟雾报警器、空调出风口",
    detail: "留意报警器上是否有额外小孔、异常接线、不对称指示灯，或明显朝向床铺的伪装壳体。",
  },
  {
    id: "spot_charger_clock",
    group: "spots",
    title: "检查床头电子时钟、USB 充电头、排插与加湿器",
    detail: "伪装摄像头常寄生在需长期通电的小家电内部；若发现陌生长插电源或发热明显的塑料适配器应拔电/遮挡。",
  },
  {
    id: "spot_tv_router",
    group: "spots",
    title: "检查电视机下方/边框、机顶盒、路由器与电源指示灯",
    detail: "观察是否有非原装的独立小黑盒、外接供电线或可疑镜头孔。",
  },
  {
    id: "spot_bathroom_mirror",
    group: "spots",
    title: "检查浴室镜子（双面镜测试）、浴霸、挂钩与纸巾盒",
    detail: "用指尖轻触镜面：若指尖与镜中倒影之间没有玻璃厚度间隙（直接贴合），需警惕双面镜；同时检查面向淋浴区的挂钩/小孔。",
  },
  {
    id: "resp_evidence",
    group: "response",
    title: "若发现异常设备：先多角度拍照录像，保留网络扫描报告",
    detail: "不要直接拆毁或丢弃设备以免破坏指纹与现场证据，点击本页右上角「导出报告 (.md)」保留发现时间与设备 MAC/IP/端口记录。",
  },
  {
    id: "resp_cover_report",
    group: "response",
    title: "用不透明贴纸或毛巾遮挡可疑镜头，立即退房并报警/联系平台",
    detail: "Airbnb 等平台已全面禁止室内监控摄像头；确认存在偷拍风险后应立即撤离、联系警方并向住宿平台申诉留档。",
  },
];

function riskBadge(level: string): { cls: string; text: string } {
  switch (level) {
    case "high":
      return { cls: "danger", text: "高风险" };
    case "medium":
      return { cls: "warn", text: "中风险" };
    case "trusted":
      return { cls: "ok", text: "我的设备" };
    default:
      return { cls: "muted", text: "低风险" };
  }
}

function proximityLabel(rssi: number): { label: string; tone: string } {
  if (rssi >= -42) return { label: "极近距离 (约 1m 内，就在附近)", tone: "var(--danger)" };
  if (rssi >= -55) return { label: "较近 (约 1-3m，同房间内)", tone: "var(--warn)" };
  if (rssi >= -70) return { label: "中等距离 (约 3-8m)", tone: "var(--accent)" };
  return { label: "较远或隔墙 (< -70 dBm)", tone: "var(--text-secondary)" };
}

function renderTrackerChartSVG(samples: SignalSample[]): string {
  const width = 860;
  const height = 220;
  const padL = 48;
  const padR = 20;
  const padT = 26;
  const padB = 28;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const minRSSI = -100;
  const maxRSSI = -20;

  const valid = samples.filter((s) => s.found && s.rssi < 0);
  const peak = valid.reduce((m, s) => Math.max(m, s.rssi), -100);
  const maxSeq = Math.max(samples.length, 12);

  const xFor = (seq: number) => padL + ((seq - 1) / Math.max(1, maxSeq - 1)) * plotW;
  const yFor = (rssi: number) => {
    const clamped = Math.max(minRSSI, Math.min(maxRSSI, rssi));
    return padT + ((maxRSSI - clamped) / (maxRSSI - minRSSI)) * plotH;
  };

  const gridLevels = [-30, -50, -70, -90];
  const gridSVG = gridLevels
    .map((lvl) => {
      const y = yFor(lvl);
      return `
        <line x1="${padL}" y1="${y}" x2="${width - padR}" y2="${y}" stroke="var(--border)" stroke-dasharray="3 4"/>
        <text x="${padL - 8}" y="${y + 4}" text-anchor="end" fill="var(--text-muted)" font-size="10.5" font-family="var(--mono)">${lvl}</text>
      `;
    })
    .join("");

  const peakLine =
    valid.length > 0
      ? `<line x1="${padL}" y1="${yFor(peak)}" x2="${width - padR}" y2="${yFor(peak)}" stroke="var(--danger)" stroke-width="1" stroke-dasharray="4 4"/>`
      : "";

  const segments: string[] = [];
  let current: string[] = [];
  for (const s of samples) {
    if (s.found && s.rssi < 0) {
      current.push(`${xFor(s.seq).toFixed(1)},${yFor(s.rssi).toFixed(1)}`);
    } else if (current.length > 0) {
      if (current.length > 1) {
        segments.push(`<polyline fill="none" stroke="var(--accent)" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" points="${current.join(" ")}"/>`);
      }
      current = [];
    }
  }
  if (current.length > 1) {
    segments.push(`<polyline fill="none" stroke="var(--accent)" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" points="${current.join(" ")}"/>`);
  }

  const lastValid = valid[valid.length - 1];
  const lastDot = lastValid
    ? `<circle cx="${xFor(lastValid.seq).toFixed(1)}" cy="${yFor(lastValid.rssi).toFixed(1)}" r="4.5" fill="var(--accent)" stroke="var(--surface)" stroke-width="2"/>`
    : "";

  return `
    <svg viewBox="0 0 ${width} ${height}" style="width:100%;height:auto;display:block;">
      ${gridSVG}
      ${peakLine}
      ${segments.join("")}
      ${valid.map((s) => `<circle cx="${xFor(s.seq).toFixed(1)}" cy="${yFor(s.rssi).toFixed(1)}" r="2.2" fill="var(--accent)"/>`).join("")}
      ${lastDot}
      <text x="${padL}" y="${height - 8}" fill="var(--text-muted)" font-size="10.5">信号越高代表越靠近发射源（顶部 -20 dBm，底部 -100 dBm）</text>
    </svg>
  `;
}

function renderLANSubView(container: HTMLElement, state: CameraGuardViewState, h: CameraGuardHandlers): void {
  const rep = state.report;
  if (!rep) {
    container.innerHTML = `<div class="empty-state" style="padding:36px 12px;">点击右上角「开始全面排查」扫描局域网设备与摄像头流媒体端口</div>`;
    return;
  }

  const devices: CameraSuspectDevice[] =
    state.lanFilter === "unknown" ? rep.devices.filter((d) => !d.trusted) : rep.devices;

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">局域网陌生设备与视频流端口探测</h3>
          <p class="card-desc">通过物理网卡 (${esc(rep.interface)}) 直连探测子网 ${esc(rep.subnet)} 的活跃设备、ONVIF/SSDP 广播与 554/8554/34567/37777 等端口。</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <div class="segmented">
            <button class="seg-btn lan-filter ${state.lanFilter === "all" ? "active" : ""}" data-filter="all">全部 (${rep.devices.length})</button>
            <button class="seg-btn lan-filter ${state.lanFilter === "unknown" ? "active" : ""}" data-filter="unknown">仅看陌生 (${rep.unknownCount})</button>
          </div>
          ${
            state.trustedMacs.length > 0
              ? `<button class="btn btn-sm" id="btn-clear-trusted" title="清除已保存的可信设备 MAC">清空标记 (${state.trustedMacs.length})</button>`
              : ""
          }
        </div>
      </div>

      ${
        rep.deviceCount === 0
          ? `<div class="notice-banner warn">
              <div>未读取到局域网邻居设备，请在「系统设置 → 隐私与安全性 → 本地网络」允许 NetLens 访问本地网络。</div>
              <button class="btn btn-sm" id="btn-guard-local-net">打开本地网络设置</button>
            </div>`
          : ""
      }

      ${rep.arpConflicts
        .map(
          (c) => `
          <div class="advice-item ${esc(c.severity)}" style="margin-bottom:10px;">
            <div class="advice-desc" style="color:var(--text);"><strong>ARP 异常 (${esc(c.type)})</strong>: ${esc(c.detail)}</div>
          </div>
        `,
        )
        .join("")}

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>风险分级</th>
              <th>IP / 主机名</th>
              <th>MAC / 厂商识别</th>
              <th>开放端口与协议 Banner</th>
              <th>判定依据</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            ${
              devices.length === 0
                ? `<tr><td colspan="6" style="text-align:center;color:var(--text-muted);padding:24px;">当前筛选条件下无设备记录</td></tr>`
                : devices
                    .map((d) => {
                      const badge = riskBadge(d.riskLevel);
                      const isSelfOrGW = d.role === "本机 Mac" || d.role === "路由器网关";
                      const canToggle = Boolean(d.mac) && !isSelfOrGW;
                      return `
                        <tr>
                          <td>
                            <span class="badge ${badge.cls}">${esc(badge.text)}</span>
                            ${!d.trusted && d.riskScore > 0 ? `<div class="mono" style="font-size:11px;color:var(--text-muted);margin-top:3px;">${d.riskScore} 分</div>` : ""}
                          </td>
                          <td>
                            <div class="mono"><strong>${esc(d.ip)}</strong></div>
                            <div class="mono" style="font-size:11.5px;color:var(--text-secondary);">${esc(d.hostname || d.role)}</div>
                          </td>
                          <td>
                            <div class="mono">${esc(d.mac || "-")}</div>
                            <div style="font-size:12px;color:var(--text-secondary);">${esc(d.vendor)}${d.privateMac ? ` <span class="badge purple">随机 MAC</span>` : ""}</div>
                          </td>
                          <td>
                            ${
                              d.openPorts.length === 0 && d.services.length === 0
                                ? `<span style="color:var(--text-muted);font-size:12px;">未检出常见视频/Web端口</span>`
                                : `
                                  <div class="port-list">
                                    ${d.openPorts
                                      .map(
                                        (p) => `<span class="port-chip ${p.suspicious ? "video" : ""}" title="${esc(p.banner || p.title || p.service)}">${p.port} ${esc(p.service)}</span>`,
                                      )
                                      .join("")}
                                    ${d.services.map((s) => `<span class="port-chip video">${esc(s)}</span>`).join("")}
                                  </div>
                                  ${d.openPorts
                                    .filter((p) => p.title || p.banner)
                                    .slice(0, 2)
                                    .map(
                                      (p) => `<div class="mono" style="font-size:11px;color:var(--text-secondary);margin-top:3px;">:${p.port} → ${esc(p.title || p.banner)}</div>`,
                                    )
                                    .join("")}
                                `
                            }
                          </td>
                          <td style="font-size:12px;color:var(--text-secondary);max-width:240px;">
                            ${d.reasons.length > 0 ? esc(d.reasons.join("；")) : "-"}
                          </td>
                          <td>
                            ${
                              isSelfOrGW
                                ? `<span class="badge muted">${esc(d.role)}</span>`
                                : canToggle
                                  ? `<button class="btn btn-sm toggle-trust" data-mac="${esc(d.mac)}">${d.trusted ? "取消标记" : "设为我的设备"}</button>`
                                  : `<span style="color:var(--text-muted);font-size:11.5px;">无 MAC</span>`
                            }
                          </td>
                        </tr>
                      `;
                    })
                    .join("")
            }
          </tbody>
        </table>
      </div>
    </div>
  `;

  container.querySelectorAll<HTMLButtonElement>(".lan-filter").forEach((b) => {
    b.addEventListener("click", () => {
      const f = b.dataset.filter as "all" | "unknown" | undefined;
      if (f) h.onSetLanFilter(f);
    });
  });
  container.querySelectorAll<HTMLButtonElement>(".toggle-trust").forEach((b) => {
    b.addEventListener("click", () => {
      const mac = b.dataset.mac;
      if (mac) h.onToggleTrustedMac(mac);
    });
  });
  container.querySelector("#btn-clear-trusted")?.addEventListener("click", h.onClearTrustedMacs);
  container.querySelector("#btn-guard-local-net")?.addEventListener("click", h.onOpenLocalNetworkSettings);
}

function renderWirelessSubView(container: HTMLElement, state: CameraGuardViewState, h: CameraGuardHandlers): void {
  const rep = state.report;
  if (!rep) {
    container.innerHTML = `<div class="empty-state" style="padding:36px 12px;">点击右上角「开始全面排查」扫描附近 Wi-Fi 热点与 BLE 蓝牙广播</div>`;
    return;
  }

  const allAPs: SuspiciousAP[] = rep.wifiAps;
  const suspAPCount = allAPs.filter((a) => a.riskLevel === "high" || a.riskLevel === "medium").length;
  const shownAPs = state.apFilter === "suspicious" ? allAPs.filter((a) => a.riskLevel !== "low") : allAPs;

  const allBLEs: SuspiciousBLE[] = rep.bleDevices;
  const suspBLECount = allBLEs.filter((b) => b.riskLevel === "medium" || b.rssi >= -55).length;
  const shownBLEs =
    state.bleFilter === "suspicious" ? allBLEs.filter((b) => b.riskLevel === "medium" || b.rssi >= -55) : allBLEs;

  container.innerHTML = `
    <div class="card" style="margin-bottom:14px;">
      <div class="card-header">
        <div>
          <h3 class="card-title">附近可疑 Wi-Fi 热点排查 (CoreWLAN)</h3>
          <p class="card-desc">检测自建直连热点的隐藏 SSID、常见摄像头配网前缀（如 IPC-/V380/P2P 编码）与安防厂商 BSSID。<strong>注意：仅可测独立热点的信号强弱，连在房东路由器下的设备信号即为路由器信号。</strong></p>
        </div>
        <div class="segmented">
          <button class="seg-btn ap-filter ${state.apFilter === "suspicious" ? "active" : ""}" data-filter="suspicious">仅看可疑 (${suspAPCount})</button>
          <button class="seg-btn ap-filter ${state.apFilter === "all" ? "active" : ""}" data-filter="all">全部 (${allAPs.length})</button>
        </div>
      </div>

      ${
        !rep.wifiScanned
          ? `<div class="empty-state" style="padding:20px;">本次未启用 Wi-Fi 热点扫描（可在顶部勾选「同时扫描 Wi-Fi 热点」后重扫）。</div>`
          : rep.locationRedacted
            ? `<div class="notice-banner warn">
                <div>macOS 定位服务未授权，系统隐藏了周边热点的真实 SSID 与 BSSID，无法识别疑似摄像头热点。</div>
                <button class="btn btn-sm" id="btn-guard-loc">打开定位权限设置</button>
              </div>`
            : `
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>可疑度</th>
                    <th>SSID / BSSID</th>
                    <th>信道与加密</th>
                    <th class="num-col">信号 (RSSI)</th>
                    <th>厂商 / 依据</th>
                    <th>定位</th>
                  </tr>
                </thead>
                <tbody>
                  ${
                    shownAPs.length === 0
                      ? `<tr><td colspan="6" style="text-align:center;color:var(--text-muted);padding:20px;">${state.apFilter === "suspicious" ? "未发现明显匹配摄像头热词或隐藏 SSID 的热点（可切换「全部」查看周边路由器）" : "未扫描到周边 Wi-Fi 热点"}</td></tr>`
                      : shownAPs
                          .map((ap) => {
                            const b = riskBadge(ap.riskLevel);
                            const label = ap.ssid || "<隐藏 SSID>";
                            const targetId = ap.bssid || ap.ssid;
                            return `
                              <tr>
                                <td><span class="badge ${b.cls}">${esc(b.text)}</span>${ap.isCurrent ? ` <span class="badge accent">当前连接</span>` : ""}</td>
                                <td>
                                  <div><strong>${esc(label)}</strong></div>
                                  <div class="mono" style="font-size:11.5px;color:var(--text-muted);">${esc(ap.bssid || "-")}</div>
                                </td>
                                <td class="mono" style="font-size:12px;">${esc(ap.band)} Ch ${ap.channel} · ${esc(ap.security)}</td>
                                <td class="num-col mono"><strong>${ap.rssi} dBm</strong></td>
                                <td style="font-size:12px;color:var(--text-secondary);">
                                  <div>${esc(ap.vendor)}</div>
                                  ${ap.reasons.length > 0 ? `<div style="color:var(--text);">${esc(ap.reasons.join("；"))}</div>` : ""}
                                </td>
                                <td>
                                  ${
                                    targetId
                                      ? `<button class="btn btn-sm track-ap" data-id="${esc(targetId)}" data-name="${esc(label)}">追踪信号</button>`
                                      : "-"
                                  }
                                </td>
                              </tr>
                            `;
                          })
                          .join("")
                  }
                </tbody>
              </table>
            </div>
          `
      }
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">附近 BLE 低功耗蓝牙广播排查 (CoreBluetooth)</h3>
          <p class="card-desc">许多隐蔽摄像头或配网阶段 IoT 模组会持续发出 BLE 蓝牙广播。可通过「追踪信号」走动寻找 RSSI 峰值位置。</p>
        </div>
        <div class="segmented">
          <button class="seg-btn ble-filter ${state.bleFilter === "suspicious" ? "active" : ""}" data-filter="suspicious">可疑/近距 (${suspBLECount})</button>
          <button class="seg-btn ble-filter ${state.bleFilter === "all" ? "active" : ""}" data-filter="all">全部 (${allBLEs.length})</button>
        </div>
      </div>

      ${
        !rep.bleScanned
          ? `<div class="empty-state" style="padding:20px;">本次未启用 BLE 蓝牙扫描（可在顶部勾选「同时扫描 BLE 蓝牙」后重扫）。</div>`
          : rep.bleError
            ? `<div class="notice-banner warn">
                <div>${esc(rep.bleError)}</div>
                <button class="btn btn-sm" id="btn-guard-ble-perm">打开蓝牙权限设置</button>
              </div>`
            : `
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>状态</th>
                    <th>蓝牙名称 / 设备标识</th>
                    <th>厂商 ID</th>
                    <th class="num-col">信号 (RSSI)</th>
                    <th>依据</th>
                    <th>定位</th>
                  </tr>
                </thead>
                <tbody>
                  ${
                    shownBLEs.length === 0
                      ? `<tr><td colspan="6" style="text-align:center;color:var(--text-muted);padding:20px;">未发现符合条件的 BLE 蓝牙设备（可切换「全部」查看附近所有蓝牙广播）</td></tr>`
                      : shownBLEs
                          .map((dev) => {
                            const b = riskBadge(dev.riskLevel);
                            const name = dev.name || "<未广播名称>";
                            return `
                              <tr>
                                <td><span class="badge ${b.cls}">${esc(b.text)}</span></td>
                                <td>
                                  <div><strong>${esc(name)}</strong></div>
                                  <div class="mono" style="font-size:11px;color:var(--text-muted);">${esc(dev.id)}</div>
                                </td>
                                <td style="font-size:12px;">${esc(dev.manufacturer)}</td>
                                <td class="num-col mono"><strong>${dev.rssi} dBm</strong></td>
                                <td style="font-size:12px;color:var(--text-secondary);">${dev.reasons.length > 0 ? esc(dev.reasons.join("；")) : "-"}</td>
                                <td><button class="btn btn-sm track-ble" data-id="${esc(dev.id)}" data-name="${esc(name)}">追踪信号</button></td>
                              </tr>
                            `;
                          })
                          .join("")
                  }
                </tbody>
              </table>
            </div>
          `
      }
    </div>
  `;

  container.querySelectorAll<HTMLButtonElement>(".ap-filter").forEach((b) => {
    b.addEventListener("click", () => {
      const f = b.dataset.filter as "suspicious" | "all" | undefined;
      if (f) h.onSetApFilter(f);
    });
  });
  container.querySelectorAll<HTMLButtonElement>(".ble-filter").forEach((b) => {
    b.addEventListener("click", () => {
      const f = b.dataset.filter as "suspicious" | "all" | undefined;
      if (f) h.onSetBleFilter(f);
    });
  });
  container.querySelectorAll<HTMLButtonElement>(".track-ap").forEach((b) => {
    b.addEventListener("click", () => {
      const id = b.dataset.id || "";
      const name = b.dataset.name || id;
      if (id) h.onStartTrack("wifi", id, name);
    });
  });
  container.querySelectorAll<HTMLButtonElement>(".track-ble").forEach((b) => {
    b.addEventListener("click", () => {
      const id = b.dataset.id || "";
      const name = b.dataset.name || id;
      if (id) h.onStartTrack("ble", id, name);
    });
  });
  container.querySelector("#btn-guard-loc")?.addEventListener("click", h.onOpenLocationSettings);
  container.querySelector("#btn-guard-ble-perm")?.addEventListener("click", h.onOpenBluetoothSettings);
}

function renderTrackerSubView(container: HTMLElement, state: CameraGuardViewState, h: CameraGuardHandlers): void {
  const rep = state.report;
  const options: Array<{ mode: "wifi" | "ble"; id: string; name: string; label: string }> = [];
  if (rep) {
    for (const ap of rep.wifiAps) {
      const id = ap.bssid || ap.ssid;
      if (!id) continue;
      const name = ap.ssid || "<隐藏 SSID>";
      options.push({
        mode: "wifi",
        id,
        name,
        label: `[Wi-Fi] ${name} (${ap.bssid || "无BSSID"}, ${ap.rssi} dBm)`,
      });
    }
    for (const ble of rep.bleDevices) {
      const name = ble.name || "<未命名蓝牙>";
      options.push({
        mode: "ble",
        id: ble.id,
        name,
        label: `[BLE] ${name} (${ble.manufacturer}, ${ble.rssi} dBm)`,
      });
    }
  }

  const samples = state.trackSamples;
  const latest = samples[samples.length - 1];
  const validSamples = samples.filter((s) => s.found && s.rssi < 0);
  const peakRSSI = validSamples.reduce((m, s) => Math.max(m, s.rssi), -100);
  const curRSSI = latest && latest.found ? latest.rssi : null;
  const curPct = curRSSI !== null ? Math.max(4, Math.min(100, ((curRSSI + 100) / 80) * 100)) : 0;
  const prox = curRSSI !== null ? proximityLabel(curRSSI) : { label: latest?.note || "等待采样数据…", tone: "var(--text-muted)" };

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">实时 RSSI 信号强弱走动定位</h3>
          <p class="card-desc">端着笔记本缓慢靠近可疑角落（天花板/电视柜/床头插座），RSSI 数值越接近 0（如从 -75 升至 -40 dBm）表示越接近信号源。</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;">
          ${
            state.tracking
              ? `<button class="btn btn-sm" id="btn-stop-track">停止追踪</button>`
              : `<button class="btn btn-primary btn-sm" id="btn-start-track" ${!state.trackTargetId ? "disabled" : ""}>开始追踪信号</button>`
          }
        </div>
      </div>

      <div class="notice-banner warn" style="margin-bottom:14px;">
        <div>
          <strong>使用前提：</strong>Wi-Fi 追踪仅适用于<strong>自带独立热点的设备</strong>（或隐藏 SSID）；若摄像头已连接房东路由器，macOS CoreWLAN 测到的是路由器信号而非摄像头本身的位置。对于仅连接路由器的设备，可尝试查找其 <strong>BLE 蓝牙广播</strong> 进行近距离追踪。
        </div>
      </div>

      <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:14px;">
        <span style="font-size:12.5px;color:var(--text-secondary);">追踪目标：</span>
        <select class="select" id="sel-track-target" style="flex:1;min-width:280px;" ${state.tracking ? "disabled" : ""}>
          ${
            options.length === 0
              ? `<option value="">请先在上方点击「开始全面排查」以获取附近 Wi-Fi / BLE 目标</option>`
              : options
                  .map((o) => {
                    const val = `${o.mode}::${o.id}`;
                    const selected = state.trackMode === o.mode && state.trackTargetId === o.id ? "selected" : "";
                    return `<option value="${esc(val)}" data-name="${esc(o.name)}" ${selected}>${esc(o.label)}</option>`;
                  })
                  .join("")
          }
        </select>
      </div>

      <div class="grid-3" style="margin-bottom:14px;">
        <div class="kpi-card-nested rssi-hero">
          <div class="kpi-head"><span>当前实时信号 (${esc(state.trackTargetName || "未选择")})</span></div>
          <div class="rssi-value" style="color:${prox.tone};">${curRSSI !== null ? `${curRSSI} dBm` : "--"}</div>
          <div class="rssi-bar-track"><div class="rssi-bar-fill" style="width:${curPct.toFixed(1)}%;background:${prox.tone};"></div></div>
          <div class="subscore-meta">${esc(prox.label)}</div>
        </div>
        <div class="kpi-card-nested">
          <div class="kpi-head"><span>本次追踪历史峰值</span></div>
          <div class="rssi-value" style="color:${validSamples.length > 0 ? "var(--danger)" : "var(--text-muted)"};">${validSamples.length > 0 ? `${peakRSSI} dBm` : "--"}</div>
          <div class="subscore-meta">靠近最接近点时记录的最高信号</div>
        </div>
        <div class="kpi-card-nested">
          <div class="kpi-head"><span>采样轮次</span></div>
          <div class="rssi-value">${samples.length}</div>
          <div class="subscore-meta">${state.tracking ? "约每 2 秒自动刷新一次…" : "已就绪"}</div>
        </div>
      </div>

      <div class="chart-wrap">
        ${samples.length === 0 ? `<div class="empty-state" style="padding:36px 12px;">选择目标后点击「开始追踪信号」，走动观察实时信号变化曲线</div>` : renderTrackerChartSVG(samples)}
      </div>
    </div>
  `;

  const sel = container.querySelector<HTMLSelectElement>("#sel-track-target");
  sel?.addEventListener("change", () => {
    const raw = sel.value;
    if (!raw || !raw.includes("::")) return;
    const idx = raw.indexOf("::");
    const mode = raw.slice(0, idx) as "wifi" | "ble";
    const id = raw.slice(idx + 2);
    const opt = sel.selectedOptions[0];
    const name = opt?.dataset.name || id;
    h.onSelectTrackTarget(mode, id, name);
  });

  container.querySelector("#btn-start-track")?.addEventListener("click", () => {
    if (state.trackTargetId) {
      h.onStartTrack(state.trackMode, state.trackTargetId, state.trackTargetName);
    } else if (options.length > 0) {
      const first = options[0]!;
      h.onStartTrack(first.mode, first.id, first.name);
    }
  });
  container.querySelector("#btn-stop-track")?.addEventListener("click", h.onStopTrack);
}

function renderChecklistSubView(container: HTMLElement, state: CameraGuardViewState, h: CameraGuardHandlers): void {
  const total = CAMERA_CHECKLIST_ITEMS.length;
  const doneCount = CAMERA_CHECKLIST_ITEMS.filter((it) => state.checkedItems[it.id]).length;
  const pct = Math.round((doneCount / total) * 100);

  const groups: Array<{ key: ChecklistItemDef["group"]; title: string }> = [
    { key: "optics", title: "1. 光学与红外微光排查（需配合手机完成）" },
    { key: "spots", title: "2. 重点高危点位检查" },
    { key: "response", title: "3. 发现异常后的留证与处置流程" },
  ];

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">物理环境排查与留证清单（已完成 ${doneCount} / ${total} 项）</h3>
          <p class="card-desc">4G SIM 卡、本地 SD 卡存储或不连当前 Wi-Fi 的纯离线摄像头无法被网络扫描发现，务必完成以下物理检查。</p>
        </div>
        <button class="btn btn-sm" id="btn-reset-checklist">重置清单</button>
      </div>

      <div class="progress-track" style="margin-bottom:16px;">
        <div class="progress-fill" style="width:${pct}%;background:${doneCount === total ? "var(--ok)" : "var(--accent)"};"></div>
      </div>

      ${groups
        .map(
          (g) => `
          <div style="margin-bottom:16px;">
            <div style="font-size:12.5px;font-weight:600;color:var(--text-secondary);margin-bottom:8px;">${esc(g.title)}</div>
            <div class="check-group">
              ${CAMERA_CHECKLIST_ITEMS.filter((it) => it.group === g.key)
                .map((it) => {
                  const checked = Boolean(state.checkedItems[it.id]);
                  return `
                    <label class="check-item ${checked ? "done" : ""}">
                      <input type="checkbox" class="guard-check" data-id="${esc(it.id)}" ${checked ? "checked" : ""} />
                      <div>
                        <div style="font-size:13px;font-weight:600;color:var(--text);">${esc(it.title)}</div>
                        <div style="font-size:12px;color:var(--text-secondary);margin-top:2px;">${esc(it.detail)}</div>
                      </div>
                    </label>
                  `;
                })
                .join("")}
            </div>
          </div>
        `,
        )
        .join("")}
    </div>
  `;

  container.querySelectorAll<HTMLInputElement>(".guard-check").forEach((cb) => {
    cb.addEventListener("change", () => {
      const id = cb.dataset.id;
      if (id) h.onToggleChecklist(id);
    });
  });
  container.querySelector("#btn-reset-checklist")?.addEventListener("click", h.onResetChecklist);
}

function renderPublicWiFiSubView(container: HTMLElement, state: CameraGuardViewState, h: CameraGuardHandlers): void {
  const rep = state.publicWifiReport;
  const gradeBadge = (g: string) => (g === "safe" ? "ok" : g === "caution" || g === "warn" ? "warn" : "danger");

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">公共 Wi-Fi 安全与防火墙端口矩阵（物理直连探测）</h3>
          <p class="card-desc">在酒店、机场或咖啡馆连接陌生 Wi-Fi 时，检测无线加密强度、Captive Portal 门户劫持、TLS 中间人风险与常用端口出向放行情况。</p>
        </div>
        <button class="btn btn-primary btn-sm" id="btn-run-public-wifi" ${state.publicWifiRunning ? "disabled" : ""}>
          ${state.publicWifiRunning ? "检测中…" : rep ? "重新检测公共 Wi-Fi" : "检测当前公共 Wi-Fi"}
        </button>
      </div>

      ${
        !rep
          ? `<div class="empty-state" style="padding:26px 12px;">${state.publicWifiRunning ? "正在通过物理网卡直测门户认证、TLS 证书与 6 个常见出向端口…" : "点击右上角按钮评估当前 Wi-Fi 环境的安全性与端口放行策略"}</div>`
          : `
        <div class="notice-banner ${rep.overallGrade === "risk" ? "danger" : rep.overallGrade === "caution" ? "warn" : ""}" style="margin-bottom:14px;">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <span class="badge ${gradeBadge(rep.overallGrade)}">${rep.overallGrade === "safe" ? "环境安全" : rep.overallGrade === "caution" ? "需注意" : "存在风险"}</span>
            <strong>${esc(rep.summary)}</strong>
          </div>
          <span class="mono" style="font-size:11.5px;color:var(--text-muted);">${esc(fmtTime(rep.timestamp))}</span>
        </div>

        <div class="grid-3" style="margin-bottom:14px;">
          <div class="kpi-card-nested">
            <div class="kpi-head"><span>无线空口加密</span><span class="badge ${gradeBadge(rep.securityGrade)}">${rep.securityGrade === "safe" ? "安全" : rep.securityGrade === "warn" ? "提示" : "高风险"}</span></div>
            <div class="kpi-main"><span class="kpi-value" style="font-size:16px;">${esc(rep.security)}</span></div>
            <div class="subscore-meta">${esc(rep.ssid || "<受定位隐私隐藏>")} · ${esc(rep.interface)}</div>
          </div>
          <div class="kpi-card-nested">
            <div class="kpi-head"><span>门户认证 (Captive Portal)</span><span class="badge ${rep.captivePortal ? "warn" : "ok"}">${rep.captivePortal ? "需登录" : "已放行"}</span></div>
            <div class="kpi-main"><span class="kpi-value" style="font-size:16px;">${rep.captivePortal ? "检测到认证页" : "无门户拦截"}</span></div>
            <div class="subscore-meta">${esc(rep.portalDetail)}</div>
          </div>
          <div class="kpi-card-nested">
            <div class="kpi-head"><span>物理直连 TLS 校验</span><span class="badge ${rep.tlsIntercepted ? "danger" : "ok"}">${rep.tlsIntercepted ? "疑似拦截" : "证书可信"}</span></div>
            <div class="kpi-main"><span class="kpi-value" style="font-size:16px;">${rep.tlsIntercepted ? "存在中间人风险" : "TLS 完整"}</span></div>
            <div class="subscore-meta">${esc(rep.tlsDetail)}</div>
          </div>
        </div>

        <div class="table-wrap" style="margin-bottom:14px;">
          <table>
            <thead>
              <tr>
                <th>服务 / 协议</th>
                <th>端口</th>
                <th>探测目标</th>
                <th>放行状态</th>
                <th class="num-col">延迟</th>
                <th>说明</th>
              </tr>
            </thead>
            <tbody>
              ${rep.portMatrix
                .map(
                  (m) => `
                <tr>
                  <td><strong>${esc(m.name)}</strong></td>
                  <td class="mono">${esc(m.proto)}/${m.port}</td>
                  <td class="mono" style="color:var(--text-secondary);">${esc(m.target)}</td>
                  <td><span class="badge ${m.reachable ? "ok" : "warn"}">${m.reachable ? "放行" : "受限"}</span></td>
                  <td class="num-col">${m.latencyMs > 0 ? `${m.latencyMs.toFixed(1)} ms` : "-"}</td>
                  <td style="color:var(--text-secondary);">${esc(m.note)}</td>
                </tr>
              `,
                )
                .join("")}
            </tbody>
          </table>
        </div>

        <div class="advice-list">
          ${rep.recommendations
            .map(
              (r) => `
            <div class="advice-item">
              <div class="advice-desc" style="color:var(--text);">${esc(r)}</div>
            </div>
          `,
            )
            .join("")}
        </div>
      `
      }
    </div>
  `;

  container.querySelector("#btn-run-public-wifi")?.addEventListener("click", h.onRunPublicWiFi);
}

export function renderCameraGuardView(
  container: HTMLElement,
  state: CameraGuardViewState,
  h: CameraGuardHandlers,
): void {
  const rep = state.report;
  const wirelessSuspCount = rep
    ? rep.wifiAps.filter((a) => a.riskLevel === "high" || a.riskLevel === "medium").length +
      rep.bleDevices.filter((b) => b.riskLevel === "medium").length
    : 0;

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div style="display:flex;align-items:flex-start;gap:11px;">
          <div class="icon-tile ${rep && rep.highRiskCount > 0 ? "danger" : "accent"}">${UI_ICONS.eye}</div>
          <div>
            <h3 class="card-title">入住 / 环境隐藏设备安全排查</h3>
            <p class="card-desc">一键扫描同网段陌生设备、探测 554 (RTSP)/ONVIF 视频流与常见监控端口，并可选检测可疑 Wi-Fi 热点与 BLE 蓝牙广播。</p>
          </div>
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <button class="btn btn-primary btn-sm" id="btn-guard-scan" ${state.scanning ? "disabled" : ""}>
            ${state.scanning ? "全面排查中…" : rep ? "重新全面排查" : "开始全面排查"}
          </button>
          <button class="btn btn-sm" id="btn-guard-copy" ${rep ? "" : "disabled"}>${UI_ICONS.copy} 复制报告</button>
          <button class="btn btn-sm" id="btn-guard-export" ${rep ? "" : "disabled"}>${UI_ICONS.download} 导出 (.md)</button>
        </div>
      </div>

      <div style="display:flex;gap:16px;align-items:center;flex-wrap:wrap;margin-bottom:${state.scanning || rep ? "12px" : "0"};">
        <label style="display:inline-flex;align-items:center;gap:6px;font-size:12.5px;color:var(--text-secondary);cursor:pointer;">
          <input type="checkbox" id="chk-guard-wifi" ${state.includeWifi ? "checked" : ""} ${state.scanning ? "disabled" : ""} />
          <span>同时扫描 Wi-Fi 热点 (CoreWLAN)</span>
        </label>
        <label style="display:inline-flex;align-items:center;gap:6px;font-size:12.5px;color:var(--text-secondary);cursor:pointer;">
          <input type="checkbox" id="chk-guard-ble" ${state.includeBle ? "checked" : ""} ${state.scanning ? "disabled" : ""} />
          <span>同时扫描 BLE 蓝牙广播 (CoreBluetooth)</span>
        </label>
        ${rep ? `<span class="mono" style="margin-left:auto;font-size:11.5px;color:var(--text-muted);">排查于 ${esc(fmtTime(rep.timestamp))}</span>` : ""}
      </div>

      ${
        state.scanning
          ? `
          <div class="progress-bar-wrap" style="margin-bottom:0;">
            <div class="progress-head">
              <span id="guard-progress-text">${esc(state.progress.detail)}</span>
              <span class="mono" id="guard-progress-pct">${state.progress.percent}%</span>
            </div>
            <div class="progress-track">
              <div class="progress-fill" id="guard-progress-fill" style="width:${state.progress.percent}%"></div>
            </div>
          </div>
        `
          : ""
      }

      ${
        rep
          ? `
          <div class="grid-4" style="margin-top:8px;margin-bottom:12px;">
            <div class="kpi-card-nested">
              <div class="kpi-head"><span>局域网 / 陌生设备</span></div>
              <div class="kpi-main"><span class="kpi-value" style="font-size:22px;">${rep.deviceCount}</span><span class="kpi-unit">台 (陌生 ${rep.unknownCount})</span></div>
            </div>
            <div class="kpi-card-nested">
              <div class="kpi-head"><span>高风险设备</span></div>
              <div class="kpi-main"><span class="kpi-value" style="font-size:22px;color:var(--${rep.highRiskCount > 0 ? "danger" : "ok"});">${rep.highRiskCount}</span><span class="kpi-unit">台</span></div>
            </div>
            <div class="kpi-card-nested">
              <div class="kpi-head"><span>中风险 IoT</span></div>
              <div class="kpi-main"><span class="kpi-value" style="font-size:22px;color:var(--${rep.mediumRiskCount > 0 ? "warn" : "text"});">${rep.mediumRiskCount}</span><span class="kpi-unit">台</span></div>
            </div>
            <div class="kpi-card-nested">
              <div class="kpi-head"><span>无线可疑信号</span></div>
              <div class="kpi-main"><span class="kpi-value" style="font-size:22px;color:var(--${wirelessSuspCount > 0 ? "warn" : "ok"});">${wirelessSuspCount}</span><span class="kpi-unit">个</span></div>
            </div>
          </div>

          <div class="notice-banner ${rep.highRiskCount > 0 ? "danger" : rep.mediumRiskCount > 0 || rep.apIsolationHint ? "warn" : ""}" style="margin-bottom:8px;">
            <div><strong>${esc(rep.summary)}</strong></div>
          </div>

          ${
            rep.apIsolationHint
              ? `<div class="notice-banner warn" style="margin-bottom:8px;">
                  <div><strong>疑似开启了路由器 AP 隔离（Client Isolation）：</strong>仅发现本机与网关等极少设备，局域网设备之间互相不可见。请重点结合「热点与蓝牙」及「物理排查清单」进行检查。</div>
                </div>`
              : ""
          }
        `
          : ""
      }

      <div style="font-size:12px;color:var(--text-muted);line-height:1.55;">
        技术边界说明：无路由器后台权限时本机无法统计其他设备的上传流量（如“每天上传 15GB”）；使用 4G SIM 卡、纯本地 SD 卡或纯 P2P 云转发的设备不会开放 554 端口；智能电视、NAS 与合法门口监控也可能开放 554/80 端口，请结合物理排查确认。
      </div>
    </div>

    <div style="display:flex;align-items:center;justify-content:space-between;margin:14px 0 12px;flex-wrap:wrap;gap:10px;">
      <div class="segmented" id="guard-subtabs">
        <button class="seg-btn ${state.subTab === "lan" ? "active" : ""}" data-sub="lan">局域网与端口</button>
        <button class="seg-btn ${state.subTab === "wireless" ? "active" : ""}" data-sub="wireless">热点与蓝牙</button>
        <button class="seg-btn ${state.subTab === "publicwifi" ? "active" : ""}" data-sub="publicwifi">公共 Wi-Fi 安全</button>
        <button class="seg-btn ${state.subTab === "tracker" ? "active" : ""}" data-sub="tracker">信号强度追踪</button>
        <button class="seg-btn ${state.subTab === "checklist" ? "active" : ""}" data-sub="checklist">物理排查清单</button>
      </div>
      ${state.tracking ? `<span class="badge accent">正在实时追踪: ${esc(state.trackTargetName)}</span>` : ""}
    </div>

    <div id="guard-sub-mount"></div>
  `;

  container.querySelector("#btn-guard-scan")?.addEventListener("click", h.onRunScan);
  container.querySelector("#btn-guard-copy")?.addEventListener("click", h.onCopyMarkdown);
  container.querySelector("#btn-guard-export")?.addEventListener("click", h.onExportMarkdown);

  const wifiCb = container.querySelector<HTMLInputElement>("#chk-guard-wifi");
  wifiCb?.addEventListener("change", () => h.onToggleIncludeWifi(wifiCb.checked));
  const bleCb = container.querySelector<HTMLInputElement>("#chk-guard-ble");
  bleCb?.addEventListener("change", () => h.onToggleIncludeBle(bleCb.checked));

  container.querySelectorAll<HTMLButtonElement>("#guard-subtabs .seg-btn").forEach((b) => {
    b.addEventListener("click", () => {
      const sub = b.dataset.sub as CameraGuardSubTab | undefined;
      if (sub) h.onSubTab(sub);
    });
  });

  const mount = container.querySelector<HTMLElement>("#guard-sub-mount");
  if (!mount) return;
  switch (state.subTab) {
    case "lan":
      renderLANSubView(mount, state, h);
      break;
    case "wireless":
      renderWirelessSubView(mount, state, h);
      break;
    case "publicwifi":
      renderPublicWiFiSubView(mount, state, h);
      break;
    case "tracker":
      renderTrackerSubView(mount, state, h);
      break;
    case "checklist":
      renderChecklistSubView(mount, state, h);
      break;
  }
}
