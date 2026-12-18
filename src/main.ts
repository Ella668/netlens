import { Channel, isCallError } from "mygo-runtime";
import {
  NetLensService,
  events,
  type AnalyzeOptions,
  type CameraGuardProgress,
  type DiagProgress,
  type FullReport,
  type JitterSample,
  type ProxyPortSpec,
  type SignalSample,
  type SpeedResult,
  type VPSBenchProgress,
  type VPSNodeSpec,
  type WiFiReport,
} from "./mygo";
import { esc, fmtTime } from "./components/helpers";
import { NAV_ICONS, UI_ICONS } from "./components/icons";
import { renderOverview } from "./components/overview";
import { renderWiFiView, type WiFiViewState } from "./components/wifiView";
import { renderProxyView } from "./components/proxyView";
import { renderSpeedView, type SpeedViewState } from "./components/speedView";
import { renderPrivacyView, runBrowserWebRTCProbe, type PrivacyViewState } from "./components/privacyView";
import { renderLabView, type LabViewState } from "./components/labView";
import { renderToolboxView } from "./components/toolboxView";
import {
  CAMERA_CHECKLIST_ITEMS,
  renderCameraGuardView,
  type CameraGuardViewState,
  type DeviceOrigRisk,
} from "./components/cameraGuardView";

type TabID = "overview" | "wifi" | "proxy" | "privacy" | "speed" | "lab" | "guard" | "toolbox";

interface AppState {
  tab: TabID;
  sidebarCollapsed: boolean;
  diagnosing: boolean;
  progress: DiagProgress;
  report: FullReport | null;
  standaloneWiFi: WiFiReport | null;
  history: FullReport[];
  wifiState: WiFiViewState;
  speedState: SpeedViewState;
  privacyState: PrivacyViewState;
  labState: LabViewState;
  guardState: CameraGuardViewState;
}

const VPS_NODES_STORAGE_KEY = "netlens.vpsNodes.v1";
const TRUSTED_MACS_STORAGE_KEY = "netlens.trustedMacs.v1";
const CAMERA_CHECKLIST_STORAGE_KEY = "netlens.cameraChecklist.v1";

function loadTrustedMacs(): string[] {
  try {
    const raw = localStorage.getItem(TRUSTED_MACS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as string[];
    if (Array.isArray(parsed)) return parsed.filter((x) => typeof x === "string" && x.length > 0);
  } catch {
    // ignore storage parse failure
  }
  return [];
}

function saveTrustedMacs(macs: string[]): void {
  try {
    localStorage.setItem(TRUSTED_MACS_STORAGE_KEY, JSON.stringify(macs));
  } catch {
    // ignore quota error
  }
}

function loadCheckedItems(): Record<string, boolean> {
  try {
    const raw = localStorage.getItem(CAMERA_CHECKLIST_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as Record<string, boolean>;
    if (parsed && typeof parsed === "object") return parsed;
  } catch {
    // ignore storage parse failure
  }
  return {};
}

function saveCheckedItems(checked: Record<string, boolean>): void {
  try {
    localStorage.setItem(CAMERA_CHECKLIST_STORAGE_KEY, JSON.stringify(checked));
  } catch {
    // ignore quota error
  }
}

function loadSavedVPSNodes(): VPSNodeSpec[] {
  try {
    const raw = localStorage.getItem(VPS_NODES_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as VPSNodeSpec[];
    if (Array.isArray(parsed)) {
      return parsed.map((n) => ({ ...n, password: "" }));
    }
  } catch {
    // ignore storage parse failure
  }
  return [];
}

function saveVPSNodes(nodes: VPSNodeSpec[]): void {
  try {
    const sanitized = nodes.map(({ password: _p, ...rest }) => rest);
    localStorage.setItem(VPS_NODES_STORAGE_KEY, JSON.stringify(sanitized));
  } catch {
    // ignore quota error
  }
}

const state: AppState = {
  tab: "overview",
  sidebarCollapsed: false,
  diagnosing: false,
  progress: { step: "", percent: 0, detail: "" },
  report: null,
  standaloneWiFi: null,
  history: [],
  wifiState: {
    selectedBand: "5GHz",
    options: { targetWidth5G: 0, includeDFS: false, meshRepeaterMode: false },
  },
  speedState: {
    subTab: "nq",
    runningDefault: false,
    runningBypass: false,
    defaultResult: null,
    bypassResult: null,
    vpsNodes: loadSavedVPSNodes(),
    vpsKeyPath: "",
    vpsOptions: {
      bypassProxy: true,
      pingCount: 60,
      tcpProbes: 16,
      streamDurationSec: 12,
      includeMultiStream: true,
      includeUpload: true,
      skipBandwidth: false,
    },
    vpsRunning: false,
    vpsProgress: { step: "", percent: 0, detail: "" },
    vpsReport: null,
  },
  privacyState: {
    running: false,
    report: null,
    webrtc: null,
  },
  labState: {
    subTab: "monitor",
    monitorRunning: false,
    monitorDuration: 30,
    samples: [],
    mtrRunning: false,
    mtrTarget: "223.5.5.5",
    mtrBypass: true,
    mtrReport: null,
    mtuRunning: false,
    mtuTarget: "223.5.5.5",
    mtuReport: null,
    lanRunning: false,
    lanReport: null,
    portsDiscovering: false,
    portsBenching: false,
    portTargetURL: "https://www.gstatic.com/generate_204",
    discoveredPorts: [],
    customPorts: [],
    portBenchReport: null,
  },
  guardState: {
    subTab: "lan",
    scanning: false,
    progress: { step: "", percent: 0, detail: "" },
    includeWifi: true,
    includeBle: false,
    report: null,
    origRiskMap: {},
    lanFilter: "all",
    apFilter: "suspicious",
    bleFilter: "suspicious",
    trustedMacs: loadTrustedMacs(),
    checkedItems: loadCheckedItems(),
    tracking: false,
    trackMode: "wifi",
    trackTargetId: "",
    trackTargetName: "",
    trackSamples: [],
  },
};

let activeMonitorChannel: Channel<JitterSample> | null = null;
let activeTrackChannel: Channel<SignalSample> | null = null;

const NAV_ITEMS: Array<{ id: TabID; label: string; sub: string; group: "core" | "tools"; icon: string }> = [
  {
    id: "overview",
    label: "诊断总览",
    sub: "全局健康评分、双路径拓扑与瓶颈定位",
    group: "core",
    icon: NAV_ICONS.overview,
  },
  {
    id: "wifi",
    label: "Wi-Fi 信道优化",
    sub: "CoreWLAN 周边频谱扫描与最佳信道建议",
    group: "core",
    icon: NAV_ICONS.wifi,
  },
  {
    id: "proxy",
    label: "代理与路由分析",
    sub: "TUN/系统代理识别、直连对比与 DNS 测速",
    group: "core",
    icon: NAV_ICONS.proxy,
  },
  {
    id: "privacy",
    label: "隐私与泄漏检测",
    sub: "DNS 泄漏、WebRTC / UDP STUN 与 IPv6 旁路检测",
    group: "core",
    icon: NAV_ICONS.privacy,
  },
  {
    id: "speed",
    label: "带宽与缓冲膨胀",
    sub: "Apple networkQuality 响应性、物理旁路测速与多 VPS 直连对比",
    group: "tools",
    icon: NAV_ICONS.speed,
  },
  {
    id: "lab",
    label: "深度链路实验室",
    sub: "抖动波形、MTR 追踪、Path MTU、局域网 ARP 与多端口测速",
    group: "tools",
    icon: NAV_ICONS.lab,
  },
  {
    id: "guard",
    label: "隐藏设备排查",
    sub: "Airbnb/入住安全检测：局域网端口、可疑热点、BLE 广播与信号定位",
    group: "tools",
    icon: NAV_ICONS.guard,
  },
  {
    id: "toolbox",
    label: "工具与优化对比",
    sub: "安全清理、优化前后快照对比与报告导出",
    group: "tools",
    icon: NAV_ICONS.toolbox,
  },
];

let toastTimer: number | undefined;
function showToast(msg: string): void {
  let el = document.querySelector<HTMLElement>(".toast");
  if (!el) {
    el = document.createElement("div");
    el.className = "toast";
    document.body.appendChild(el);
  }
  el.textContent = msg;
  el.classList.add("show");
  if (toastTimer !== undefined) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => el?.classList.remove("show"), 3200);
}

function errMsg(err: unknown): string {
  if (isCallError(err)) return err.message;
  if (err instanceof Error) return err.message;
  return String(err);
}

async function runFullDiagnosis(): Promise<void> {
  if (state.diagnosing) return;
  state.diagnosing = true;
  state.progress = { step: "start", percent: 4, detail: "准备开始全面网络诊断…" };
  render();

  const ch = new Channel<DiagProgress>((p) => {
    state.progress = p;
    updateProgressUI();
  });

  try {
    const rep = await NetLensService.runFullDiagnosis(
      {
        targetWidth5G: state.wifiState.options.targetWidth5G,
        includeDFS: state.wifiState.options.includeDFS,
        meshRepeaterMode: state.wifiState.options.meshRepeaterMode,
      },
      ch,
    );
    state.report = rep;
    state.standaloneWiFi = rep.wifi;
    state.history = [rep, ...state.history.map((h) => ({ ...h, markdown: "" }))].slice(0, 5);
    if (rep.wifi.interface.connected && (rep.wifi.interface.band === "2.4GHz" || rep.wifi.interface.band === "5GHz" || rep.wifi.interface.band === "6GHz")) {
      state.wifiState.selectedBand = rep.wifi.interface.band;
    }
  } catch (err) {
    showToast("诊断失败: " + errMsg(err));
  } finally {
    state.diagnosing = false;
    render();
  }
}

async function rescanWiFi(): Promise<void> {
  try {
    showToast("正在扫描周边 Wi-Fi…");
    const wifiRep = await NetLensService.scanWiFi(state.wifiState.options);
    state.standaloneWiFi = wifiRep;
    if (state.report) {
      state.report = { ...state.report, wifi: wifiRep };
    }
    render();
    showToast("Wi-Fi 扫描完成");
  } catch (err) {
    showToast("Wi-Fi 扫描失败: " + errMsg(err));
  }
}

async function reanalyzeWiFi(opts: AnalyzeOptions): Promise<void> {
  state.wifiState.options = opts;
  try {
    const wifiRep = await NetLensService.reanalyzeWiFi(opts);
    state.standaloneWiFi = wifiRep;
    if (state.report) {
      state.report = { ...state.report, wifi: wifiRep };
    }
    render();
  } catch {
    render();
  }
}

async function rebenchDNS(): Promise<void> {
  try {
    showToast("正在通过物理接口重测 DNS…");
    const results = await NetLensService.runDNSBenchmark();
    if (state.report) {
      state.report.diag.dnsBenchmarks = results;
    }
    render();
    showToast("DNS 测速已更新");
  } catch (err) {
    showToast("DNS 测速失败: " + errMsg(err));
  }
}

async function runSpeed(bypassProxy: boolean): Promise<void> {
  if (bypassProxy) {
    if (state.speedState.runningBypass) return;
    state.speedState.runningBypass = true;
  } else {
    if (state.speedState.runningDefault) return;
    state.speedState.runningDefault = true;
  }
  render();

  try {
    const res: SpeedResult = await NetLensService.runSpeedTest(bypassProxy);
    if (bypassProxy) state.speedState.bypassResult = res;
    else state.speedState.defaultResult = res;
  } catch (err) {
    const errRes: SpeedResult = {
      timestamp: new Date().toISOString(),
      mode: bypassProxy ? "physical_bypass" : "default",
      interfaceName: "",
      downloadMbps: 0,
      uploadMbps: 0,
      responsivenessRpm: 0,
      baseRttMs: 0,
      bufferbloatGrade: "失败",
      note: "",
      usedFallback: false,
      error: errMsg(err),
    };
    if (bypassProxy) state.speedState.bypassResult = errRes;
    else state.speedState.defaultResult = errRes;
  } finally {
    if (bypassProxy) state.speedState.runningBypass = false;
    else state.speedState.runningDefault = false;
    render();
  }
}

function updateVPSProgressUI(): void {
  const bar = document.querySelector<HTMLElement>("#vps-progress-fill");
  const txt = document.querySelector<HTMLElement>("#vps-progress-text");
  const pct = document.querySelector<HTMLElement>("#vps-progress-pct");
  if (bar) bar.style.width = `${state.speedState.vpsProgress.percent}%`;
  if (txt) txt.textContent = state.speedState.vpsProgress.detail;
  if (pct) pct.textContent = `${state.speedState.vpsProgress.percent}%`;
}

async function runVPSBenchmark(): Promise<void> {
  if (state.speedState.vpsRunning || state.speedState.vpsNodes.length === 0) return;

  if (!state.speedState.vpsOptions.skipBandwidth) {
    const missingPwd = state.speedState.vpsNodes.find((n) => n.authType === "password" && !n.password);
    if (missingPwd) {
      showToast(`节点「${missingPwd.name}」为密码登录模式，请先填写 SSH 密码（或勾选「仅 Ping+TCP」）`);
      return;
    }
  }

  state.speedState.vpsRunning = true;
  state.speedState.vpsProgress = { step: "start", percent: 2, detail: "准备开始多 VPS 直连对比测速…" };
  render();

  const ch = new Channel<VPSBenchProgress>((p) => {
    state.speedState.vpsProgress = p;
    updateVPSProgressUI();
  });

  try {
    const nodes = state.speedState.vpsNodes.map((n) => ({
      ...n,
      identityFile: n.authType === "password" ? "" : n.identityFile || state.speedState.vpsKeyPath,
    }));
    state.speedState.vpsReport = await NetLensService.runVPSBenchmark(
      {
        nodes,
        ...state.speedState.vpsOptions,
      },
      ch,
    );
  } catch (err) {
    showToast("VPS 测速失败: " + errMsg(err));
  } finally {
    state.speedState.vpsRunning = false;
    render();
  }
}

async function copyVPSMarkdown(): Promise<void> {
  const md = state.speedState.vpsReport?.markdown;
  if (!md) return;
  try {
    await navigator.clipboard.writeText(md);
    showToast("已复制 VPS 对比报告到剪贴板");
  } catch {
    showToast("复制失败，请使用「导出 .md 文件」");
  }
}

async function exportVPSMarkdown(): Promise<void> {
  const md = state.speedState.vpsReport?.markdown ?? "";
  if (!md) return;
  try {
    const savedPath = await NetLensService.exportReport(md);
    if (savedPath) showToast("已导出报告至: " + savedPath);
  } catch (err) {
    showToast("导出失败: " + errMsg(err));
  }
}

async function runLeakCheck(): Promise<void> {
  if (state.privacyState.running) return;
  state.privacyState.running = true;
  render();

  try {
    const [leakReport, webrtc] = await Promise.all([
      NetLensService.runLeakTest(),
      runBrowserWebRTCProbe(3200),
    ]);
    state.privacyState.report = leakReport;
    state.privacyState.webrtc = webrtc;
  } catch (err) {
    showToast("泄漏检测失败: " + errMsg(err));
  } finally {
    state.privacyState.running = false;
    render();
  }
}

async function startJitterMonitor(durationSec: number): Promise<void> {
  if (state.labState.monitorRunning) return;
  state.labState.monitorRunning = true;
  state.labState.monitorDuration = durationSec;
  state.labState.samples = [];
  render();

  const ch = new Channel<JitterSample>((sample) => {
    state.labState.samples = [...state.labState.samples, sample];
    if (state.tab === "lab" && state.labState.subTab === "monitor") {
      render();
    }
  });
  activeMonitorChannel = ch;

  try {
    await NetLensService.startJitterMonitor(durationSec, ch);
  } catch (err) {
    if (!errMsg(err).toLowerCase().includes("cancel")) {
      showToast("连续监控结束: " + errMsg(err));
    }
  } finally {
    activeMonitorChannel = null;
    state.labState.monitorRunning = false;
    render();
  }
}

function stopJitterMonitor(): void {
  if (activeMonitorChannel) {
    activeMonitorChannel.close();
    activeMonitorChannel = null;
  }
  state.labState.monitorRunning = false;
  render();
}

async function runMTR(target: string, bypass: boolean): Promise<void> {
  if (state.labState.mtrRunning) return;
  state.labState.mtrRunning = true;
  state.labState.mtrTarget = target;
  state.labState.mtrBypass = bypass;
  render();
  try {
    state.labState.mtrReport = await NetLensService.runMTRTrace(target, bypass);
  } catch (err) {
    showToast("MTR 追踪失败: " + errMsg(err));
  } finally {
    state.labState.mtrRunning = false;
    render();
  }
}

async function runMTU(target: string): Promise<void> {
  if (state.labState.mtuRunning) return;
  state.labState.mtuRunning = true;
  state.labState.mtuTarget = target;
  render();
  try {
    state.labState.mtuReport = await NetLensService.runMTUTest(target);
  } catch (err) {
    showToast("MTU 探测失败: " + errMsg(err));
  } finally {
    state.labState.mtuRunning = false;
    render();
  }
}

async function scanLAN(): Promise<void> {
  if (state.labState.lanRunning) return;
  state.labState.lanRunning = true;
  render();
  try {
    state.labState.lanReport = await NetLensService.scanLAN();
  } catch (err) {
    showToast("局域网扫描失败: " + errMsg(err));
  } finally {
    state.labState.lanRunning = false;
    render();
  }
}

async function discoverPorts(): Promise<void> {
  if (state.labState.portsDiscovering) return;
  state.labState.portsDiscovering = true;
  render();
  try {
    state.labState.discoveredPorts = await NetLensService.discoverProxyPorts();
  } catch (err) {
    showToast("端口扫描失败: " + errMsg(err));
  } finally {
    state.labState.portsDiscovering = false;
    render();
  }
}

async function benchPorts(targetURL: string): Promise<void> {
  if (state.labState.portsBenching) return;
  state.labState.portsBenching = true;
  state.labState.portTargetURL = targetURL;
  render();
  try {
    if (state.labState.discoveredPorts.length === 0) {
      state.labState.discoveredPorts = await NetLensService.discoverProxyPorts();
    }
    const specs: ProxyPortSpec[] = [
      { label: "物理宽带直连 (绕过代理)", url: "direct" },
      { label: "系统默认 / TUN 路径", url: "system" },
      ...state.labState.discoveredPorts.map((p) => ({
        label: `${p.process} (${p.scheme}://${p.address})`,
        url: `${p.scheme}://${p.address}`,
      })),
      ...state.labState.customPorts,
    ];
    state.labState.portBenchReport = await NetLensService.benchmarkProxyPorts(targetURL, specs);
  } catch (err) {
    showToast("并发测速失败: " + errMsg(err));
  } finally {
    state.labState.portsBenching = false;
    render();
  }
}

async function handleAction(actionId: string, param: string): Promise<void> {
  if (!actionId) return;
  try {
    const res = await NetLensService.executeAction(actionId, param);
    showToast(res.message);
    if (actionId === "disable_dead_proxy" && res.ok) {
      void runFullDiagnosis();
    }
  } catch (err) {
    showToast("操作失败: " + errMsg(err));
  }
}

async function copyMarkdown(): Promise<void> {
  const md = state.report?.markdown;
  if (!md) return;
  try {
    await navigator.clipboard.writeText(md);
    showToast("已复制 Markdown 诊断报告到剪贴板");
  } catch {
    showToast("复制失败，请使用「导出 .md 文件」");
  }
}

async function exportMarkdown(): Promise<void> {
  const md = state.report?.markdown ?? "";
  if (!md) return;
  try {
    const savedPath = await NetLensService.exportReport(md);
    if (savedPath) {
      showToast("已导出报告至: " + savedPath);
    }
  } catch (err) {
    showToast("导出失败: " + errMsg(err));
  }
}

function updateGuardProgressUI(): void {
  const bar = document.querySelector<HTMLElement>("#guard-progress-fill");
  const txt = document.querySelector<HTMLElement>("#guard-progress-text");
  const pct = document.querySelector<HTMLElement>("#guard-progress-pct");
  if (bar) bar.style.width = `${state.guardState.progress.percent}%`;
  if (txt) txt.textContent = state.guardState.progress.detail;
  if (pct) pct.textContent = `${state.guardState.progress.percent}%`;
}

function recomputeGuardTrustState(): void {
  const rep = state.guardState.report;
  if (!rep) return;

  const trustedSet = new Set(state.guardState.trustedMacs.map((m) => m.toLowerCase()));
  let unknownCount = 0;
  let highRiskCount = 0;
  let mediumRiskCount = 0;

  const nextDevices = rep.devices.map((d) => {
    const isSelfOrGW = d.role === "本机 Mac" || d.role === "路由器网关";
    const normMac = d.mac.toLowerCase();
    const trusted = isSelfOrGW || (normMac !== "" && trustedSet.has(normMac));
    if (trusted) {
      return {
        ...d,
        trusted: true,
        riskLevel: "trusted",
        riskScore: 0,
        reasons: isSelfOrGW ? d.reasons : ["已标记为可信设备"],
      };
    }

    const orig = state.guardState.origRiskMap[normMac || d.ip];
    const restored = orig
      ? {
          ...d,
          trusted: false,
          riskLevel: orig.riskLevel,
          riskScore: orig.riskScore,
          reasons: orig.reasons,
        }
      : {
          ...d,
          trusted: false,
          riskLevel: "low",
          riskScore: 0,
          reasons: ["已取消可信标记，建议重新排查以重新评分"],
        };
    unknownCount++;
    if (restored.riskLevel === "high") highRiskCount++;
    else if (restored.riskLevel === "medium") mediumRiskCount++;
    return restored;
  });

  state.guardState.report = {
    ...rep,
    devices: nextDevices,
    unknownCount,
    highRiskCount,
    mediumRiskCount,
  };
}

async function runCameraGuardScan(): Promise<void> {
  if (state.guardState.scanning) return;
  state.guardState.scanning = true;
  state.guardState.progress = { step: "start", percent: 5, detail: "准备开始隐藏设备全面排查…" };
  render();

  const ch = new Channel<CameraGuardProgress>((p) => {
    state.guardState.progress = p;
    updateGuardProgressUI();
  });

  try {
    const rep = await NetLensService.runCameraGuardScan(
      {
        trustedMacs: state.guardState.trustedMacs,
        includeWifi: state.guardState.includeWifi,
        includeBle: state.guardState.includeBle,
      },
      ch,
    );
    const origMap: Record<string, DeviceOrigRisk> = {};
    for (const d of rep.devices) {
      const key = (d.mac || d.ip).toLowerCase();
      if (!d.trusted) {
        origMap[key] = {
          riskLevel: d.riskLevel,
          riskScore: d.riskScore,
          reasons: [...d.reasons],
        };
      }
    }
    state.guardState.origRiskMap = origMap;
    state.guardState.report = rep;

    if (!state.guardState.trackTargetId) {
      const firstAP = rep.wifiAps.find((a) => a.riskLevel !== "low") ?? rep.wifiAps[0];
      if (firstAP && (firstAP.bssid || firstAP.ssid)) {
        state.guardState.trackMode = "wifi";
        state.guardState.trackTargetId = firstAP.bssid || firstAP.ssid;
        state.guardState.trackTargetName = firstAP.ssid || "<隐藏 SSID>";
      } else if (rep.bleDevices[0]) {
        const firstBLE = rep.bleDevices[0];
        state.guardState.trackMode = "ble";
        state.guardState.trackTargetId = firstBLE.id;
        state.guardState.trackTargetName = firstBLE.name || "<未命名蓝牙>";
      }
    }
  } catch (err) {
    showToast("排查失败: " + errMsg(err));
  } finally {
    state.guardState.scanning = false;
    render();
  }
}

async function startSignalTrack(mode: "wifi" | "ble", targetId: string, targetName: string): Promise<void> {
  if (state.guardState.tracking) {
    stopSignalTrack();
  }
  state.guardState.subTab = "tracker";
  state.guardState.tracking = true;
  state.guardState.trackMode = mode;
  state.guardState.trackTargetId = targetId;
  state.guardState.trackTargetName = targetName;
  state.guardState.trackSamples = [];
  render();

  const ch = new Channel<SignalSample>((sample) => {
    state.guardState.trackSamples = [...state.guardState.trackSamples, sample];
    if (state.tab === "guard" && state.guardState.subTab === "tracker") {
      render();
    }
  });
  activeTrackChannel = ch;

  try {
    await NetLensService.startSignalTrack(
      {
        mode,
        targetId,
        targetName,
        intervalSec: 2,
        maxSamples: 90,
      },
      ch,
    );
  } catch (err) {
    if (!errMsg(err).toLowerCase().includes("cancel")) {
      showToast("信号追踪结束: " + errMsg(err));
    }
  } finally {
    activeTrackChannel = null;
    state.guardState.tracking = false;
    render();
  }
}

function stopSignalTrack(): void {
  if (activeTrackChannel) {
    activeTrackChannel.close();
    activeTrackChannel = null;
  }
  void NetLensService.stopSignalTrack().catch(() => {});
  state.guardState.tracking = false;
  render();
}

function buildGuardExportMarkdown(): string {
  const rep = state.guardState.report;
  if (!rep) return "";
  const checkedLines = CAMERA_CHECKLIST_ITEMS.map(
    (it) => `- [${state.guardState.checkedItems[it.id] ? "x" : " "}] ${it.title}`,
  ).join("\n");
  return `${rep.markdown}\n## 5. 物理排查清单完成状态\n\n${checkedLines}\n`;
}

async function copyCameraGuardMarkdown(): Promise<void> {
  const md = buildGuardExportMarkdown();
  if (!md) return;
  try {
    await navigator.clipboard.writeText(md);
    showToast("已复制隐藏设备排查报告到剪贴板");
  } catch {
    showToast("复制失败，请使用「导出 (.md)」");
  }
}

async function exportCameraGuardMarkdown(): Promise<void> {
  const md = buildGuardExportMarkdown();
  if (!md) return;
  try {
    const savedPath = await NetLensService.exportReport(md);
    if (savedPath) showToast("已导出排查报告至: " + savedPath);
  } catch (err) {
    showToast("导出失败: " + errMsg(err));
  }
}

function updateProgressUI(): void {
  const bar = document.querySelector<HTMLElement>("#diag-progress-fill");
  const txt = document.querySelector<HTMLElement>("#diag-progress-text");
  const pct = document.querySelector<HTMLElement>("#diag-progress-pct");
  if (bar) bar.style.width = `${state.progress.percent}%`;
  if (txt) txt.textContent = state.progress.detail;
  if (pct) pct.textContent = `${state.progress.percent}%`;
}

function render(): void {
  const app = document.querySelector<HTMLElement>("#app");
  if (!app) return;

  const activeNav = NAV_ITEMS.find((n) => n.id === state.tab) ?? NAV_ITEMS[0]!;
  const proxy = state.report?.diag.proxy;
  const wifi = state.report?.wifi;

  const brandStatus = state.diagnosing
    ? "正在全面诊断…"
    : state.report
      ? `健康评分 · ${state.report.diag.scores.overall} 分`
      : "准备就绪";

  const contextSub =
    state.tab === "overview" && state.report
      ? `${wifi?.interface.connected ? `${wifi.interface.band} Ch ${wifi.interface.channel}` : "未连接 Wi-Fi"} · 检测于 ${fmtTime(state.report.timestamp)}`
      : activeNav.sub;

  const modePillClass = !proxy
    ? ""
    : proxy.conflictDetected
      ? "warn"
      : proxy.mode === "none"
        ? "direct"
        : "proxy";
  const modePillDot = !proxy
    ? "muted"
    : proxy.conflictDetected
      ? "danger"
      : proxy.mode === "none"
        ? "ok"
        : "warn";
  const modePillLabel = proxy ? proxy.modeLabel : "等待检测";

  const renderNavBtn = (n: (typeof NAV_ITEMS)[number]) => `
    <button class="nav-item ${state.tab === n.id ? "active" : ""}" data-tab="${n.id}" title="${esc(n.label)}">
      ${n.icon}
      <span class="nav-label">${esc(n.label)}</span>
    </button>
  `;

  app.innerHTML = `
    <div class="app-shell">
      <aside class="sidebar ${state.sidebarCollapsed ? "collapsed" : ""}">
        <div class="titlebar-drag"></div>
        <div class="brand-row">
          <div class="brand-mark">N</div>
          <div class="brand-meta">
            <div class="brand-title">NetLens</div>
            <div class="brand-sub">${esc(brandStatus)}</div>
          </div>
        </div>

        <nav class="nav-list">
          <div class="nav-group">
            ${NAV_ITEMS.filter((n) => n.group === "core").map(renderNavBtn).join("")}
          </div>
          <div class="nav-group">
            ${NAV_ITEMS.filter((n) => n.group === "tools").map(renderNavBtn).join("")}
          </div>
        </nav>

        <div class="sidebar-footer">
          <button class="collapse-btn" id="btn-toggle-sidebar" title="${state.sidebarCollapsed ? "展开侧边栏" : "收起侧边栏"}">
            ${UI_ICONS.collapse}
            <span class="nav-label">${state.sidebarCollapsed ? "展开" : "收起侧边栏"}</span>
          </button>
          <div class="sidebar-ver mono">v1.1.0</div>
        </div>
      </aside>

      <section class="main-area">
        <header class="topbar">
          <div class="topbar-left">
            <div class="topbar-title">${esc(activeNav.label)}</div>
            <div class="topbar-sub">${esc(contextSub)}</div>
          </div>
          <div class="topbar-actions">
            <button class="mode-pill ${modePillClass}" id="btn-mode-pill" title="查看代理与路由详情">
              <span class="dot ${modePillDot}"></span>
              <span>${esc(modePillLabel)}</span>
            </button>
            <button class="btn btn-primary btn-sm" id="btn-run-diag" ${state.diagnosing ? "disabled" : ""}>
              <span class="${state.diagnosing ? "spin" : ""}" style="display:inline-flex;">${UI_ICONS.refresh}</span>
              <span>${state.diagnosing ? "诊断中…" : state.report ? "重新诊断" : "开始诊断"}</span>
            </button>
            <button class="icon-btn" id="btn-top-export" ${state.report ? "" : "disabled"} title="导出 Markdown 诊断报告">
              ${UI_ICONS.export}
            </button>
          </div>
        </header>

        <main class="content-scroll">
          ${
            state.diagnosing
              ? `
            <div class="progress-bar-wrap">
              <div class="progress-head">
                <span id="diag-progress-text">${esc(state.progress.detail)}</span>
                <span class="mono" id="diag-progress-pct">${state.progress.percent}%</span>
              </div>
              <div class="progress-track">
                <div class="progress-fill" id="diag-progress-fill" style="width:${state.progress.percent}%"></div>
              </div>
            </div>
          `
              : ""
          }
          <div id="view-container"></div>
        </main>
      </section>
    </div>
  `;

  app.querySelector("#btn-run-diag")?.addEventListener("click", () => void runFullDiagnosis());
  app.querySelector("#btn-top-export")?.addEventListener("click", () => void exportMarkdown());
  app.querySelector("#btn-toggle-sidebar")?.addEventListener("click", () => {
    state.sidebarCollapsed = !state.sidebarCollapsed;
    render();
  });
  app.querySelector("#btn-mode-pill")?.addEventListener("click", () => {
    state.tab = "proxy";
    render();
  });

  app.querySelectorAll<HTMLButtonElement>(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      const next = btn.dataset.tab as TabID | undefined;
      if (next) {
        state.tab = next;
        render();
      }
    });
  });

  const viewContainer = app.querySelector<HTMLElement>("#view-container");
  if (!viewContainer) return;

  switch (state.tab) {
    case "overview":
      renderOverview(
        viewContainer,
        state.report,
        (a, p) => void handleAction(a, p),
        (tab) => {
          state.tab = tab as TabID;
          render();
        },
        () => void runFullDiagnosis(),
      );
      break;
    case "wifi":
      renderWiFiView(
        viewContainer,
        state.report?.wifi ?? state.standaloneWiFi,
        state.wifiState,
        () => void rescanWiFi(),
        (opts) => void reanalyzeWiFi(opts),
        (band) => {
          state.wifiState.selectedBand = band;
          render();
        },
        (a, p) => void handleAction(a, p),
        state.report?.diag.proxy.routing.physicalGateway ?? "",
      );
      break;
    case "proxy":
      renderProxyView(
        viewContainer,
        state.report?.diag ?? null,
        () => void rebenchDNS(),
        (a, p) => void handleAction(a, p),
        () => void runFullDiagnosis(),
      );
      break;
    case "privacy":
      renderPrivacyView(viewContainer, state.privacyState, () => void runLeakCheck());
      break;
    case "speed":
      renderSpeedView(viewContainer, state.speedState, {
        onSubTab: (sub) => {
          state.speedState.subTab = sub;
          render();
        },
        onRunDefault: () => void runSpeed(false),
        onRunBypass: () => void runSpeed(true),
        onRunVPSBench: () => void runVPSBenchmark(),
        onAddVPSNode: (node) => {
          state.speedState.vpsNodes = [...state.speedState.vpsNodes, node];
          saveVPSNodes(state.speedState.vpsNodes);
          render();
        },
        onRemoveVPSNode: (idx) => {
          state.speedState.vpsNodes = state.speedState.vpsNodes.filter((_, i) => i !== idx);
          saveVPSNodes(state.speedState.vpsNodes);
          render();
        },
        onUpdateVPSNodePassword: (idx, password) => {
          const target = state.speedState.vpsNodes[idx];
          if (target) target.password = password;
        },
        onClearVPSNodes: () => {
          state.speedState.vpsNodes = [];
          saveVPSNodes([]);
          render();
        },
        onUpdateVPSKeyPath: (keyPath) => {
          state.speedState.vpsKeyPath = keyPath;
        },
        onUpdateVPSOptions: (patch) => {
          state.speedState.vpsOptions = { ...state.speedState.vpsOptions, ...patch };
          render();
        },
        onCopyVPSMarkdown: () => void copyVPSMarkdown(),
        onExportVPSMarkdown: () => void exportVPSMarkdown(),
      });
      break;
    case "lab":
      renderLabView(viewContainer, state.labState, {
        onSubTab: (sub) => {
          state.labState.subTab = sub;
          render();
        },
        onStartMonitor: (dur) => void startJitterMonitor(dur),
        onStopMonitor: () => stopJitterMonitor(),
        onRunMTR: (t, b) => void runMTR(t, b),
        onRunMTU: (t) => void runMTU(t),
        onScanLAN: () => void scanLAN(),
        onDiscoverPorts: () => void discoverPorts(),
        onBenchPorts: (u) => void benchPorts(u),
        onAddCustomPort: (spec) => {
          state.labState.customPorts = [...state.labState.customPorts, spec];
          render();
        },
        onRemoveCustomPort: (idx) => {
          state.labState.customPorts = state.labState.customPorts.filter((_, i) => i !== idx);
          render();
        },
        onChangeTargetURL: (u) => {
          state.labState.portTargetURL = u;
        },
        onOpenLocalSettings: () => void handleAction("open_local_network_settings", ""),
        onOpenGuard: () => {
          state.tab = "guard";
          render();
        },
      });
      break;
    case "guard":
      renderCameraGuardView(viewContainer, state.guardState, {
        onSubTab: (sub) => {
          state.guardState.subTab = sub;
          render();
        },
        onToggleIncludeWifi: (val) => {
          state.guardState.includeWifi = val;
        },
        onToggleIncludeBle: (val) => {
          state.guardState.includeBle = val;
        },
        onRunScan: () => void runCameraGuardScan(),
        onCopyMarkdown: () => void copyCameraGuardMarkdown(),
        onExportMarkdown: () => void exportCameraGuardMarkdown(),
        onSetLanFilter: (f) => {
          state.guardState.lanFilter = f;
          render();
        },
        onSetApFilter: (f) => {
          state.guardState.apFilter = f;
          render();
        },
        onSetBleFilter: (f) => {
          state.guardState.bleFilter = f;
          render();
        },
        onToggleTrustedMac: (mac) => {
          const norm = mac.toLowerCase();
          const exists = state.guardState.trustedMacs.some((m) => m.toLowerCase() === norm);
          state.guardState.trustedMacs = exists
            ? state.guardState.trustedMacs.filter((m) => m.toLowerCase() !== norm)
            : [...state.guardState.trustedMacs, norm];
          saveTrustedMacs(state.guardState.trustedMacs);
          recomputeGuardTrustState();
          render();
        },
        onClearTrustedMacs: () => {
          state.guardState.trustedMacs = [];
          saveTrustedMacs([]);
          recomputeGuardTrustState();
          render();
        },
        onToggleChecklist: (id) => {
          state.guardState.checkedItems = {
            ...state.guardState.checkedItems,
            [id]: !state.guardState.checkedItems[id],
          };
          saveCheckedItems(state.guardState.checkedItems);
          render();
        },
        onResetChecklist: () => {
          state.guardState.checkedItems = {};
          saveCheckedItems({});
          render();
        },
        onStartTrack: (mode, targetId, targetName) => void startSignalTrack(mode, targetId, targetName),
        onStopTrack: () => stopSignalTrack(),
        onSelectTrackTarget: (mode, targetId, targetName) => {
          state.guardState.trackMode = mode;
          state.guardState.trackTargetId = targetId;
          state.guardState.trackTargetName = targetName;
          render();
        },
        onOpenLocationSettings: () => void handleAction("open_location_settings", ""),
        onOpenBluetoothSettings: () => void handleAction("open_bluetooth_settings", ""),
        onOpenLocalNetworkSettings: () => void handleAction("open_local_network_settings", ""),
      });
      break;
    case "toolbox":
      renderToolboxView(
        viewContainer,
        state.report,
        state.history,
        (a, p) => void handleAction(a, p),
        () => void copyMarkdown(),
        () => void exportMarkdown(),
      );
      break;
  }
}

events.menuAction.on((action) => {
  if (action === "diagnose") {
    void runFullDiagnosis();
  } else if (action === "export") {
    void exportMarkdown();
  }
});

window.addEventListener("beforeunload", () => {
  stopJitterMonitor();
  stopSignalTrack();
});

render();
