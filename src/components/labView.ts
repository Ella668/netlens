import type {
  DiscoveredProxyPort,
  DomainInspectReport,
  JitterSample,
  LANScanReport,
  MTRReport,
  MTUReport,
  NATReport,
  ProcessTrafficSnapshot,
  ProxyPortBenchReport,
  ProxyPortSpec,
} from "../mygo";
import { esc, fmtMs, fmtTime } from "./helpers";
import { UI_ICONS } from "./icons";

export type LabSubTab = "monitor" | "traffic" | "nat" | "domain" | "mtu" | "lan" | "ports";

export interface LabViewState {
  subTab: LabSubTab;
  // Jitter monitor
  monitorRunning: boolean;
  monitorDuration: number;
  samples: JitterSample[];
  // Process traffic monitor
  trafficRunning: boolean;
  trafficDuration: number;
  trafficFilter: string;
  trafficSnapshot: ProcessTrafficSnapshot | null;
  // NAT & Double NAT
  natRunning: boolean;
  natReport: NATReport | null;
  // Domain Inspector
  domainRunning: boolean;
  domainTarget: string;
  domainReport: DomainInspectReport | null;
  // MTR
  mtrRunning: boolean;
  mtrTarget: string;
  mtrBypass: boolean;
  mtrReport: MTRReport | null;
  // MTU
  mtuRunning: boolean;
  mtuTarget: string;
  mtuReport: MTUReport | null;
  // LAN
  lanRunning: boolean;
  lanReport: LANScanReport | null;
  // Port benchmark
  portsDiscovering: boolean;
  portsBenching: boolean;
  portTargetURL: string;
  discoveredPorts: DiscoveredProxyPort[];
  customPorts: ProxyPortSpec[];
  portBenchReport: ProxyPortBenchReport | null;
}

export interface LabHandlers {
  onSubTab: (sub: LabSubTab) => void;
  onStartMonitor: (durationSec: number) => void;
  onStopMonitor: () => void;
  onStartTraffic: (durationSec: number) => void;
  onStopTraffic: () => void;
  onTrafficFilter: (filter: string) => void;
  onRunNAT: () => void;
  onInspectDomain: (target: string) => void;
  onRunMTR: (target: string, bypass: boolean) => void;
  onRunMTU: (target: string) => void;
  onScanLAN: () => void;
  onDiscoverPorts: () => void;
  onBenchPorts: (targetURL: string) => void;
  onAddCustomPort: (spec: ProxyPortSpec) => void;
  onRemoveCustomPort: (idx: number) => void;
  onChangeTargetURL: (url: string) => void;
  onOpenLocalSettings: () => void;
  onOpenGuard?: () => void;
}

function calcSeriesStats(samples: JitterSample[], getter: (s: JitterSample) => { ok: boolean; ms: number }) {
  const okVals: number[] = [];
  for (const s of samples) {
    const v = getter(s);
    if (v.ok && v.ms > 0) okVals.push(v.ms);
  }
  const total = samples.length;
  const lossPct = total > 0 ? ((total - okVals.length) / total) * 100 : 0;
  if (okVals.length === 0) {
    return { avg: 0, max: 0, jitter: 0, lossPct };
  }
  const avg = okVals.reduce((a, b) => a + b, 0) / okVals.length;
  const max = Math.max(...okVals);
  let jitterSum = 0;
  for (let i = 1; i < okVals.length; i++) {
    jitterSum += Math.abs(okVals[i]! - okVals[i - 1]!);
  }
  const jitter = okVals.length > 1 ? jitterSum / (okVals.length - 1) : 0;
  return { avg, max, jitter, lossPct };
}

function renderJitterChartSVG(samples: JitterSample[], duration: number): string {
  const width = 880;
  const height = 240;
  const padL = 46;
  const padR = 20;
  const padT = 36;
  const padB = 30;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const baseY = padT + plotH;

  let maxVal = 50;
  for (const s of samples) {
    if (s.gatewayOk) maxVal = Math.max(maxVal, s.gatewayMs);
    if (s.physIspOk) maxVal = Math.max(maxVal, s.physIspMs);
    if (s.proxyOk) maxVal = Math.max(maxVal, s.proxyMs);
  }
  maxVal = Math.ceil(maxVal / 25) * 25;

  const maxSeq = Math.max(duration, samples.length, 5);
  const xFor = (seq: number) => padL + ((seq - 1) / Math.max(1, maxSeq - 1)) * plotW;
  const yFor = (ms: number) => padT + (1 - Math.min(ms, maxVal) / maxVal) * plotH;

  let gridSVG = "";
  for (let i = 0; i <= 4; i++) {
    const val = (maxVal / 4) * i;
    const y = yFor(val);
    gridSVG += `
      <line x1="${padL}" y1="${y.toFixed(1)}" x2="${width - padR}" y2="${y.toFixed(1)}"
            stroke="currentColor" stroke-opacity="0.09" stroke-width="1" stroke-dasharray="2 3" />
      <text x="${padL - 8}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" font-size="10" fill="currentColor" opacity="0.5">
        ${val.toFixed(0)}
      </text>`;
  }

  const buildPath = (getter: (s: JitterSample) => { ok: boolean; ms: number }, color: string, gradId: string) => {
    let areaSVG = "";
    let lineSVG = "";
    let dropsSVG = "";
    let segPts: Array<{ x: number; y: number }> = [];

    const flushSegment = () => {
      if (segPts.length === 0) return;
      const lineD = segPts.map((pt, i) => `${i === 0 ? "M" : "L"} ${pt.x.toFixed(1)} ${pt.y.toFixed(1)}`).join(" ");
      if (segPts.length >= 2) {
        const first = segPts[0]!;
        const last = segPts[segPts.length - 1]!;
        const areaD = `${lineD} L ${last.x.toFixed(1)} ${baseY.toFixed(1)} L ${first.x.toFixed(1)} ${baseY.toFixed(1)} Z`;
        areaSVG += `<path d="${areaD}" fill="url(#${gradId})" />`;
        lineSVG += `<path d="${lineD}" fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" />`;
      } else {
        const pt = segPts[0]!;
        lineSVG += `<circle cx="${pt.x.toFixed(1)}" cy="${pt.y.toFixed(1)}" r="2.6" fill="${color}" />`;
      }
      segPts = [];
    };

    for (const s of samples) {
      const v = getter(s);
      const x = xFor(s.seq);
      if (!v.ok) {
        flushSegment();
        dropsSVG += `<circle cx="${x.toFixed(1)}" cy="${baseY}" r="3" fill="#ef4444" />`;
        continue;
      }
      segPts.push({ x, y: yFor(v.ms) });
    }
    const lastValid = segPts[segPts.length - 1];
    flushSegment();
    const tailDot = lastValid
      ? `<circle cx="${lastValid.x.toFixed(1)}" cy="${lastValid.y.toFixed(1)}" r="3" fill="${color}" />`
      : "";
    return areaSVG + lineSVG + tailDot + dropsSVG;
  };

  const gwSVG = buildPath((s) => ({ ok: s.gatewayOk, ms: s.gatewayMs }), "#3b82f6", "jitter-grad-gw");
  const physSVG = buildPath((s) => ({ ok: s.physIspOk, ms: s.physIspMs }), "#22c55e", "jitter-grad-phys");
  const proxySVG = buildPath((s) => ({ ok: s.proxyOk, ms: s.proxyMs }), "#a78bfa", "jitter-grad-proxy");

  return `
    <svg viewBox="0 0 ${width} ${height}" style="width:100%;height:auto;display:block;">
      <defs>
        <linearGradient id="jitter-grad-gw" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#3b82f6" stop-opacity="0.24" />
          <stop offset="100%" stop-color="#3b82f6" stop-opacity="0.0" />
        </linearGradient>
        <linearGradient id="jitter-grad-phys" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#22c55e" stop-opacity="0.24" />
          <stop offset="100%" stop-color="#22c55e" stop-opacity="0.0" />
        </linearGradient>
        <linearGradient id="jitter-grad-proxy" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#a78bfa" stop-opacity="0.24" />
          <stop offset="100%" stop-color="#a78bfa" stop-opacity="0.0" />
        </linearGradient>
      </defs>
      <!-- Top Legend Strip -->
      <g transform="translate(${padL}, 10)">
        <circle cx="6" cy="8" r="4" fill="#3b82f6" />
        <text x="15" y="12" font-size="11" font-weight="600" fill="#3b82f6">路由器网关</text>
        <circle cx="96" cy="8" r="4" fill="#22c55e" />
        <text x="105" y="12" font-size="11" font-weight="600" fill="#22c55e">物理宽带直连</text>
        <circle cx="200" cy="8" r="4" fill="#a78bfa" />
        <text x="209" y="12" font-size="11" font-weight="600" fill="#a78bfa">系统 / 代理路径</text>
        <circle cx="316" cy="8" r="3.5" fill="#ef4444" />
        <text x="324" y="12" font-size="10.5" fill="currentColor" opacity="0.6">单次超时/丢包</text>
      </g>
      <text x="10" y="${padT + 10}" font-size="9.5" fill="currentColor" opacity="0.55">ms</text>
      ${gridSVG}
      <line x1="${padL}" y1="${baseY}" x2="${width - padR}" y2="${baseY}" stroke="currentColor" stroke-opacity="0.18" />
      ${gwSVG}
      ${physSVG}
      ${proxySVG}
      <text x="${padL}" y="${height - 8}" font-size="10" fill="currentColor" opacity="0.5">0s</text>
      <text x="${(padL + plotW / 2).toFixed(1)}" y="${height - 8}" text-anchor="middle" font-size="10" fill="currentColor" opacity="0.5">采样序号 (${samples.length}/${duration}s)</text>
      <text x="${width - padR}" y="${height - 8}" text-anchor="end" font-size="10" fill="currentColor" opacity="0.5">${maxSeq}s</text>
    </svg>
  `;
}

function renderMonitorSubView(container: HTMLElement, state: LabViewState, h: LabHandlers): void {
  const gwStats = calcSeriesStats(state.samples, (s) => ({ ok: s.gatewayOk, ms: s.gatewayMs }));
  const physStats = calcSeriesStats(state.samples, (s) => ({ ok: s.physIspOk, ms: s.physIspMs }));
  const proxyStats = calcSeriesStats(state.samples, (s) => ({ ok: s.proxyOk, ms: s.proxyMs }));

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">连续延迟抖动波形监控（1Hz 实时采样）</h3>
          <p class="card-desc">同时采样路由器网关、物理宽带直连与代理出口的每秒 RTT 波动，精准抓出偶发跳 Ping 是 Wi-Fi 波动、宽带拥塞还是代理节点抖动。</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;">
          <select class="select" id="sel-monitor-dur" ${state.monitorRunning ? "disabled" : ""}>
            ${[15, 30, 60].map((d) => `<option value="${d}" ${state.monitorDuration === d ? "selected" : ""}>${d} 秒</option>`).join("")}
          </select>
          ${
            state.monitorRunning
              ? `<button class="btn btn-sm" id="btn-stop-monitor" style="border-color:var(--danger);color:var(--danger);">停止监控 (${state.samples.length}/${state.monitorDuration}s)</button>`
              : `<button class="btn btn-primary btn-sm" id="btn-start-monitor">开始连续监控</button>`
          }
        </div>
      </div>

      <div id="jitter-svg-mount">
        ${
          state.samples.length === 0 && !state.monitorRunning
            ? `<div class="empty-state" style="padding:26px 12px;">点击「开始连续监控」实时绘制 3 条路径的延迟抖动波形</div>`
            : renderJitterChartSVG(state.samples, state.monitorDuration)
        }
      </div>

      <div class="grid-3" style="margin-top:12px;">
        <div class="kpi-card-nested">
          <div class="kpi-head"><span><span class="dot accent" style="margin-right:6px;"></span>路由器网关</span></div>
          <div class="kpi-main">
            <span class="kpi-value" style="font-size:21px;color:var(--accent-text);">${gwStats.avg > 0 ? gwStats.avg.toFixed(1) : "-"}</span>
            ${gwStats.avg > 0 ? `<span class="kpi-unit">ms</span>` : ""}
          </div>
          <div class="subscore-meta">峰值 ${gwStats.max.toFixed(1)} ms · 抖动 ${gwStats.jitter.toFixed(1)} ms · 丢包 ${gwStats.lossPct.toFixed(0)}%</div>
        </div>
        <div class="kpi-card-nested">
          <div class="kpi-head"><span><span class="dot ok" style="margin-right:6px;"></span>物理宽带直连</span></div>
          <div class="kpi-main">
            <span class="kpi-value" style="font-size:21px;color:var(--ok);">${physStats.avg > 0 ? physStats.avg.toFixed(1) : "-"}</span>
            ${physStats.avg > 0 ? `<span class="kpi-unit">ms</span>` : ""}
          </div>
          <div class="subscore-meta">峰值 ${physStats.max.toFixed(1)} ms · 抖动 ${physStats.jitter.toFixed(1)} ms · 丢包 ${physStats.lossPct.toFixed(0)}%</div>
        </div>
        <div class="kpi-card-nested">
          <div class="kpi-head"><span><span class="dot" style="background:var(--purple);margin-right:6px;"></span>系统 / 代理路径</span></div>
          <div class="kpi-main">
            <span class="kpi-value" style="font-size:21px;color:var(--purple);">${proxyStats.avg > 0 ? proxyStats.avg.toFixed(1) : "-"}</span>
            ${proxyStats.avg > 0 ? `<span class="kpi-unit">ms</span>` : ""}
          </div>
          <div class="subscore-meta">峰值 ${proxyStats.max.toFixed(1)} ms · 抖动 ${proxyStats.jitter.toFixed(1)} ms · 丢包 ${proxyStats.lossPct.toFixed(0)}%</div>
        </div>
      </div>
    </div>

    <div class="card section-gap">
      <div class="card-header">
        <div>
          <h3 class="card-title">MTR 逐跳路由与丢包追踪</h3>
          <p class="card-desc">基于 macOS 原生 traceroute（无需 root 权限），查看每一跳的丢包率与抖动，定位问题发生在网关、运营商 CGNAT 还是公网骨干。</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <input class="input mono" id="inp-mtr-target" value="${esc(state.mtrTarget)}" style="width:136px;" placeholder="223.5.5.5" />
          <label class="mac-switch">
            <input type="checkbox" id="chk-mtr-bypass" ${state.mtrBypass ? "checked" : ""} />
            <span class="mac-switch-track"></span>
            <span>绕过代理物理追踪</span>
          </label>
          <button class="btn btn-primary btn-sm" id="btn-run-mtr" ${state.mtrRunning ? "disabled" : ""}>
            ${state.mtrRunning ? "追踪中…" : "开始 MTR 追踪"}
          </button>
        </div>
      </div>

      ${
        !state.mtrReport
          ? `<div class="empty-state" style="padding:26px 12px;">输入目标 IP（如 223.5.5.5、1.1.1.1）并点击「开始 MTR 追踪」</div>`
          : `
        <div class="notice-banner" style="margin-bottom:12px;">
          <div>
            <strong>追踪结论（经接口 ${esc(state.mtrReport.interface)}）：</strong>
            <span>${esc(state.mtrReport.summary)}</span>
          </div>
          <span class="mono" style="font-size:11.5px;color:var(--text-muted);">${esc(fmtTime(state.mtrReport.timestamp))}</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>跳数</th>
                <th>节点 IP</th>
                <th>节点类型</th>
                <th class="num-col">丢包率</th>
                <th class="num-col">最小</th>
                <th class="num-col">平均</th>
                <th class="num-col">最大</th>
                <th class="num-col">抖动</th>
              </tr>
            </thead>
            <tbody>
              ${state.mtrReport.hops
                .map(
                  (hop) => `
                <tr>
                  <td class="mono">#${hop.hop}</td>
                  <td class="mono"><strong>${esc(hop.ip)}</strong></td>
                  <td><span class="badge ${hop.ip === "*" ? "muted" : hop.lossPct > 20 ? "warn" : "accent"}">${esc(hop.tag)}</span></td>
                  <td class="num-col" style="color:${hop.lossPct > 0 && hop.ip !== "*" ? "var(--danger)" : "var(--text-secondary)"};">${hop.lossPct.toFixed(0)}%</td>
                  <td class="num-col">${fmtMs(hop.minMs)}</td>
                  <td class="num-col"><strong>${fmtMs(hop.avgMs)}</strong></td>
                  <td class="num-col">${fmtMs(hop.maxMs)}</td>
                  <td class="num-col">${fmtMs(hop.jitterMs)}</td>
                </tr>
              `,
                )
                .join("")}
            </tbody>
          </table>
        </div>
      `
      }
    </div>
  `;

  const selDur = container.querySelector<HTMLSelectElement>("#sel-monitor-dur");
  selDur?.addEventListener("change", () => {
    state.monitorDuration = Number(selDur.value) || 30;
  });
  container.querySelector("#btn-start-monitor")?.addEventListener("click", () => {
    const dur = Number(selDur?.value ?? state.monitorDuration) || 30;
    h.onStartMonitor(dur);
  });
  container.querySelector("#btn-stop-monitor")?.addEventListener("click", h.onStopMonitor);

  const inpTarget = container.querySelector<HTMLInputElement>("#inp-mtr-target");
  const chkBypass = container.querySelector<HTMLInputElement>("#chk-mtr-bypass");
  container.querySelector("#btn-run-mtr")?.addEventListener("click", () => {
    h.onRunMTR(inpTarget?.value.trim() || "223.5.5.5", Boolean(chkBypass?.checked));
  });
}

function renderMTUSubView(container: HTMLElement, state: LabViewState, h: LabHandlers): void {
  const rep = state.mtuReport;
  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Path MTU 与 PMTUD 黑洞探测</h3>
          <p class="card-desc">通过物理接口发送不可分片 (DF) 数据包，检测光猫 PPPoE、代理 TUN 隧道或中间节点是否存在 MTU 截断与分片黑洞。</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;">
          <select class="select mono" id="sel-mtu-target">
            ${["223.5.5.5", "119.29.29.29", "1.1.1.1"]
              .map((ip) => `<option value="${ip}" ${state.mtuTarget === ip ? "selected" : ""}>${ip}</option>`)
              .join("")}
          </select>
          <button class="btn btn-primary btn-sm" id="btn-run-mtu" ${state.mtuRunning ? "disabled" : ""}>
            ${state.mtuRunning ? "探测中…" : "探测最优 MTU"}
          </button>
        </div>
      </div>

      ${
        !rep
          ? `<div class="empty-state" style="padding:36px 12px;">点击「探测最优 MTU」检测当前宽带路径的最大不分片传输单元</div>`
          : `
        <div class="grid-3" style="margin-bottom:14px;">
          <div class="kpi-card-nested">
            <div class="kpi-head"><span>物理网卡 MTU</span></div>
            <div class="kpi-main"><span class="kpi-value" style="font-size:22px;">${rep.interfaceMtu}</span><span class="kpi-unit">B</span></div>
            <div class="subscore-meta">接口 ${esc(rep.interface)}${rep.tunInterface ? ` · TUN ${esc(rep.tunInterface)} MTU ${rep.tunMtu || "-"}` : ""}</div>
          </div>
          <div class="kpi-card-nested">
            <div class="kpi-head"><span>实测 Path MTU</span></div>
            <div class="kpi-main"><span class="kpi-value" style="font-size:22px;color:var(--${rep.status === "ok" ? "ok" : rep.status === "suboptimal" ? "warn" : "danger"});">${rep.pathMtu || "-"}</span>${rep.pathMtu ? `<span class="kpi-unit">B</span>` : ""}</div>
            <div class="subscore-meta">目标 ${esc(rep.target)}</div>
          </div>
          <div class="kpi-card-nested">
            <div class="kpi-head"><span>PMTUD 黑洞检测</span></div>
            <div class="kpi-main"><span class="kpi-value" style="font-size:22px;color:var(--${rep.blackholeDetected ? "danger" : "ok"});">${rep.blackholeDetected ? "存在黑洞" : "无黑洞"}</span></div>
            <div class="subscore-meta">${rep.status === "ok" ? "标准 1500 全通" : rep.status === "suboptimal" ? "路由器已正确返回分片提示" : "ICMP 分片提示被丢弃"}</div>
          </div>
        </div>

        <div class="notice-banner ${rep.status === "ok" ? "" : "warn"}">
          <div>
            <strong>${esc(rep.summary)}</strong>
            <div style="font-size:12px;color:var(--text-secondary);margin-top:2px;">${esc(rep.recommendation)}</div>
          </div>
        </div>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>序号</th>
                <th class="num-col">ICMP 载荷</th>
                <th class="num-col">IP 总长度 (MTU)</th>
                <th>结果</th>
                <th class="num-col">耗时</th>
                <th>内核 / 网关反馈</th>
              </tr>
            </thead>
            <tbody>
              ${rep.steps
                .map(
                  (st, idx) => `
                <tr>
                  <td class="mono">#${idx + 1}</td>
                  <td class="num-col">${st.payloadBytes} B</td>
                  <td class="num-col"><strong>${st.mtu} B</strong></td>
                  <td><span class="badge ${st.success ? "ok" : st.fragNeeded ? "warn" : "danger"}">${st.success ? "通过" : st.fragNeeded ? "需分片" : "静默超时"}</span></td>
                  <td class="num-col">${st.rttMs > 0 ? `${st.rttMs.toFixed(1)} ms` : "-"}</td>
                  <td>${esc(st.detail)}</td>
                </tr>
              `,
                )
                .join("")}
            </tbody>
          </table>
        </div>
      `
      }
    </div>
  `;

  const sel = container.querySelector<HTMLSelectElement>("#sel-mtu-target");
  container.querySelector("#btn-run-mtu")?.addEventListener("click", () => {
    h.onRunMTU(sel?.value || "223.5.5.5");
  });
}

function renderLANSubView(container: HTMLElement, state: LabViewState, h: LabHandlers): void {
  const rep = state.lanReport;
  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">局域网活跃设备扫描与 ARP 冲突检测</h3>
          <p class="card-desc">探测同网段活跃终端数量与 MAC 地址，辅助排查多设备抢占带宽、随机 MAC 变化及 ARP 欺骗/网关 MAC 变更。</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;">
          ${h.onOpenGuard ? `<button class="btn btn-sm" id="btn-lan-open-guard">隐藏设备排查 →</button>` : ""}
          <button class="btn btn-primary btn-sm" id="btn-scan-lan" ${state.lanRunning ? "disabled" : ""}>
            ${state.lanRunning ? "扫描子网中…" : "扫描局域网设备"}
          </button>
        </div>
      </div>

      ${
        !rep
          ? `<div class="empty-state" style="padding:36px 12px;">点击「扫描局域网设备」刷新本地 ARP 邻居表并检查地址冲突</div>`
          : `
        <div class="grid-3" style="margin-bottom:14px;">
          <div class="kpi-card-nested">
            <div class="kpi-head"><span>活跃设备数</span></div>
            <div class="kpi-main"><span class="kpi-value" style="font-size:22px;">${rep.deviceCount}</span><span class="kpi-unit">台</span></div>
            <div class="subscore-meta">子网 ${esc(rep.subnet)} (${esc(rep.interface)})</div>
          </div>
          <div class="kpi-card-nested">
            <div class="kpi-head"><span>网关 MAC 指纹</span></div>
            <div class="kpi-main"><span class="kpi-value mono" style="font-size:15px;">${esc(rep.gatewayMac || "-")}</span></div>
            <div class="subscore-meta">网关 ${esc(rep.gatewayIp || "-")}</div>
          </div>
          <div class="kpi-card-nested">
            <div class="kpi-head"><span>ARP 安全状态</span></div>
            <div class="kpi-main"><span class="kpi-value" style="font-size:22px;color:var(--${rep.conflicts.length > 0 ? "danger" : "ok"});">${rep.conflicts.length > 0 ? `${rep.conflicts.length} 项异常` : "正常"}</span></div>
            <div class="subscore-meta">${esc(fmtTime(rep.timestamp))}</div>
          </div>
        </div>

        <div class="notice-banner ${rep.deviceCount === 0 || rep.conflicts.length > 0 ? "warn" : ""}">
          <div>${esc(rep.summary)}</div>
          ${
            rep.deviceCount === 0
              ? `<button class="btn btn-sm" id="btn-open-local-net">打开隐私设置</button>`
              : ""
          }
        </div>

        ${rep.conflicts
          .map(
            (c) => `
          <div class="advice-item ${esc(c.severity)}" style="margin-bottom:10px;">
            <div class="advice-desc" style="color:var(--text);"><strong>${esc(c.type)}</strong>: ${esc(c.detail)}</div>
          </div>
        `,
          )
          .join("")}

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>IP 地址</th>
                <th>MAC 地址</th>
                <th>角色</th>
                <th>厂商 / 类型识别</th>
                <th>主机名</th>
              </tr>
            </thead>
            <tbody>
              ${
                rep.devices.length === 0
                  ? `<tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:20px;">未获取到局域网设备记录</td></tr>`
                  : rep.devices
                      .map(
                        (d) => `
                    <tr>
                      <td class="mono"><strong>${esc(d.ip)}</strong></td>
                      <td class="mono">${esc(d.mac)} ${d.conflict ? `<span class="badge danger">MAC 冲突</span>` : ""}</td>
                      <td><span class="badge ${d.role === "路由器网关" ? "ok" : d.role === "本机 Mac" ? "accent" : "muted"}">${esc(d.role)}</span></td>
                      <td>${esc(d.vendor)}${d.privateMac ? ` <span class="badge purple">随机 MAC</span>` : ""}</td>
                      <td class="mono" style="color:var(--text-secondary);">${esc(d.hostname || "-")}</td>
                    </tr>
                  `,
                      )
                      .join("")
              }
            </tbody>
          </table>
        </div>
      `
      }
    </div>
  `;

  container.querySelector("#btn-scan-lan")?.addEventListener("click", h.onScanLAN);
  container.querySelector("#btn-open-local-net")?.addEventListener("click", h.onOpenLocalSettings);
  container.querySelector("#btn-lan-open-guard")?.addEventListener("click", () => h.onOpenGuard?.());
}

function renderPortsSubView(container: HTMLElement, state: LabViewState, h: LabHandlers): void {
  const rep = state.portBenchReport;
  const maxTotal = rep?.results.reduce((m, r) => (r.success ? Math.max(m, r.totalMs) : m), 1) ?? 1;

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">多代理端口与路径并发测速对比</h3>
          <p class="card-desc">自动发现本机正在监听的 HTTP/SOCKS5 代理端口（Clash/Mihomo/Loon/Surge/V2Ray 等），与物理直连、系统 TUN 并发实测 TTFB。</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;">
          <button class="btn btn-sm" id="btn-discover-ports" ${state.portsDiscovering ? "disabled" : ""}>
            ${state.portsDiscovering ? "扫描端口…" : "扫描本地代理端口"}
          </button>
          <button class="btn btn-primary btn-sm" id="btn-bench-ports" ${state.portsBenching ? "disabled" : ""}>
            ${state.portsBenching ? "并发测速中…" : "开始并发测速"}
          </button>
        </div>
      </div>

      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:12px;">
        <span style="font-size:12px;color:var(--text-secondary);">测试目标 URL：</span>
        <input class="input mono" id="inp-bench-url" value="${esc(state.portTargetURL)}" style="flex:1;min-width:260px;" />
        ${[
          { label: "Google 204", url: "https://www.gstatic.com/generate_204" },
          { label: "Cloudflare 204", url: "https://cp.cloudflare.com/generate_204" },
          { label: "GitHub", url: "https://github.com" },
          { label: "百度", url: "https://www.baidu.com" },
        ]
          .map((p) => `<button class="btn btn-sm preset-url" data-url="${esc(p.url)}">${esc(p.label)}</button>`)
          .join("")}
      </div>

      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:12px;">
        <span style="font-size:12px;color:var(--text-secondary);">添加自定义端口：</span>
        <input class="input" id="inp-custom-label" placeholder="备注名称 (如 节点B)" style="width:150px;" />
        <input class="input mono" id="inp-custom-url" placeholder="http://127.0.0.1:7890 或 socks5://127.0.0.1:7891" style="width:290px;" />
        <button class="btn btn-sm" id="btn-add-custom-port">添加到对比</button>
      </div>

      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:14px;">
        <span class="badge ok">内置基准: 物理直连</span>
        <span class="badge purple">内置基准: 系统默认 / TUN</span>
        ${state.discoveredPorts
          .map((p) => `<span class="badge accent">${esc(p.process)} (${esc(p.scheme)}://${esc(p.address)})</span>`)
          .join("")}
        ${state.customPorts
          .map(
            (c, idx) => `
          <span class="badge muted">
            ${esc(c.label)} (${esc(c.url)})
            <button class="remove-port" data-idx="${idx}" style="border:none;background:none;color:inherit;cursor:pointer;padding:0 2px;font-weight:700;">×</button>
          </span>
        `,
          )
          .join("")}
      </div>

      ${
        !rep
          ? `<div class="empty-state" style="padding:26px 12px;">点击「开始并发测速」比较各代理端口与物理直连的实际握手/TTFB 耗时</div>`
          : `
        <div class="notice-banner" style="margin-bottom:12px;">
          <div><strong>${esc(rep.summary)}</strong></div>
          <span class="mono" style="font-size:11.5px;color:var(--text-muted);">${esc(fmtTime(rep.timestamp))}</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>路径 / 代理端口</th>
                <th>状态</th>
                <th class="num-col">TCP</th>
                <th class="num-col">TLS</th>
                <th class="num-col">TTFB</th>
                <th class="num-col">总耗时</th>
                <th style="width:160px;">耗时分布</th>
              </tr>
            </thead>
            <tbody>
              ${rep.results
                .map((r, idx) => {
                  const pct = r.success ? Math.max(6, Math.min(100, (r.totalMs / maxTotal) * 100)) : 0;
                  const barColor = idx === 0 && r.success ? "var(--ok)" : r.totalMs > 900 ? "var(--warn)" : "var(--accent)";
                  return `
                  <tr>
                    <td>
                      <strong>${esc(r.label)}</strong>
                      ${idx === 0 && r.success ? `<span class="badge ok" style="margin-left:6px;">最快</span>` : ""}
                    </td>
                    <td>${r.success ? `<span class="badge ok">HTTP ${r.statusCode}</span>` : `<span class="badge danger">${esc(r.error || "失败")}</span>`}</td>
                    <td class="num-col">${fmtMs(r.tcpMs)}</td>
                    <td class="num-col">${fmtMs(r.tlsMs)}</td>
                    <td class="num-col">${fmtMs(r.ttfbMs)}</td>
                    <td class="num-col"><strong>${fmtMs(r.totalMs)}</strong></td>
                    <td>
                      <div style="height:7px;background:var(--surface-alt);border-radius:999px;overflow:hidden;">
                        <div style="height:100%;width:${pct.toFixed(1)}%;background:${barColor};border-radius:999px;"></div>
                      </div>
                    </td>
                  </tr>
                `;
                })
                .join("")}
            </tbody>
          </table>
        </div>
      `
      }
    </div>
  `;

  container.querySelector("#btn-discover-ports")?.addEventListener("click", h.onDiscoverPorts);

  const inpURL = container.querySelector<HTMLInputElement>("#inp-bench-url");
  inpURL?.addEventListener("change", () => {
    h.onChangeTargetURL(inpURL.value.trim());
  });
  container.querySelectorAll<HTMLButtonElement>(".preset-url").forEach((b) => {
    b.addEventListener("click", () => {
      if (b.dataset.url) {
        h.onChangeTargetURL(b.dataset.url);
        if (inpURL) inpURL.value = b.dataset.url;
      }
    });
  });

  container.querySelector("#btn-bench-ports")?.addEventListener("click", () => {
    h.onBenchPorts(inpURL?.value.trim() || state.portTargetURL);
  });

  container.querySelector("#btn-add-custom-port")?.addEventListener("click", () => {
    const lbl = container.querySelector<HTMLInputElement>("#inp-custom-label")?.value.trim() || "";
    const u = container.querySelector<HTMLInputElement>("#inp-custom-url")?.value.trim() || "";
    if (!u) return;
    h.onAddCustomPort({ label: lbl || u, url: u });
  });

  container.querySelectorAll<HTMLButtonElement>(".remove-port").forEach((b) => {
    b.addEventListener("click", () => {
      h.onRemoveCustomPort(Number(b.dataset.idx));
    });
  });
}

function fmtRate(bytesPerSec: number): string {
  if (!bytesPerSec || bytesPerSec < 1) return "0 B/s";
  if (bytesPerSec < 1024) return `${bytesPerSec.toFixed(0)} B/s`;
  if (bytesPerSec < 1024 * 1024) return `${(bytesPerSec / 1024).toFixed(1)} KB/s`;
  return `${(bytesPerSec / (1024 * 1024)).toFixed(2)} MB/s`;
}

function fmtBytes(bytes: number): string {
  if (!bytes || bytes < 1) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function renderTrafficSubView(container: HTMLElement, state: LabViewState, h: LabHandlers): void {
  const snap = state.trafficSnapshot;
  const kw = state.trafficFilter.trim().toLowerCase();
  const procs = (snap?.processes ?? []).filter(
    (p) => !kw || p.name.toLowerCase().includes(kw) || String(p.pid).includes(kw) || p.topRemotes.some((r) => r.includes(kw)),
  );
  const maxRate = Math.max(1024, ...procs.map((p) => p.rxBytesPerSec + p.txBytesPerSec));

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">进程级实时流量与活跃连接监控（免 root）</h3>
          <p class="card-desc">结合 macOS nettop 与 lsof 实时统计各应用当前下载/上传速率、累计外网流量及活跃远端连接，快速抓出占满带宽或引发缓冲膨胀的后台进程。</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;">
          <select class="select" id="sel-traffic-dur" ${state.trafficRunning ? "disabled" : ""}>
            ${[30, 60, 180].map((d) => `<option value="${d}" ${state.trafficDuration === d ? "selected" : ""}>${d} 秒</option>`).join("")}
          </select>
          ${
            state.trafficRunning
              ? `<button class="btn btn-sm" id="btn-stop-traffic" style="border-color:var(--danger);color:var(--danger);">停止监控</button>`
              : `<button class="btn btn-primary btn-sm" id="btn-start-traffic">开始实时监控</button>`
          }
        </div>
      </div>

      <div class="grid-3" style="margin-bottom:12px;">
        <div class="kpi-card-nested">
          <div class="kpi-head"><span>总下行速率</span></div>
          <div class="kpi-main"><span class="kpi-value" style="font-size:21px;color:var(--ok);">${snap ? esc(fmtRate(snap.totalRxPerSec)) : "-"}</span></div>
          <div class="subscore-meta">采样间隔 ${snap ? `${snap.intervalSec.toFixed(1)}s` : "-"}</div>
        </div>
        <div class="kpi-card-nested">
          <div class="kpi-head"><span>总上行速率</span></div>
          <div class="kpi-main"><span class="kpi-value" style="font-size:21px;color:var(--accent-text);">${snap ? esc(fmtRate(snap.totalTxPerSec)) : "-"}</span></div>
          <div class="subscore-meta">上行打满常导致缓冲膨胀高延迟</div>
        </div>
        <div class="kpi-card-nested">
          <div class="kpi-head"><span>活跃联网进程</span></div>
          <div class="kpi-main"><span class="kpi-value" style="font-size:21px;">${snap ? snap.activeProcesses : "-"}</span></div>
          <div class="subscore-meta">${snap ? `最近更新 ${esc(fmtTime(snap.timestamp))}` : "等待采样"}</div>
        </div>
      </div>

      <div style="display:flex;gap:8px;align-items:center;margin-bottom:10px;">
        <input class="input" id="inp-traffic-filter" value="${esc(state.trafficFilter)}" placeholder="按进程名、PID 或远端 IP 筛选…" style="max-width:300px;" />
        ${snap ? `<span class="mono" style="font-size:11.5px;color:var(--text-muted);">显示前 ${procs.length} 项（按实时速率排序）</span>` : ""}
      </div>

      ${
        !snap
          ? `<div class="empty-state" style="padding:26px 12px;">${state.trafficRunning ? "正在采集初始基准快照（约 2 秒后出数）…" : "点击「开始实时监控」查看哪些进程正在占用带宽与连接"}</div>`
          : `
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>进程名称</th>
                <th class="num-col">PID</th>
                <th class="num-col">下载速率</th>
                <th class="num-col">上传速率</th>
                <th class="num-col">累计下行 / 上行</th>
                <th class="num-col">活跃连接</th>
                <th>主要远端目标</th>
              </tr>
            </thead>
            <tbody>
              ${
                procs.length === 0
                  ? `<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:18px;">没有匹配的活跃联网进程</td></tr>`
                  : procs
                      .map((p) => {
                        const pct = Math.min(100, Math.max(2, ((p.rxBytesPerSec + p.txBytesPerSec) / maxRate) * 100));
                        return `
                    <tr>
                      <td>
                        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                          <strong>${esc(p.name)}</strong>
                          ${p.isProxyProcess ? `<span class="badge purple">代理核心</span>` : ""}
                        </div>
                        <div class="rate-bar-track"><div class="rate-bar-fill" style="width:${pct.toFixed(1)}%;"></div></div>
                      </td>
                      <td class="num-col mono" style="color:var(--text-secondary);">${p.pid}</td>
                      <td class="num-col mono" style="color:${p.rxBytesPerSec > 512 * 1024 ? "var(--ok)" : "var(--text)"};font-weight:${p.rxBytesPerSec > 10 * 1024 ? "650" : "400"};">${esc(fmtRate(p.rxBytesPerSec))}</td>
                      <td class="num-col mono" style="color:${p.txBytesPerSec > 256 * 1024 ? "var(--warn)" : "var(--text)"};font-weight:${p.txBytesPerSec > 10 * 1024 ? "650" : "400"};">${esc(fmtRate(p.txBytesPerSec))}</td>
                      <td class="num-col mono" style="font-size:11.5px;color:var(--text-secondary);">${esc(fmtBytes(p.totalRxBytes))} / ${esc(fmtBytes(p.totalTxBytes))}</td>
                      <td class="num-col mono">${p.connCount}</td>
                      <td class="mono" style="font-size:11px;color:var(--text-secondary);">${esc(p.topRemotes.join(", ") || "-")}</td>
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

  container.querySelector("#btn-start-traffic")?.addEventListener("click", () => {
    const dur = Number(container.querySelector<HTMLSelectElement>("#sel-traffic-dur")?.value ?? 60);
    h.onStartTraffic(dur);
  });
  container.querySelector("#btn-stop-traffic")?.addEventListener("click", h.onStopTraffic);
  const filterInp = container.querySelector<HTMLInputElement>("#inp-traffic-filter");
  filterInp?.addEventListener("input", () => {
    h.onTrafficFilter(filterInp.value);
  });
}

function renderNATSubView(container: HTMLElement, state: LabViewState, h: LabHandlers): void {
  const rep = state.natReport;
  const gradeClass = (g: string) => (g === "good" ? "ok" : g === "moderate" ? "warn" : "danger");

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">NAT 穿透类型、双重 NAT 与运营商 CGNAT 检测</h3>
          <p class="card-desc">绑定物理网卡同一本地 UDP 端口并发探测多台 STUN 服务器，并结合前 4 跳路由作用域检测双重 NAT 与 100.64/10 CGNAT，诊断联机、P2P 与 Tailscale 打洞难题。</p>
        </div>
        <button class="btn btn-primary btn-sm" id="btn-run-nat" ${state.natRunning ? "disabled" : ""}>
          ${state.natRunning ? "检测中…" : "开始 NAT 检测"}
        </button>
      </div>

      ${
        !rep
          ? `<div class="empty-state" style="padding:26px 12px;">${state.natRunning ? "正在通过物理网卡探测 STUN 端口映射与前 4 跳 NAT 拓扑…" : "点击「开始 NAT 检测」评估当前网络的 NAT 类型与打洞友好度"}</div>`
          : `
        <div class="notice-banner ${rep.natGrade === "good" && !rep.doubleNat && !rep.cgnatDetected ? "" : "warn"}" style="margin-bottom:14px;">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <span class="badge ${gradeClass(rep.natGrade)}">${esc(rep.natTypeLabel)}</span>
            ${rep.doubleNat ? `<span class="badge warn">双重私网 NAT</span>` : `<span class="badge ok">单层路由 NAT</span>`}
            ${rep.cgnatDetected ? `<span class="badge warn">CGNAT (100.64/10)</span>` : ""}
            <strong>${esc(rep.summary)}</strong>
          </div>
          <span class="mono" style="font-size:11.5px;color:var(--text-muted);">${esc(fmtTime(rep.timestamp))}</span>
        </div>

        <div class="grid-3" style="margin-bottom:14px;">
          <div class="kpi-card-nested">
            <div class="kpi-head"><span>本地物理地址 (${esc(rep.interface)})</span></div>
            <div class="kpi-main"><span class="kpi-value" style="font-size:17px;">${esc(rep.localIp || "-")}</span></div>
            <div class="subscore-meta">默认网关 ${esc(rep.gatewayIp || "-")}</div>
          </div>
          <div class="kpi-card-nested">
            <div class="kpi-head"><span>主 STUN 映射出口</span></div>
            <div class="kpi-main"><span class="kpi-value" style="font-size:17px;">${esc(rep.publicIp ? `${rep.publicIp}:${rep.publicPort}` : "-")}</span></div>
            <div class="subscore-meta">${esc(rep.mappingBehavior)}</div>
          </div>
          <div class="kpi-card-nested">
            <div class="kpi-head"><span>对照 STUN 映射</span></div>
            <div class="kpi-main"><span class="kpi-value" style="font-size:17px;">${esc(rep.alternateIp ? `${rep.alternateIp}:${rep.alternatePort}` : "未取得")}</span></div>
            <div class="subscore-meta">${rep.publicPort && rep.alternatePort ? (rep.publicPort === rep.alternatePort && rep.publicIp === rep.alternateIp ? "端口映射一致 (Cone)" : "端口映射变化 (Symmetric)") : "需两台服务器比对"}</div>
          </div>
        </div>

        <div class="card-divider"></div>
        <h4 style="margin:12px 0 8px;font-size:13px;">前 4 跳物理路径作用域（识别光猫二级路由 / CGNAT）</h4>
        <div class="table-wrap" style="margin-bottom:14px;">
          <table>
            <thead>
              <tr>
                <th>跳数</th>
                <th>节点 IP</th>
                <th>作用域</th>
                <th class="num-col">延迟</th>
                <th>说明</th>
              </tr>
            </thead>
            <tbody>
              ${rep.hops
                .map(
                  (hop) => `
                <tr>
                  <td class="mono">#${hop.hop}</td>
                  <td class="mono"><strong>${esc(hop.ip)}</strong></td>
                  <td><span class="badge ${hop.scope === "public" ? "ok" : hop.scope === "cgnat" || hop.scope === "private" ? "warn" : "muted"}">${esc(hop.scope.toUpperCase())}</span></td>
                  <td class="num-col">${hop.rttMs > 0 ? `${hop.rttMs.toFixed(1)} ms` : "-"}</td>
                  <td style="color:var(--text-secondary);">${esc(hop.note)}</td>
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
              (rec) => `
            <div class="advice-item">
              <div class="advice-left">
                <div class="icon-tile ${rep.doubleNat || rep.natGrade === "strict" ? "warn" : "ok"}">${rep.doubleNat || rep.natGrade === "strict" ? UI_ICONS.alert : UI_ICONS.check}</div>
                <div class="advice-desc">${esc(rec)}</div>
              </div>
            </div>
          `,
            )
            .join("")}
        </div>
      `
      }
    </div>
  `;

  container.querySelector("#btn-run-nat")?.addEventListener("click", h.onRunNAT);
}

function renderDomainSubView(container: HTMLElement, state: LabViewState, h: LabHandlers): void {
  const rep = state.domainReport;

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">单域名全链路体检（DNS + TLS 证书 + 双路径 + HTTP/3）</h3>
          <p class="card-desc">输入任意域名或 URL，一次排查 A/AAAA/CNAME/MX/NS/TXT 全记录、TLS 证书与中间人风险、代理 vs 物理直连分段耗时及 HTTP/3 (Alt-Svc) 支持。</p>
        </div>
      </div>

      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px;align-items:center;">
        <input class="input" id="inp-domain-target" value="${esc(state.domainTarget)}" placeholder="例如 github.com 或 https://api.openai.com" style="min-width:260px;" />
        ${["github.com", "api.openai.com", "www.baidu.com", "www.cloudflare.com"]
          .map((d) => `<button class="btn btn-sm preset-domain" data-domain="${esc(d)}">${esc(d)}</button>`)
          .join("")}
        <button class="btn btn-primary btn-sm" id="btn-inspect-domain" ${state.domainRunning ? "disabled" : ""}>
          ${state.domainRunning ? "体检中…" : "开始体检"}
        </button>
      </div>

      ${
        !rep
          ? `<div class="empty-state" style="padding:26px 12px;">${state.domainRunning ? "正在并发查询 DNS 记录、TLS 证书链与双路径 HTTP 耗时…" : "输入域名后点击「开始体检」查看全链路诊断详情"}</div>`
          : `
        <div class="notice-banner ${rep.tls.mitmHint ? "warn" : ""}" style="margin-bottom:14px;">
          <div><strong>${esc(rep.host)}:${rep.port}</strong> · ${esc(rep.summary)}</div>
          <span class="mono" style="font-size:11.5px;color:var(--text-muted);">${esc(fmtTime(rep.timestamp))}</span>
        </div>

        <div class="grid-2" style="margin-bottom:14px;">
          <div class="kpi-card-nested">
            <div class="card-header" style="margin-bottom:6px;">
              <h4 class="card-title">DNS 全记录解析</h4>
              ${rep.dns.isFakeIp ? `<span class="badge accent">Fake-IP</span>` : `<span class="mono" style="font-size:11.5px;color:var(--text-muted);">${rep.dns.lookupMs.toFixed(1)} ms</span>`}
            </div>
            <div class="kv-row"><span class="kv-k">IPv4 (A)</span><span class="kv-v mono">${esc(rep.dns.a.join(", ") || "-")}</span></div>
            <div class="kv-row"><span class="kv-k">IPv6 (AAAA)</span><span class="kv-v mono">${esc(rep.dns.aaaa.join(", ") || "-")}</span></div>
            <div class="kv-row"><span class="kv-k">CNAME</span><span class="kv-v mono">${esc(rep.dns.cname || "-")}</span></div>
            <div class="kv-row"><span class="kv-k">NS / MX</span><span class="kv-v mono">${esc([...(rep.dns.ns ?? []), ...(rep.dns.mx ?? [])].slice(0, 3).join(", ") || "-")}</span></div>
            <div class="kv-row"><span class="kv-k">TXT</span><span class="kv-v mono" style="font-size:11px;">${esc((rep.dns.txt ?? [])[0] || "-")}</span></div>
          </div>

          <div class="kpi-card-nested">
            <div class="card-header" style="margin-bottom:6px;">
              <h4 class="card-title">TLS 握手与证书链</h4>
              ${
                rep.tls.enabled
                  ? `<span class="badge ${rep.tls.verified && !rep.tls.mitmHint ? "ok" : "warn"}">${rep.tls.verified ? "校验通过" : "校验异常"}</span>`
                  : `<span class="badge muted">明文 HTTP</span>`
              }
            </div>
            ${
              !rep.tls.enabled
                ? `<div style="color:var(--text-muted);font-size:12px;">当前为 HTTP 明文目标，未启用 TLS。</div>`
                : `
              <div class="kv-row"><span class="kv-k">协议 / 套件</span><span class="kv-v mono">${esc(rep.tls.version || "-")} · ${esc(rep.tls.alpn || "http/1.1")}</span></div>
              <div class="kv-row"><span class="kv-k">证书主体 CN</span><span class="kv-v mono">${esc(rep.tls.subjectCn || "-")} (SAN ${rep.tls.sanCount})</span></div>
              <div class="kv-row"><span class="kv-k">签发机构</span><span class="kv-v">${esc(rep.tls.issuerOrg || "-")}</span></div>
              <div class="kv-row"><span class="kv-k">有效期至</span><span class="kv-v mono">${esc(rep.tls.notAfter || "-")} (剩余 ${rep.tls.daysRemaining} 天)</span></div>
              ${
                rep.tls.mitmHint || rep.tls.error
                  ? `<div style="margin-top:6px;font-size:12px;color:var(--warn);font-weight:600;">${esc(rep.tls.mitmHint || rep.tls.error)}</div>`
                  : ""
              }
            `
            }
          </div>
        </div>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>探测路径</th>
                <th>状态</th>
                <th>HTTP 协议</th>
                <th>HTTP/3 (Alt-Svc)</th>
                <th class="num-col">DNS</th>
                <th class="num-col">TCP</th>
                <th class="num-col">TLS</th>
                <th class="num-col">TTFB</th>
                <th class="num-col">总耗时</th>
                <th>远端 IP</th>
              </tr>
            </thead>
            <tbody>
              ${rep.probes
                .map(
                  (p) => `
                <tr>
                  <td><strong>${esc(p.label)}</strong></td>
                  <td>${p.success ? `<span class="badge ok">HTTP ${p.statusCode}</span>` : `<span class="badge danger">${esc(p.error || "失败")}</span>`}</td>
                  <td class="mono">${esc(p.protocol || "-")}</td>
                  <td>${p.supportsH3 ? `<span class="badge ok">支持 h3</span>` : `<span class="badge muted">未通告</span>`}</td>
                  <td class="num-col">${fmtMs(p.dnsMs)}</td>
                  <td class="num-col">${fmtMs(p.tcpMs)}</td>
                  <td class="num-col">${fmtMs(p.tlsMs)}</td>
                  <td class="num-col">${fmtMs(p.ttfbMs)}</td>
                  <td class="num-col"><strong>${fmtMs(p.totalMs)}</strong></td>
                  <td class="mono">${esc(p.remoteIp || "-")}</td>
                </tr>
              `,
                )
                .join("")}
            </tbody>
          </table>
        </div>
      `
      }
    </div>
  `;

  const inp = container.querySelector<HTMLInputElement>("#inp-domain-target");
  container.querySelectorAll<HTMLButtonElement>(".preset-domain").forEach((b) => {
    b.addEventListener("click", () => {
      if (inp && b.dataset.domain) inp.value = b.dataset.domain;
    });
  });
  container.querySelector("#btn-inspect-domain")?.addEventListener("click", () => {
    h.onInspectDomain(inp?.value.trim() || state.domainTarget);
  });
}

export function renderLabView(container: HTMLElement, state: LabViewState, h: LabHandlers): void {
  const groups: Array<{
    title: string;
    items: Array<{ id: LabSubTab; label: string; icon: string; colorVar: string }>;
  }> = [
    {
      title: "实时诊断",
      items: [
        { id: "monitor", label: "抖动监控 & MTR", icon: UI_ICONS.activity, colorVar: "var(--cyan)" },
        { id: "traffic", label: "进程实时流量", icon: UI_ICONS.bolt, colorVar: "var(--accent-text)" },
      ],
    },
    {
      title: "底层探测",
      items: [
        { id: "domain", label: "单域名体检", icon: UI_ICONS.globe, colorVar: "var(--accent-text)" },
        { id: "nat", label: "NAT 穿透检测", icon: UI_ICONS.shield, colorVar: "var(--purple)" },
        { id: "mtu", label: "Path MTU 探测", icon: UI_ICONS.layers, colorVar: "var(--purple)" },
        { id: "lan", label: "局域网 & ARP", icon: UI_ICONS.radar, colorVar: "var(--ok)" },
      ],
    },
    {
      title: "代理性能",
      items: [
        { id: "ports", label: "多代理端口测速", icon: UI_ICONS.bolt, colorVar: "var(--warn)" },
      ],
    },
  ];

  container.innerHTML = `
    <div class="master-detail">
      <aside class="subnav-panel" id="lab-subtabs">
        ${groups
          .map(
            (g) => `
          <div class="subnav-group">
            <div class="subnav-group-label">${esc(g.title)}</div>
            ${g.items
              .map(
                (t) => `
              <button class="subnav-item ${state.subTab === t.id ? "active" : ""}" data-sub="${t.id}">
                <span class="subnav-icon" style="color:${state.subTab === t.id ? "var(--accent-text)" : t.colorVar};">${t.icon}</span>
                <span>${esc(t.label)}</span>
              </button>
            `,
              )
              .join("")}
          </div>
        `,
          )
          .join("")}
      </aside>
      <div id="lab-sub-mount" style="min-width:0;"></div>
    </div>
  `;

  container.querySelectorAll<HTMLButtonElement>("#lab-subtabs .subnav-item").forEach((b) => {
    b.addEventListener("click", () => {
      const sub = b.dataset.sub as LabSubTab | undefined;
      if (sub) h.onSubTab(sub);
    });
  });

  const mount = container.querySelector<HTMLElement>("#lab-sub-mount");
  if (!mount) return;

  switch (state.subTab) {
    case "monitor":
      renderMonitorSubView(mount, state, h);
      break;
    case "traffic":
      renderTrafficSubView(mount, state, h);
      break;
    case "nat":
      renderNATSubView(mount, state, h);
      break;
    case "domain":
      renderDomainSubView(mount, state, h);
      break;
    case "mtu":
      renderMTUSubView(mount, state, h);
      break;
    case "lan":
      renderLANSubView(mount, state, h);
      break;
    case "ports":
      renderPortsSubView(mount, state, h);
      break;
  }
}
