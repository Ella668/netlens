import type {
  DiscoveredProxyPort,
  JitterSample,
  LANScanReport,
  MTRReport,
  MTUReport,
  ProxyPortBenchReport,
  ProxyPortSpec,
} from "../mygo";
import { esc, fmtMs, fmtTime } from "./helpers";
import { UI_ICONS } from "./icons";

export type LabSubTab = "monitor" | "mtu" | "lan" | "ports";

export interface LabViewState {
  subTab: LabSubTab;
  // Jitter monitor
  monitorRunning: boolean;
  monitorDuration: number;
  samples: JitterSample[];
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

export function renderLabView(container: HTMLElement, state: LabViewState, h: LabHandlers): void {
  const groups: Array<{
    title: string;
    items: Array<{ id: LabSubTab; label: string; icon: string; colorVar: string }>;
  }> = [
    {
      title: "实时诊断",
      items: [
        { id: "monitor", label: "抖动监控 & MTR", icon: UI_ICONS.activity, colorVar: "var(--cyan)" },
      ],
    },
    {
      title: "底层探测",
      items: [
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
