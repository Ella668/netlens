import type { AWDLReport, AnalyzeOptions, BandAnalysis, RFCoexReport, WiFiReport, WiFiRoamSample } from "../mygo";
import { esc, fmtTime, scoreTone } from "./helpers";
import { UI_ICONS } from "./icons";
import { renderSpectrumChart } from "./spectrum";

export type WiFiSubTab = "spectrum" | "roam";

export interface RoamPin {
  room: string;
  timestamp: string;
  band: string;
  channel: number;
  channelWidth: number;
  bssid: string;
  rssi: number;
  snr: number;
  txRate: number;
}

export interface WiFiViewState {
  subTab: WiFiSubTab;
  selectedBand: "2.4GHz" | "5GHz" | "6GHz";
  options: AnalyzeOptions;
  awdlReport: AWDLReport | null;
  awdlChecking: boolean;
  rfCoexReport: RFCoexReport | null;
  roamRunning: boolean;
  roamDuration: number;
  roamSamples: WiFiRoamSample[];
  roamPins: RoamPin[];
}

export interface WiFiViewHandlers {
  onSubTab: (sub: WiFiSubTab) => void;
  onRescan: () => void;
  onOptionsChange: (opts: AnalyzeOptions) => void;
  onBandChange: (band: "2.4GHz" | "5GHz" | "6GHz") => void;
  onAction: (actionId: string, param: string) => void;
  onCheckAWDL: () => void;
  onStartRoam: (durationSec: number) => void;
  onStopRoam: () => void;
  onAddRoamPin: (room: string) => void;
  onClearRoamPins: () => void;
}

function awdlBadge(rep: AWDLReport | null, checking: boolean): { cls: string; text: string } {
  if (checking) return { cls: "accent", text: "A/B 探测中…" };
  if (!rep) return { cls: "muted", text: "未检测" };
  switch (rep.status) {
    case "aligned":
      return { cls: "ok", text: `已同频 Ch ${rep.awdlSocialChannel}` };
    case "negligible":
      return { cls: "ok", text: "影响极小 · 已忽略" };
    case "affected":
      return { cls: "warn", text: rep.impactLevel === "significant" ? "检测到明显干扰" : "检测到延迟波动" };
    default:
      return { cls: "muted", text: "暂不适用" };
  }
}

function renderAWDLSparkline(rep: AWDLReport): string {
  const base = rep.baseline.samplesMs ?? [];
  const act = rep.active.samplesMs ?? [];
  const n = Math.max(base.length, act.length);
  if (n === 0) return "";

  const width = 620;
  const height = 104;
  const padL = 34;
  const padR = 10;
  const padT = 14;
  const padB = 22;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const validVals = [...base, ...act].filter((v) => v >= 0);
  const maxVal = Math.max(25, ...validVals, 1);
  const ceilVal = Math.ceil(maxVal * 1.12);

  const toX = (i: number) => padL + (n <= 1 ? plotW / 2 : (i / (n - 1)) * plotW);
  const toY = (v: number) => {
    const clamped = Math.max(0, Math.min(ceilVal, v < 0 ? ceilVal : v));
    return padT + (1 - clamped / ceilVal) * plotH;
  };

  const buildPath = (arr: number[]) => {
    const pts: string[] = [];
    arr.forEach((v, i) => {
      if (v >= 0) {
        pts.push(`${pts.length === 0 ? "M" : "L"} ${toX(i).toFixed(1)} ${toY(v).toFixed(1)}`);
      }
    });
    return pts.join(" ");
  };

  const timeoutDots = act
    .map((v, i) =>
      v < 0
        ? `<circle cx="${toX(i).toFixed(1)}" cy="${padT + 3}" r="3" fill="#ef4444"><title>第 ${i + 1} 包超时/丢包</title></circle>`
        : "",
    )
    .join("");

  const midVal = Math.round(ceilVal / 2);

  return `
    <div class="awdl-sparkline-box">
      <div class="awdl-spark-legend">
        <span><span class="dot" style="background:#3b82f6;"></span>静默基准 (均值 ${rep.baseline.avgMs.toFixed(1)} ms)</span>
        <span><span class="dot" style="background:#f59e0b;"></span>隔空投送活跃 (均值 ${rep.active.avgMs.toFixed(1)} ms)</span>
        ${rep.active.lossPct > 0 ? `<span><span class="dot danger"></span>丢包超时</span>` : ""}
      </div>
      <svg viewBox="0 0 ${width} ${height}" style="width:100%;height:auto;display:block;">
        <line x1="${padL}" y1="${padT}" x2="${width - padR}" y2="${padT}" stroke="currentColor" stroke-opacity="0.08" stroke-dasharray="2 3" />
        <line x1="${padL}" y1="${(padT + plotH / 2).toFixed(1)}" x2="${width - padR}" y2="${(padT + plotH / 2).toFixed(1)}" stroke="currentColor" stroke-opacity="0.08" stroke-dasharray="2 3" />
        <line x1="${padL}" y1="${padT + plotH}" x2="${width - padR}" y2="${padT + plotH}" stroke="currentColor" stroke-opacity="0.18" />
        <text x="${padL - 5}" y="${padT + 4}" text-anchor="end" font-size="9" fill="currentColor" opacity="0.5">${ceilVal}ms</text>
        <text x="${padL - 5}" y="${(padT + plotH / 2 + 3).toFixed(1)}" text-anchor="end" font-size="9" fill="currentColor" opacity="0.5">${midVal}</text>
        <text x="${padL - 5}" y="${padT + plotH + 3}" text-anchor="end" font-size="9" fill="currentColor" opacity="0.5">0</text>
        <path d="${buildPath(base)}" fill="none" stroke="#3b82f6" stroke-width="1.6" stroke-opacity="0.88" />
        <path d="${buildPath(act)}" fill="none" stroke="#f59e0b" stroke-width="1.8" />
        ${timeoutDots}
        <text x="${padL}" y="${height - 5}" font-size="9" fill="currentColor" opacity="0.45">#1</text>
        <text x="${width - padR}" y="${height - 5}" text-anchor="end" font-size="9" fill="currentColor" opacity="0.45">#${n} (10Hz 序列)</text>
      </svg>
    </div>
  `;
}

function renderAWDLCard(
  awdl: AWDLReport | null,
  checking: boolean,
  band5: BandAnalysis,
  gatewayIP: string,
): string {
  const badge = awdlBadge(awdl, checking);
  const modeLabel =
    awdl?.interface.discoverableMode === "Everyone"
      ? "所有人"
      : awdl?.interface.discoverableMode === "Contacts Only"
        ? "仅限联系人"
        : awdl?.interface.discoverableMode === "Off"
          ? "已关闭接收"
          : "系统默认";

  let bodyHTML = `
    <p class="card-desc" style="margin:0;">
      通过对比「静默基准」与「主动唤醒隔空投送 (awdl0)」两种状态下的网关往返时延（A/B 探测，约 5 秒），判断本机当前无线信道是否受 AWDL 切频干扰。若影响微弱则自动忽略，不影响推荐评分。
    </p>
  `;

  if (awdl) {
    if (awdl.status === "aligned" || awdl.status === "not_applicable") {
      bodyHTML = `
        <div class="awdl-callout ok">
          <div style="min-width:0;">
            <div style="font-weight:600;margin-bottom:2px;">${esc(awdl.title)}</div>
            <div style="font-size:12px;color:var(--text-secondary);">${esc(awdl.summary)}</div>
          </div>
        </div>
      `;
    } else if (awdl.status === "negligible") {
      bodyHTML = `
        <div class="awdl-callout ok">
          <div style="min-width:0;">
            <div style="font-weight:600;margin-bottom:2px;">${esc(awdl.title)}</div>
            <div style="font-size:12px;color:var(--text-secondary);">${esc(awdl.summary)}</div>
          </div>
        </div>
        <div class="awdl-metrics">
          <div class="kpi-card-nested">
            <div class="kpi-head"><span>静默基准 (${esc(awdl.probeTarget)} · ${esc(awdl.probeMethod)})</span></div>
            <div class="kpi-main"><span class="kpi-value" style="font-size:18px;">${awdl.baseline.avgMs.toFixed(1)}</span><span class="kpi-unit">ms</span></div>
            <div class="subscore-meta">P95 ${awdl.baseline.p95Ms.toFixed(1)} ms · 抖动 ${awdl.baseline.jitterMs.toFixed(1)} ms</div>
          </div>
          <div class="kpi-card-nested">
            <div class="kpi-head"><span>隔空投送活跃期</span></div>
            <div class="kpi-main"><span class="kpi-value" style="font-size:18px;">${awdl.active.avgMs.toFixed(1)}</span><span class="kpi-unit">ms</span></div>
            <div class="subscore-meta">P95 ${awdl.active.p95Ms.toFixed(1)} ms · 丢包 ${awdl.active.lossPct.toFixed(1)}%</div>
          </div>
          <div class="kpi-card-nested">
            <div class="kpi-head"><span>awdl0 状态</span></div>
            <div class="kpi-main"><span class="kpi-value" style="font-size:18px;">${awdl.interface.active ? "活跃" : "待机"}</span></div>
            <div class="subscore-meta">接收设置: ${esc(modeLabel)} · 已忽略本次波动</div>
          </div>
        </div>
      `;
    } else if (awdl.status === "affected") {
      const combinedSummary = band5.awdlCoChannelNote || awdl.summary;
      bodyHTML = `
        <div class="awdl-callout warn">
          <div style="min-width:0;flex:1;">
            <div style="font-weight:650;margin-bottom:3px;">${esc(awdl.title)}</div>
            <div style="font-size:12px;color:var(--text-secondary);line-height:1.5;">${esc(combinedSummary)}</div>
          </div>
          ${gatewayIP ? `<button class="btn btn-sm" id="btn-awdl-router">打开路由器设置 Ch ${awdl.recommendedChannel || 149}</button>` : ""}
        </div>
        <div class="awdl-metrics">
          <div class="kpi-card-nested">
            <div class="kpi-head"><span>静默基准 (${esc(awdl.probeTarget)})</span></div>
            <div class="kpi-main"><span class="kpi-value" style="font-size:18px;">${awdl.baseline.avgMs.toFixed(1)}</span><span class="kpi-unit">ms</span></div>
            <div class="subscore-meta">P95 ${awdl.baseline.p95Ms.toFixed(1)} ms · 抖动 ${awdl.baseline.jitterMs.toFixed(1)} ms</div>
          </div>
          <div class="kpi-card-nested">
            <div class="kpi-head"><span>隔空投送活跃期</span></div>
            <div class="kpi-main"><span class="kpi-value" style="font-size:18px;color:var(--warn);">${awdl.active.avgMs.toFixed(1)}</span><span class="kpi-unit">ms</span></div>
            <div class="subscore-meta">P95 ${awdl.active.p95Ms.toFixed(1)} ms · 尖峰 ${awdl.active.spikeRatePct.toFixed(0)}% · 丢包 ${awdl.active.lossPct.toFixed(1)}%</div>
          </div>
          <div class="kpi-card-nested">
            <div class="kpi-head"><span>干扰增量 / 同频建议</span></div>
            <div class="kpi-main">
              <span class="kpi-value" style="font-size:18px;color:var(--accent-text);">Ch ${awdl.recommendedChannel || 149}</span>
              <span class="kpi-unit">${band5.awdlRecommendedWidth ? `${band5.awdlRecommendedWidth}MHz` : ""}</span>
            </div>
            <div class="subscore-meta">均值 ${awdl.deltaAvgMs >= 0 ? "+" : ""}${awdl.deltaAvgMs.toFixed(1)} ms · P95 ${awdl.deltaP95Ms >= 0 ? "+" : ""}${awdl.deltaP95Ms.toFixed(1)} ms · ${esc(modeLabel)}</div>
          </div>
        </div>
        ${renderAWDLSparkline(awdl)}
      `;
    }
  }

  return `
    <div class="card section-gap">
      <div class="card-header" style="margin-bottom:${awdl ? "12px" : "8px"};">
        <div>
          <h3 class="card-title">隔空投送 (AirDrop / AWDL) 信道干扰检测</h3>
          <p class="card-desc">当 Wi-Fi 与 AWDL 社交信道（Ch 149）不同频时，部分 Mac 在扫描或传输时会出现周期性跳 Ping 或丢包。</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;">
          <span class="badge ${badge.cls}">${esc(badge.text)}</span>
          <button class="btn btn-sm" id="btn-check-awdl" ${checking ? "disabled" : ""}>
            <span class="${checking ? "spin" : ""}" style="display:inline-flex;">${UI_ICONS.refresh}</span>
            <span>${checking ? "检测中…" : awdl ? "重新检测" : "检测隔空投送影响"}</span>
          </button>
        </div>
      </div>
      ${bodyHTML}
    </div>
  `;
}

function renderRFCoexStrip(rf: RFCoexReport | null): string {
  if (!rf) return "";
  const badgeCls = rf.status === "warning" ? "warn" : rf.status === "advisory" ? "accent" : rf.status === "clear" ? "ok" : "muted";
  const badgeText =
    rf.status === "warning"
      ? "疑似受干扰"
      : rf.status === "advisory"
        ? "共存提示"
        : rf.status === "clear"
          ? "免疫 / 正常"
          : "不适用";
  return `
    <div class="rf-coex-strip ${rf.affected ? "warn" : ""}">
      <div style="min-width:0;">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:2px;flex-wrap:wrap;">
          <strong>USB 3.0 / 蓝牙射频共存检测</strong>
          <span class="badge ${badgeCls}">${esc(badgeText)}</span>
          ${rf.usbDesenseActive ? `<span class="badge muted">SmartCCA USB 补偿活跃</span>` : ""}
          ${rf.bluetoothAudioInUse ? `<span class="badge muted">蓝牙音频活跃</span>` : ""}
        </div>
        <div style="color:var(--text-secondary);">${esc(rf.title)} · ${esc(rf.summary)}</div>
      </div>
    </div>
  `;
}

function renderRoamChartSVG(samples: WiFiRoamSample[]): string {
  if (samples.length === 0) {
    return `<div class="empty-state" style="padding:26px 12px;">点击「开始漫游追踪」后，拿着 Mac 在不同房间走动即可实时绘制 RSSI 与 Mesh 切换事件曲线</div>`;
  }
  const width = 880;
  const height = 220;
  const padL = 46;
  const padR = 20;
  const padT = 30;
  const padB = 28;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const maxN = Math.max(samples.length, 15);
  const xFor = (idx: number) => padL + (idx / Math.max(1, maxN - 1)) * plotW;
  const yForRSSI = (rssi: number) => {
    const clamped = Math.max(-95, Math.min(-25, rssi || -95));
    return padT + ((-25 - clamped) / (-25 - -95)) * plotH;
  };

  let gridSVG = "";
  for (const dbm of [-35, -55, -75, -90]) {
    const y = yForRSSI(dbm);
    gridSVG += `
      <line x1="${padL}" y1="${y.toFixed(1)}" x2="${width - padR}" y2="${y.toFixed(1)}"
            stroke="${dbm === -75 ? "#f59e0b" : "currentColor"}" stroke-opacity="${dbm === -75 ? "0.35" : "0.09"}" stroke-dasharray="2 3" />
      <text x="${padL - 7}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" font-size="10" fill="currentColor" opacity="0.55">${dbm}</text>`;
  }

  let pts: string[] = [];
  let dotsSVG = "";
  samples.forEach((s, i) => {
    const x = xFor(i);
    if (!s.connected || s.rssi === 0) {
      dotsSVG += `<circle cx="${x.toFixed(1)}" cy="${padT + plotH}" r="3.5" fill="#ef4444"><title>#${s.seq} 断开连接</title></circle>`;
      return;
    }
    const y = yForRSSI(s.rssi);
    pts.push(`${pts.length === 0 ? "M" : "L"} ${x.toFixed(1)} ${y.toFixed(1)}`);
    if (s.event) {
      const evColor = s.event.severity === "warn" ? "#f59e0b" : s.event.severity === "ok" ? "#22c55e" : "#3b82f6";
      dotsSVG += `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="4.5" fill="${evColor}" stroke="var(--surface)" stroke-width="1.5"><title>${esc(s.event.detail)}</title></circle>`;
    }
  });

  const last = samples[samples.length - 1];
  const lastDot =
    last && last.connected && last.rssi !== 0
      ? `<circle cx="${xFor(samples.length - 1).toFixed(1)}" cy="${yForRSSI(last.rssi).toFixed(1)}" r="3.8" fill="#3b82f6" />`
      : "";

  return `
    <svg viewBox="0 0 ${width} ${height}" style="width:100%;height:auto;display:block;">
      <g transform="translate(${padL}, 8)">
        <circle cx="6" cy="8" r="4" fill="#3b82f6" />
        <text x="14" y="12" font-size="10.5" font-weight="600" fill="#3b82f6">信号强度 (dBm)</text>
        <circle cx="122" cy="8" r="4" fill="#22c55e" />
        <text x="130" y="12" font-size="10.5" fill="currentColor" opacity="0.7">漫游 / 升频事件</text>
        <circle cx="236" cy="8" r="4" fill="#f59e0b" />
        <text x="244" y="12" font-size="10.5" fill="currentColor" opacity="0.7">粘滞 / 降频告警 (-75 dBm 警戒线)</text>
      </g>
      ${gridSVG}
      <line x1="${padL}" y1="${padT + plotH}" x2="${width - padR}" y2="${padT + plotH}" stroke="currentColor" stroke-opacity="0.18" />
      <path d="${pts.join(" ")}" fill="none" stroke="#3b82f6" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round" />
      ${dotsSVG}
      ${lastDot}
      <text x="${padL}" y="${height - 6}" font-size="9.5" fill="currentColor" opacity="0.5">#1</text>
      <text x="${width - padR}" y="${height - 6}" text-anchor="end" font-size="9.5" fill="currentColor" opacity="0.5">#${samples.length} (1.5s/点)</text>
    </svg>
  `;
}

function renderRoamSubView(container: HTMLElement, state: WiFiViewState, h: WiFiViewHandlers): void {
  const latest = state.roamSamples[state.roamSamples.length - 1];
  const events = state.roamSamples.filter((s) => s.event).map((s) => s.event!);

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Wi-Fi 漫游追踪与多房间信号走测（1.5s 实时采样）</h3>
          <p class="card-desc">直接读取当前连接状态（跳过高耗时全信道扫描），用于排查 Mesh/多路由「粘滞不切换」、5GHz 掉回 2.4GHz 与各房间信号死角。</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;">
          <select class="select" id="sel-roam-dur" ${state.roamRunning ? "disabled" : ""}>
            ${[60, 120, 300].map((d) => `<option value="${d}" ${state.roamDuration === d ? "selected" : ""}>${d} 秒</option>`).join("")}
          </select>
          ${
            state.roamRunning
              ? `<button class="btn btn-sm" id="btn-stop-roam" style="border-color:var(--danger);color:var(--danger);">停止追踪</button>`
              : `<button class="btn btn-primary btn-sm" id="btn-start-roam">开始漫游追踪</button>`
          }
        </div>
      </div>

      <div class="grid-4" style="margin-bottom:12px;">
        <div class="kpi-card-nested">
          <div class="kpi-head"><span>当前节点 BSSID</span></div>
          <div class="kpi-main"><span class="kpi-value" style="font-size:15px;">${esc(latest?.bssid || (latest?.connected ? "<隐私保护>" : "-"))}</span></div>
          <div class="subscore-meta">${latest?.connected ? `${esc(latest.band)} Ch ${latest.channel} (${latest.channelWidth}MHz)` : "未连接"}</div>
        </div>
        <div class="kpi-card-nested">
          <div class="kpi-head"><span>实时信号 / SNR</span></div>
          <div class="kpi-main">
            <span class="kpi-value" style="font-size:21px;color:${latest && latest.rssi >= -68 ? "var(--ok)" : latest && latest.rssi >= -75 ? "var(--warn)" : "var(--danger)"};">
              ${latest?.connected ? latest.rssi : "-"}
            </span>
            ${latest?.connected ? `<span class="kpi-unit">dBm</span>` : ""}
          </div>
          <div class="subscore-meta">底噪 ${latest?.noise || 0} dBm · SNR ${latest?.snr || 0} dB</div>
        </div>
        <div class="kpi-card-nested">
          <div class="kpi-head"><span>协商速率</span></div>
          <div class="kpi-main">
            <span class="kpi-value" style="font-size:21px;">${latest?.txRate ? latest.txRate.toFixed(0) : "-"}</span>
            ${latest?.txRate ? `<span class="kpi-unit">Mbps</span>` : ""}
          </div>
          <div class="subscore-meta">${esc(latest?.phyMode || "-")}</div>
        </div>
        <div class="kpi-card-nested">
          <div class="kpi-head"><span>粘滞 / 漫游状态</span></div>
          <div class="kpi-main">
            <span class="kpi-value" style="font-size:17px;color:${latest?.stickyWarn ? "var(--warn)" : "var(--ok)"};">
              ${latest?.stickyWarn ? "疑似粘滞" : state.roamRunning ? "正常跟踪" : "待机"}
            </span>
          </div>
          <div class="subscore-meta">已记录 ${events.length} 次切换/告警事件</div>
        </div>
      </div>

      ${renderRoamChartSVG(state.roamSamples)}

      <div style="display:flex;gap:8px;align-items:center;margin-top:12px;flex-wrap:wrap;">
        <input class="input" id="inp-roam-room" placeholder="输入房间/点位名称（如：客厅、主卧、书房）" style="max-width:260px;" />
        <button class="btn btn-sm" id="btn-add-roam-pin" ${latest?.connected ? "" : "disabled"}>记录当前点位信号</button>
        ${state.roamPins.length > 0 ? `<button class="btn btn-sm" id="btn-clear-roam-pins">清空打点 (${state.roamPins.length})</button>` : ""}
      </div>
    </div>

    ${
      state.roamPins.length > 0
        ? `
      <div class="card section-gap">
        <div class="card-header">
          <div>
            <h3 class="card-title">房间信号打点对比 (${state.roamPins.length} 个点位)</h3>
            <p class="card-desc">用于规划主路由与 Mesh 子节点摆放位置。</p>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>点位 / 房间</th>
                <th>时间</th>
                <th>频段 & 信道</th>
                <th>BSSID</th>
                <th class="num-col">RSSI</th>
                <th class="num-col">SNR</th>
                <th class="num-col">协商速率</th>
              </tr>
            </thead>
            <tbody>
              ${state.roamPins
                .map(
                  (p) => `
                <tr>
                  <td><strong>${esc(p.room)}</strong></td>
                  <td class="mono">${esc(fmtTime(p.timestamp))}</td>
                  <td class="mono">${esc(p.band)} Ch ${p.channel} (${p.channelWidth}MHz)</td>
                  <td class="mono" style="color:var(--text-secondary);">${esc(p.bssid || "-")}</td>
                  <td class="num-col" style="color:${p.rssi >= -65 ? "var(--ok)" : p.rssi >= -75 ? "var(--warn)" : "var(--danger)"};font-weight:650;">${p.rssi} dBm</td>
                  <td class="num-col">${p.snr} dB</td>
                  <td class="num-col">${p.txRate.toFixed(0)} Mbps</td>
                </tr>
              `,
                )
                .join("")}
            </tbody>
          </table>
        </div>
      </div>
    `
        : ""
    }

    <div class="card section-gap">
      <div class="card-header">
        <div>
          <h3 class="card-title">漫游与频段切换事件日志 (${events.length})</h3>
          <p class="card-desc">自动识别 Mesh BSSID 切换、5GHz↔2.4GHz 切频与粘滞客户端现象。</p>
        </div>
      </div>
      ${
        events.length === 0
          ? `<div class="empty-state" style="padding:18px;">暂未触发漫游或异常切换事件</div>`
          : `
        <div class="advice-list">
          ${events
            .slice()
            .reverse()
            .map(
              (ev) => `
            <div class="advice-item">
              <div class="advice-left">
                <span class="badge ${ev.severity === "warn" ? "warn" : ev.severity === "ok" ? "ok" : "accent"}">${esc(fmtTime(ev.timestamp))}</span>
                <div class="advice-desc" style="color:var(--text);">${esc(ev.detail)}</div>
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

  container.querySelector("#btn-start-roam")?.addEventListener("click", () => {
    const dur = Number(container.querySelector<HTMLSelectElement>("#sel-roam-dur")?.value ?? 120);
    h.onStartRoam(dur);
  });
  container.querySelector("#btn-stop-roam")?.addEventListener("click", h.onStopRoam);
  container.querySelector("#btn-add-roam-pin")?.addEventListener("click", () => {
    const room = container.querySelector<HTMLInputElement>("#inp-roam-room")?.value.trim() || `点位 #${state.roamPins.length + 1}`;
    h.onAddRoamPin(room);
  });
  container.querySelector("#btn-clear-roam-pins")?.addEventListener("click", h.onClearRoamPins);
}

export function renderWiFiView(
  container: HTMLElement,
  report: WiFiReport | null,
  state: WiFiViewState,
  gatewayIP: string,
  h: WiFiViewHandlers,
): void {
  const subNavHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;gap:12px;flex-wrap:wrap;">
      <div class="segmented" id="wifi-subtabs">
        <button class="seg-btn ${state.subTab === "spectrum" ? "active" : ""}" data-sub="spectrum">信道频谱与射频干扰</button>
        <button class="seg-btn ${state.subTab === "roam" ? "active" : ""}" data-sub="roam">漫游追踪 & 房间打点 ${state.roamRunning ? "(监控中)" : ""}</button>
      </div>
    </div>
  `;

  if (state.subTab === "roam") {
    container.innerHTML = `${subNavHTML}<div id="wifi-roam-mount"></div>`;
    container.querySelectorAll<HTMLButtonElement>("#wifi-subtabs .seg-btn").forEach((b) => {
      b.addEventListener("click", () => {
        const sub = b.dataset.sub as WiFiSubTab | undefined;
        if (sub) h.onSubTab(sub);
      });
    });
    const mount = container.querySelector<HTMLElement>("#wifi-roam-mount");
    if (mount) renderRoamSubView(mount, state, h);
    return;
  }

  if (!report) {
    container.innerHTML = `
      ${subNavHTML}
      <div class="card empty-state">
        <div class="icon-tile accent" style="margin:0 auto 12px;width:42px;height:42px;border-radius:12px;">${UI_ICONS.wifi}</div>
        <h3 style="margin:0 0 6px;font-size:15px;">暂无 Wi-Fi 扫描数据</h3>
        <p style="margin:0 0 16px;color:var(--text-secondary);">点击下方按钮单独扫描周边 Wi-Fi 信道与信号分布，或切换上方标签页进行实时漫游信号走测。</p>
        <button class="btn btn-primary btn-sm" id="btn-rescan-wifi">${UI_ICONS.refresh}<span>立即扫描 Wi-Fi</span></button>
      </div>
    `;
    container.querySelectorAll<HTMLButtonElement>("#wifi-subtabs .seg-btn").forEach((b) => {
      b.addEventListener("click", () => {
        const sub = b.dataset.sub as WiFiSubTab | undefined;
        if (sub) h.onSubTab(sub);
      });
    });
    container.querySelector("#btn-rescan-wifi")?.addEventListener("click", h.onRescan);
    return;
  }

  const iface = report.interface;
  const activeAnalysis: BandAnalysis =
    state.selectedBand === "2.4GHz"
      ? report.band24
      : state.selectedBand === "6GHz" && report.band6
        ? report.band6
        : report.band5;

  const apsInBand = report.networks.filter((n) => n.band === state.selectedBand);

  container.innerHTML = `
    ${subNavHTML}
    ${
      report.locationRedacted
        ? `
      <div class="notice-banner">
        <div>
          <strong>macOS 定位权限未授权（当前处于隐私保护模式）</strong>
          <div style="font-size:12px;color:var(--text-secondary);">
            CoreWLAN 已准确采集周边 ${report.networks.length} 个热点的信道、频宽与信号强度，信道评分完全准确；授权定位服务后可额外显示完整 SSID 与 BSSID。
          </div>
        </div>
        <button class="btn btn-sm" id="btn-loc-perm">打开定位设置</button>
      </div>
    `
        : ""
    }

    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">当前无线链路状态 (${esc(iface.interfaceName || "en0")})</h3>
          <p class="card-desc">${esc(report.linkSummary)}</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;">
          <span class="badge ${iface.connected ? "ok" : "warn"}">${esc(report.linkRating)}</span>
          <button class="btn btn-sm" id="btn-rescan-wifi">${UI_ICONS.refresh}<span>重新扫描 Wi-Fi</span></button>
          ${gatewayIP ? `<button class="btn btn-sm" id="btn-open-router-wifi">路由器后台</button>` : ""}
        </div>
      </div>

      <div class="grid-4">
        <div class="kpi-card-nested">
          <div class="kpi-head"><span>当前频段与信道</span></div>
          <div class="kpi-main">
            <span class="kpi-value" style="font-size:22px;">${iface.connected ? `Ch ${iface.channel}` : "-"}</span>
            <span class="kpi-unit">${esc(iface.band || "-")}</span>
          </div>
          <div class="subscore-meta">${iface.channelWidth || 0} MHz · 国家码 ${esc(iface.countryCode || "CN")}</div>
        </div>
        <div class="kpi-card-nested">
          <div class="kpi-head"><span>信号 / 底噪</span></div>
          <div class="kpi-main">
            <span class="kpi-value" style="font-size:22px;">${iface.rssi || 0}</span>
            <span class="kpi-unit">dBm</span>
          </div>
          <div class="subscore-meta">底噪 ${iface.noise || 0} dBm · 信噪比 SNR ${iface.snr || 0} dB</div>
        </div>
        <div class="kpi-card-nested">
          <div class="kpi-head"><span>物理协商速率</span></div>
          <div class="kpi-main">
            <span class="kpi-value" style="font-size:22px;">${iface.txRate ? `${iface.txRate.toFixed(0)}` : "-"}</span>
            <span class="kpi-unit">Mbps</span>
          </div>
          <div class="subscore-meta">${esc(iface.phyMode || "-")}${iface.mcs ? ` · MCS ${iface.mcs}` : ""}</div>
        </div>
        <div class="kpi-card-nested">
          <div class="kpi-head"><span>最佳信道建议</span></div>
          <div class="kpi-main">
            <span class="kpi-value" style="font-size:22px;color:var(--ok);">Ch ${activeAnalysis.bestChannel}</span>
            <span class="kpi-unit">${activeAnalysis.bestScore}/100</span>
          </div>
          <div class="subscore-meta">${activeAnalysis.interferenceReduction > 0 ? `预计降噪 ${activeAnalysis.interferenceReduction}%` : "当前频段洁净度最佳"}</div>
        </div>
      </div>
    </div>

    ${renderAWDLCard(state.awdlReport, state.awdlChecking, report.band5, gatewayIP)}
    ${renderRFCoexStrip(state.rfCoexReport)}

    <div class="card section-gap">
      <div class="card-header" style="flex-wrap:wrap;">
        <div>
          <h3 class="card-title">信道频谱占用与干扰分布（共发现 ${report.networks.length} 个热点）</h3>
          <p class="card-desc">${esc(activeAnalysis.summary)}</p>
        </div>
        <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
          <div class="segmented" id="band-switch">
            <button class="seg-btn ${state.selectedBand === "5GHz" ? "active" : ""}" data-band="5GHz">5GHz (${report.band5.apCount})</button>
            <button class="seg-btn ${state.selectedBand === "2.4GHz" ? "active" : ""}" data-band="2.4GHz">2.4GHz (${report.band24.apCount})</button>
            ${report.band6 ? `<button class="seg-btn ${state.selectedBand === "6GHz" ? "active" : ""}" data-band="6GHz">6GHz (${report.band6.apCount})</button>` : ""}
          </div>

          ${
            state.selectedBand === "5GHz"
              ? `
            <div class="segmented" id="width-switch">
              ${[20, 40, 80, 160]
                .map(
                  (w) => `<button class="seg-btn ${(state.options.targetWidth5G || report.band5.targetWidth) === w ? "active" : ""}" data-width="${w}">${w}MHz</button>`,
                )
                .join("")}
            </div>
            <label class="mac-switch">
              <input type="checkbox" id="chk-dfs" ${state.options.includeDFS ? "checked" : ""} />
              <span class="mac-switch-track"></span>
              <span>包含 DFS 雷达信道</span>
            </label>
          `
              : ""
          }
          <label class="mac-switch" title="勾选后将同信道、信号良好的热点（-75 dBm 及以上）视为自家多路由/中继节点并排除干扰扣分">
            <input type="checkbox" id="chk-mesh" ${state.options.meshRepeaterMode ? "checked" : ""} />
            <span class="mac-switch-track"></span>
            <span>多路由 / 中继模式</span>
          </label>
        </div>
      </div>

      <div id="spectrum-mount"></div>

      <div class="grid-3" style="margin-top:14px;">
        ${activeAnalysis.topRecommendations
          .map(
            (rec, idx) => `
          <div class="rec-card ${idx === 0 ? "best" : ""}">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
              <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
                <span class="badge ${idx === 0 ? "ok" : "muted"}">${idx === 0 ? "首选推荐" : `备选 #${idx + 1}`}</span>
                ${rec.awdlPreferred ? `<span class="badge purple">隔空投送同频</span>` : ""}
              </div>
              <span class="mono" style="font-weight:700;color:var(--${scoreTone(rec.score)});">${rec.score} / 100 分</span>
            </div>
            <div class="rec-ch">信道 ${rec.channel} <span style="font-size:13px;font-weight:500;color:var(--text-secondary);">(${rec.width} MHz)</span></div>
            <div class="seg-bar" style="margin:8px 0 6px;height:4px;">
              <span class="seg-part" style="width:${Math.max(4, rec.score)}%;background:var(--${scoreTone(rec.score)});"></span>
              <span class="seg-part" style="width:${Math.max(0, 100 - rec.score)}%;background:var(--surface-control);"></span>
            </div>
            <div style="font-size:11.5px;color:var(--text-secondary);">
              ${esc(rec.note)} · 同频 ${rec.coChannelAPs} / 重叠 ${rec.overlapAPs}
              ${rec.isDfs ? ` · <span style="color:var(--warn);font-weight:600;">DFS</span>` : ""}
              ${rec.isCurrent ? ` · <span style="color:var(--accent-text);font-weight:600;">当前使用中</span>` : ""}
            </div>
          </div>
        `,
          )
          .join("")}
      </div>
    </div>

    <div class="card section-gap">
      <div class="card-header">
        <div>
          <h3 class="card-title">周边 Wi-Fi 热点明细（${esc(state.selectedBand)} · ${apsInBand.length} 个）</h3>
          <p class="card-desc">已自动识别并排除自身当前连接的路由器以及同信道自家中继/Mesh 节点，避免在多路由组网下误判为同频干扰。</p>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>SSID 名称</th>
              <th>BSSID</th>
              <th class="num-col">信道</th>
              <th class="num-col">频宽</th>
              <th class="num-col">RSSI</th>
              <th class="num-col">底噪</th>
              <th>安全协议</th>
              <th>标记</th>
            </tr>
          </thead>
          <tbody>
            ${
              apsInBand.length === 0
                ? `<tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:18px;">该频段暂未扫描到热点</td></tr>`
                : apsInBand
                    .map(
                      (ap) => `
                  <tr>
                    <td>
                      <span style="display:inline-flex;align-items:center;gap:8px;">
                        <span class="dot ${ap.isSelf ? "accent" : ap.isMeshSibling ? "ok" : "muted"}"></span>
                        <strong>${esc(ap.ssid || (report.locationRedacted ? "<受隐私保护隐藏>" : "<隐藏网络>"))}</strong>
                      </span>
                    </td>
                    <td class="mono" style="color:var(--text-secondary);">${esc(ap.bssid || "-")}</td>
                    <td class="num-col">Ch ${ap.channel}</td>
                    <td class="num-col">${ap.channelWidth} MHz</td>
                    <td class="num-col" style="color:${ap.rssi >= -60 ? "var(--ok)" : ap.rssi >= -75 ? "var(--warn)" : "var(--text-secondary)"};">${ap.rssi} dBm</td>
                    <td class="num-col">${ap.noise || "-"} dBm</td>
                    <td>${esc(ap.security || "-")}</td>
                    <td>${
                      ap.isSelf
                        ? `<span class="badge accent">当前连接 AP</span>`
                        : ap.isMeshSibling
                          ? `<span class="badge ok" title="${esc(ap.siblingReason || "同信道自家中继/Mesh 节点")}">自家中继 / Mesh</span>`
                          : `<span class="badge muted">邻近干扰源</span>`
                    }</td>
                  </tr>
                `,
                    )
                    .join("")
            }
          </tbody>
        </table>
      </div>
    </div>
  `;

  const mount = container.querySelector<HTMLElement>("#spectrum-mount");
  if (mount) {
    renderSpectrumChart(mount, report, state.selectedBand);
  }

  container.querySelectorAll<HTMLButtonElement>("#wifi-subtabs .seg-btn").forEach((b) => {
    b.addEventListener("click", () => {
      const sub = b.dataset.sub as WiFiSubTab | undefined;
      if (sub) h.onSubTab(sub);
    });
  });

  container.querySelector("#btn-rescan-wifi")?.addEventListener("click", h.onRescan);
  container.querySelector("#btn-check-awdl")?.addEventListener("click", h.onCheckAWDL);
  container.querySelector("#btn-awdl-router")?.addEventListener("click", () => h.onAction("open_router", gatewayIP));
  container.querySelector("#btn-loc-perm")?.addEventListener("click", () => h.onAction("open_location_settings", ""));
  container.querySelector("#btn-open-router-wifi")?.addEventListener("click", () => h.onAction("open_router", gatewayIP));

  container.querySelectorAll<HTMLButtonElement>("#band-switch .seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const b = btn.dataset.band as "2.4GHz" | "5GHz" | "6GHz";
      if (b) h.onBandChange(b);
    });
  });

  container.querySelectorAll<HTMLButtonElement>("#width-switch .seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const w = Number(btn.dataset.width);
      if (w) h.onOptionsChange({ ...state.options, targetWidth5G: w });
    });
  });

  const chkDFS = container.querySelector<HTMLInputElement>("#chk-dfs");
  chkDFS?.addEventListener("change", () => {
    h.onOptionsChange({ ...state.options, includeDFS: chkDFS.checked });
  });

  const chkMesh = container.querySelector<HTMLInputElement>("#chk-mesh");
  chkMesh?.addEventListener("change", () => {
    h.onOptionsChange({ ...state.options, meshRepeaterMode: chkMesh.checked });
  });
}
