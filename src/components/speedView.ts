import type {
  LANSpeedOptions,
  LANSpeedReport,
  LANSpeedServerInfo,
  SpeedResult,
  VPSBenchOptions,
  VPSBenchProgress,
  VPSBenchReport,
  VPSNodeSpec,
} from "../mygo";
import { esc, fmtMs, fmtTime } from "./helpers";
import { UI_ICONS } from "./icons";

export type SpeedSubTab = "nq" | "vps" | "lan";

export interface SpeedViewState {
  subTab: SpeedSubTab;
  runningDefault: boolean;
  runningBypass: boolean;
  defaultResult: SpeedResult | null;
  bypassResult: SpeedResult | null;
  // Multi-VPS benchmark
  vpsNodes: VPSNodeSpec[];
  vpsKeyPath: string;
  vpsOptions: Omit<VPSBenchOptions, "nodes">;
  vpsRunning: boolean;
  vpsProgress: VPSBenchProgress;
  vpsReport: VPSBenchReport | null;
  // LAN internal throughput
  lanServerPort: number;
  lanServerInfo: LANSpeedServerInfo | null;
  lanOptions: LANSpeedOptions;
  lanRunning: boolean;
  lanReport: LANSpeedReport | null;
}

export interface SpeedViewHandlers {
  onSubTab: (sub: SpeedSubTab) => void;
  onRunDefault: () => void;
  onRunBypass: () => void;
  onRunVPSBench: () => void;
  onAddVPSNode: (node: VPSNodeSpec) => void;
  onRemoveVPSNode: (idx: number) => void;
  onUpdateVPSNodePassword: (idx: number, password: string) => void;
  onClearVPSNodes: () => void;
  onUpdateVPSKeyPath: (keyPath: string) => void;
  onUpdateVPSOptions: (patch: Partial<Omit<VPSBenchOptions, "nodes">>) => void;
  onCopyVPSMarkdown: () => void;
  onExportVPSMarkdown: () => void;
  onStartLANServer: (port: number) => void;
  onStopLANServer: () => void;
  onRunLANSpeed: (opts: LANSpeedOptions) => void;
}

const NODE_COLORS = ["#3b82f6", "#22c55e", "#f59e0b", "#a78bfa", "#ec4899", "#06b6d4"];

function renderSpeedCard(
  title: string,
  desc: string,
  res: SpeedResult | null,
  running: boolean,
  btnId: string,
  btnLabel: string,
  iconTone: string,
): string {
  const maxBw = res ? Math.max(100, res.downloadMbps, res.uploadMbps, 1) : 100;
  const dlPct = res ? Math.max(6, Math.min(100, (res.downloadMbps / maxBw) * 100)) : 0;
  const ulPct = res && res.uploadMbps > 0 ? Math.max(6, Math.min(100, (res.uploadMbps / maxBw) * 100)) : 0;
  const rpmPct = res ? Math.max(6, Math.min(100, (res.responsivenessRpm / 1200) * 100)) : 0;
  const rpmColor = !res
    ? "var(--accent)"
    : res.responsivenessRpm >= 300
      ? "var(--ok)"
      : res.responsivenessRpm >= 150
        ? "var(--warn)"
        : "var(--danger)";

  return `
    <div class="card">
      <div class="card-header">
        <div style="display:flex;align-items:flex-start;gap:11px;">
          <div class="icon-tile ${iconTone}">${UI_ICONS.bolt}</div>
          <div style="min-width:0;">
            <h3 class="card-title">${esc(title)}</h3>
            <p class="card-desc">${esc(desc)}</p>
          </div>
        </div>
        <button class="btn btn-primary btn-sm" id="${btnId}" ${running ? "disabled" : ""}>
          ${running ? "测速中 (约 5-10 秒)…" : esc(btnLabel)}
        </button>
      </div>

      <div class="card-body-fill">
      ${
        !res
          ? `<div class="empty-state" style="padding:28px 12px;">点击右上角按钮开始测试真实带宽与高负载响应性 (RPM)</div>`
          : res.error
            ? `<div class="notice-banner warn"><span>测速失败：${esc(res.error)}</span></div>`
            : `
          <div class="grid-3" style="margin-top:4px;">
            <div class="kpi-card-nested">
              <div class="kpi-head"><span><span class="dot ok" style="margin-right:6px;"></span>下行吞吐</span></div>
              <div class="kpi-main">
                <span class="kpi-value" style="font-size:22px;">${res.downloadMbps.toFixed(1)}</span>
                <span class="kpi-unit">Mbps</span>
              </div>
              <div class="seg-bar" style="height:4px;">
                <span class="seg-part" style="width:${dlPct.toFixed(1)}%;background:var(--ok);"></span>
                <span class="seg-part" style="width:${(100 - dlPct).toFixed(1)}%;background:var(--surface-control);"></span>
              </div>
            </div>
            <div class="kpi-card-nested">
              <div class="kpi-head"><span><span class="dot accent" style="margin-right:6px;"></span>上行吞吐</span></div>
              <div class="kpi-main">
                <span class="kpi-value" style="font-size:22px;">${res.uploadMbps > 0 ? res.uploadMbps.toFixed(1) : "仅下行"}</span>
                ${res.uploadMbps > 0 ? `<span class="kpi-unit">Mbps</span>` : ""}
              </div>
              <div class="seg-bar" style="height:4px;">
                <span class="seg-part" style="width:${ulPct.toFixed(1)}%;background:var(--accent);"></span>
                <span class="seg-part" style="width:${(100 - ulPct).toFixed(1)}%;background:var(--surface-control);"></span>
              </div>
            </div>
            <div class="kpi-card-nested">
              <div class="kpi-head"><span><span class="dot" style="background:${rpmColor};margin-right:6px;"></span>负载响应性</span></div>
              <div class="kpi-main">
                <span class="kpi-value" style="font-size:22px;color:${rpmColor};">${res.responsivenessRpm.toFixed(0)}</span>
                <span class="kpi-unit">RPM</span>
              </div>
              <div class="seg-bar" style="height:4px;">
                <span class="seg-part" style="width:${rpmPct.toFixed(1)}%;background:${rpmColor};"></span>
                <span class="seg-part" style="width:${(100 - rpmPct).toFixed(1)}%;background:var(--surface-control);"></span>
              </div>
            </div>
          </div>
          <div style="margin-top:12px;display:flex;flex-wrap:wrap;gap:8px;align-items:center;">
            <span class="badge ${res.responsivenessRpm >= 300 ? "ok" : res.responsivenessRpm >= 150 ? "warn" : "danger"}">
              缓冲膨胀评级：${esc(res.bufferbloatGrade)}
            </span>
            <span class="badge muted">空载基准 RTT：${res.baseRttMs > 0 ? `${res.baseRttMs.toFixed(1)} ms` : "-"}</span>
            <span class="badge muted">接口：${esc(res.interfaceName || "-")}</span>
            <span class="badge muted">时间：${esc(fmtTime(res.timestamp))}</span>
          </div>
          <p style="font-size:12px;color:var(--text-secondary);margin:10px 0 0;">${esc(res.note)}</p>
        `
      }
      </div>
    </div>
  `;
}

function renderThroughputChartSVG(rep: VPSBenchReport): string {
  const active = rep.results.filter((r) => (r.download1.seriesMbps?.length ?? 0) > 0);
  if (active.length === 0) {
    return `<div class="empty-state" style="padding:18px 12px;">暂无逐秒下行吞吐序列（可取消勾选「仅 Ping+TCP」并确认 SSH 公钥连通后重测）</div>`;
  }

  const width = 880;
  const height = 220;
  const padL = 48;
  const padR = 20;
  const padT = 34;
  const padB = 28;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const baseY = padT + plotH;

  let maxVal = 10;
  let maxSecs = 2;
  for (const r of active) {
    const ser = r.download1.seriesMbps ?? [];
    maxSecs = Math.max(maxSecs, ser.length);
    for (const v of ser) maxVal = Math.max(maxVal, v);
  }
  maxVal = Math.ceil(maxVal / 5) * 5;
  if (maxVal < 5) maxVal = 5;

  const xFor = (idx: number) => padL + (idx / Math.max(1, maxSecs - 1)) * plotW;
  const yFor = (mbps: number) => padT + (1 - Math.min(mbps, maxVal) / maxVal) * plotH;

  let gridSVG = "";
  for (let i = 0; i <= 4; i++) {
    const val = (maxVal / 4) * i;
    const y = yFor(val);
    gridSVG += `
      <line x1="${padL}" y1="${y.toFixed(1)}" x2="${width - padR}" y2="${y.toFixed(1)}"
            stroke="currentColor" stroke-opacity="0.09" stroke-width="1" stroke-dasharray="2 3" />
      <text x="${padL - 8}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" font-size="10" fill="currentColor" opacity="0.55">
        ${val.toFixed(0)}
      </text>`;
  }

  let legendSVG = "";
  let linesSVG = "";
  active.forEach((r, nIdx) => {
    const color = NODE_COLORS[nIdx % NODE_COLORS.length]!;
    const ser = r.download1.seriesMbps ?? [];
    const lx = padL + nIdx * 155;
    legendSVG += `
      <circle cx="${lx}" cy="16" r="4" fill="${color}" />
      <text x="${lx + 9}" y="20" font-size="11" font-weight="600" fill="${color}">${esc(r.spec.name)} (${r.download1.avgMbps.toFixed(1)}M)</text>`;

    const pts = ser.map((v, i) => ({ x: xFor(i), y: yFor(v) }));
    if (pts.length > 0) {
      const d = pts.map((p, i) => `${i === 0 ? "M" : "L"} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(" ");
      linesSVG += `<path d="${d}" fill="none" stroke="${color}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" />`;
      for (const p of pts) {
        linesSVG += `<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="2.6" fill="${color}" />`;
      }
    }
  });

  return `
    <svg viewBox="0 0 ${width} ${height}" width="100%" style="display:block;overflow:visible;">
      ${legendSVG}
      <text x="10" y="${padT + 10}" font-size="9.5" fill="currentColor" opacity="0.55">Mbps</text>
      ${gridSVG}
      <line x1="${padL}" y1="${baseY}" x2="${width - padR}" y2="${baseY}" stroke="currentColor" stroke-opacity="0.18" />
      ${linesSVG}
      <text x="${padL}" y="${height - 6}" font-size="10" fill="currentColor" opacity="0.5">1s</text>
      <text x="${(padL + plotW / 2).toFixed(1)}" y="${height - 6}" text-anchor="middle" font-size="10" fill="currentColor" opacity="0.5">单流下行逐秒吞吐稳定性 (两轮均值)</text>
      <text x="${width - padR}" y="${height - 6}" text-anchor="end" font-size="10" fill="currentColor" opacity="0.5">${maxSecs}s</text>
    </svg>
  `;
}

function gradeBadgeClass(grade: string): string {
  if (grade === "优秀" || grade === "良好") return "ok";
  if (grade === "一般") return "warn";
  return "danger";
}

function renderVPSBenchSubView(container: HTMLElement, state: SpeedViewState, h: SpeedViewHandlers): void {
  const rep = state.vpsReport;
  const opts = state.vpsOptions;
  const egressIPs = rep ? Array.from(new Set(rep.results.map((r) => r.directClientIp).filter(Boolean))) : [];

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div style="display:flex;align-items:flex-start;gap:11px;">
          <div class="icon-tile purple">${UI_ICONS.bolt}</div>
          <div>
            <h3 class="card-title">多 VPS 节点直连测速与稳定性对比</h3>
            <p class="card-desc">绕过本机 TUN 代理，从物理网卡交错直测多台 VPS 的 ICMP 丢包/抖动/毛刺、TCP 建连、单流/4并发下行（含前半 vs 后半段衰减）与上行带宽。</p>
          </div>
        </div>
        <div style="display:flex;gap:8px;align-items:center;">
          <button class="btn btn-sm" id="btn-vps-clear" ${state.vpsRunning || state.vpsNodes.length === 0 ? "disabled" : ""}>清空节点</button>
          <button class="btn btn-primary btn-sm" id="btn-vps-run" ${state.vpsRunning || state.vpsNodes.length === 0 ? "disabled" : ""}>
            ${state.vpsRunning ? "对比测速中…" : "开始多机对比测速"}
          </button>
        </div>
      </div>

      <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:12px;">
        <label class="mac-switch" title="绑定物理网卡 (en0) 与物理源 IP，避免被 Loon / Clash TUN 代理劫持">
          <input type="checkbox" id="chk-vps-bypass" ${opts.bypassProxy ? "checked" : ""} ${state.vpsRunning ? "disabled" : ""} />
          <span class="mac-switch-track"></span>
          <span>绕过代理直连（物理网卡）</span>
        </label>

        <span style="font-size:12px;color:var(--text-secondary);margin-left:6px;">Ping 包数：</span>
        <select class="select" id="sel-vps-pings" ${state.vpsRunning ? "disabled" : ""}>
          ${[30, 60].map((n) => `<option value="${n}" ${opts.pingCount === n ? "selected" : ""}>${n} 包 (2 轮交错)</option>`).join("")}
        </select>

        <span style="font-size:12px;color:var(--text-secondary);">单轮测速：</span>
        <select class="select" id="sel-vps-dur" ${state.vpsRunning ? "disabled" : ""}>
          ${[8, 12].map((n) => `<option value="${n}" ${opts.streamDurationSec === n ? "selected" : ""}>${n} 秒</option>`).join("")}
        </select>

        <label class="toggle-label">
          <input type="checkbox" id="chk-vps-multi" ${opts.includeMultiStream ? "checked" : ""} ${state.vpsRunning || opts.skipBandwidth ? "disabled" : ""} />
          <span>4 并发下行</span>
        </label>
        <label class="toggle-label">
          <input type="checkbox" id="chk-vps-upload" ${opts.includeUpload ? "checked" : ""} ${state.vpsRunning || opts.skipBandwidth ? "disabled" : ""} />
          <span>上行测试</span>
        </label>
        <label class="toggle-label">
          <input type="checkbox" id="chk-vps-skipbw" ${opts.skipBandwidth ? "checked" : ""} ${state.vpsRunning ? "disabled" : ""} />
          <span>仅 Ping+TCP（不走 SSH）</span>
        </label>
      </div>

      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:8px;">
        <span style="font-size:12px;color:var(--text-secondary);">SSH 私钥：</span>
        <input class="input mono" id="inp-vps-key" value="${esc(state.vpsKeyPath)}" placeholder="私钥文件路径，如 ~/.ssh/id_ed25519（可选）" style="width:255px;" ${state.vpsRunning ? "disabled" : ""} />
        <span style="font-size:12px;color:var(--text-secondary);margin-left:4px;">添加节点：</span>
        <input class="input" id="inp-node-name" placeholder="名称 (如 jp2)" style="width:86px;" ${state.vpsRunning ? "disabled" : ""} />
        <input class="input mono" id="inp-node-host" placeholder="IP 或域名" style="width:142px;" ${state.vpsRunning ? "disabled" : ""} />
        <input class="input mono" id="inp-node-user" value="root" placeholder="用户" style="width:62px;" ${state.vpsRunning ? "disabled" : ""} />
        <input class="input mono" id="inp-node-ssh" type="number" value="22" title="SSH 端口" style="width:68px;" ${state.vpsRunning ? "disabled" : ""} />
        <input class="input mono" id="inp-node-tcp" type="number" value="443" title="TCP 建连探测端口" style="width:64px;" ${state.vpsRunning ? "disabled" : ""} />
        <select class="select" id="inp-node-auth" ${state.vpsRunning ? "disabled" : ""}>
          <option value="key">密钥登录</option>
          <option value="password">密码登录</option>
        </select>
        <input class="input" id="inp-node-pass" type="password" placeholder="SSH 密码（密码模式填写）" style="width:170px;display:none;" ${state.vpsRunning ? "disabled" : ""} />
        <button class="btn btn-sm" id="btn-vps-add" ${state.vpsRunning ? "disabled" : ""}>添加节点</button>
      </div>
      <div style="font-size:11.5px;color:var(--text-muted);margin-bottom:10px;">
        支持 SSH 密钥与用户名+密码双模式（密码仅保存在当前内存会话中，不写入磁盘）
      </div>

      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
        ${
          state.vpsNodes.length === 0
            ? `<span class="badge warn">请先添加至少一个 VPS 节点</span>`
            : state.vpsNodes
                .map((n, idx) => {
                  const isPwd = n.authType === "password";
                  return `
                <span class="badge ${isPwd ? "purple" : "accent"}" style="gap:6px;">
                  <strong>${esc(n.name)}</strong> · ${esc(n.user)}@${esc(n.host)}:${n.sshPort} (TCP:${n.tcpPort})
                  <span style="opacity:0.85;">[${isPwd ? "密码" : "密钥"}]</span>
                  ${
                    isPwd
                      ? `<input type="password" class="input vps-node-pass-inline" data-idx="${idx}" value="${esc(n.password ?? "")}" placeholder="输入密码" ${state.vpsRunning ? "disabled" : ""} style="width:105px;height:20px;padding:1px 6px;font-size:11px;" />`
                      : ""
                  }
                  <button class="remove-vps-node" data-idx="${idx}" ${state.vpsRunning ? "disabled" : ""} style="border:none;background:none;color:inherit;cursor:pointer;padding:0 2px;font-weight:700;">×</button>
                </span>
              `;
                })
                .join("")
        }
      </div>

      ${
        state.vpsRunning
          ? `
        <div class="progress-bar-wrap" style="margin-top:14px;margin-bottom:0;">
          <div class="progress-head">
            <span id="vps-progress-text">${esc(state.vpsProgress.detail || "正在初始化测速…")}</span>
            <span class="mono" id="vps-progress-pct">${state.vpsProgress.percent}%</span>
          </div>
          <div class="progress-track">
            <div class="progress-fill" id="vps-progress-fill" style="width:${state.vpsProgress.percent}%"></div>
          </div>
        </div>
      `
          : ""
      }
    </div>

    ${
      !rep
        ? `<div class="card section-gap"><div class="empty-state" style="padding:28px 12px;">请先在上方添加一台或多台 VPS 节点（支持 SSH 密钥或用户名+密码登录），再点击「开始多机对比测速」</div></div>`
        : `
      <div class="card section-gap">
        <div class="card-header">
          <div>
            <h3 class="card-title">多机对比结果汇总</h3>
            <p class="card-desc">
              物理出口 <code>${esc(rep.physicalInterface)}</code> (${esc(rep.localIpv4 || "-")}) ·
              旁路直连：<strong>${rep.bypassProxy ? "已开启" : "未开启"}</strong>
              ${egressIPs.length > 0 ? ` · VPS 实测源 IP：<code>${esc(egressIPs.join(", "))}</code>` : ""}
            </p>
          </div>
          <div style="display:flex;gap:8px;align-items:center;">
            <span class="mono" style="font-size:11.5px;color:var(--text-muted);">${esc(fmtTime(rep.timestamp))}</span>
            <button class="btn btn-sm" id="btn-vps-copy">复制 Markdown</button>
            <button class="btn btn-sm" id="btn-vps-export">导出 .md 文件</button>
          </div>
        </div>

        <div class="notice-banner" style="margin-bottom:12px;">
          <div><strong>${esc(rep.summary)}</strong></div>
        </div>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>节点</th>
                <th>丢包 (ICMP)</th>
                <th class="num-col">ICMP p50 / p95</th>
                <th class="num-col">抖动 / 毛刺</th>
                <th class="num-col">TCP 443 p50</th>
                <th class="num-col">单流下行 (CV%)</th>
                <th class="num-col">前半 → 后半</th>
                <th class="num-col">4 并发下行</th>
                <th class="num-col">单流上行</th>
                <th>稳定性评级</th>
              </tr>
            </thead>
            <tbody>
              ${rep.results
                .map((r) => {
                  const dl1 = opts.skipBandwidth
                    ? `<span style="color:var(--text-muted);">已跳过</span>`
                    : r.download1.error
                      ? `<span class="badge danger" title="${esc(r.download1.error)}">失败</span>`
                      : `<strong>${r.download1.avgMbps.toFixed(2)}M</strong> <span style="color:var(--text-muted);font-size:11px;">(${r.download1.cvPct.toFixed(0)}%)</span>`;
                  const half =
                    !opts.skipBandwidth && !r.download1.error && r.download1.avgMbps > 0
                      ? `${r.download1.firstHalfMbps.toFixed(1)} → ${r.download1.secondHalfMbps.toFixed(1)}M`
                      : "-";
                  const dl4 =
                    opts.skipBandwidth || !opts.includeMultiStream
                      ? "-"
                      : r.download4.error
                        ? `<span class="badge danger" title="${esc(r.download4.error)}">失败</span>`
                        : `<strong>${r.download4.avgMbps.toFixed(2)}M</strong> <span style="color:var(--text-muted);font-size:11px;">(${r.download4.cvPct.toFixed(0)}%)</span>`;
                  const ul1 =
                    opts.skipBandwidth || !opts.includeUpload
                      ? "-"
                      : r.upload1.error
                        ? `<span class="badge danger" title="${esc(r.upload1.error)}">失败</span>`
                        : `<strong>${r.upload1.avgMbps.toFixed(2)}M</strong> <span style="color:var(--text-muted);font-size:11px;">(${r.upload1.cvPct.toFixed(0)}%)</span>`;

                  return `
                  <tr>
                    <td>
                      <strong>${esc(r.spec.name)}</strong>
                      <div class="mono" style="font-size:11px;color:var(--text-muted);">${esc(r.resolvedIp || r.spec.host)}:${r.spec.sshPort}</div>
                    </td>
                    <td>
                      <span class="badge ${r.ping.lossPct === 0 ? "ok" : r.ping.lossPct < 5 ? "warn" : "danger"}">${r.ping.lossPct.toFixed(1)}%</span>
                      <span style="font-size:11px;color:var(--text-muted);">(${r.ping.received}/${r.ping.sent})</span>
                    </td>
                    <td class="num-col">${r.ping.received > 0 ? `${r.ping.p50Ms.toFixed(1)} / ${r.ping.p95Ms.toFixed(1)} ms` : "-"}</td>
                    <td class="num-col">${r.ping.received > 0 ? `${r.ping.jitterMs.toFixed(1)} ms · ${r.ping.spikeCount}次` : "-"}</td>
                    <td class="num-col">${r.tcp.received > 0 ? fmtMs(r.tcp.p50Ms) : "失败"}</td>
                    <td class="num-col">${dl1}</td>
                    <td class="num-col">${half}</td>
                    <td class="num-col">${dl4}</td>
                    <td class="num-col">${ul1}</td>
                    <td>
                      <span class="badge ${gradeBadgeClass(r.stabilityGrade)}">${esc(r.stabilityGrade)}</span>
                      <div style="font-size:11px;color:var(--text-secondary);margin-top:3px;">${esc(r.verdict)}</div>
                    </td>
                  </tr>
                `;
                })
                .join("")}
            </tbody>
          </table>
        </div>
      </div>

      ${
        !opts.skipBandwidth
          ? `
        <div class="card section-gap">
          <div class="card-header">
            <div>
              <h3 class="card-title">单流持续下行吞吐波形对比</h3>
              <p class="card-desc">用于识别「前 2–3 秒突发满速、后半段遭 QoS 限速跌落」的伪高速节点。</p>
            </div>
          </div>
          ${renderThroughputChartSVG(rep)}
        </div>
      `
          : ""
      }
    `
    }
  `;

  container.querySelector("#btn-vps-run")?.addEventListener("click", h.onRunVPSBench);
  container.querySelector("#btn-vps-clear")?.addEventListener("click", h.onClearVPSNodes);
  container.querySelector("#btn-vps-copy")?.addEventListener("click", h.onCopyVPSMarkdown);
  container.querySelector("#btn-vps-export")?.addEventListener("click", h.onExportVPSMarkdown);

  container.querySelector<HTMLInputElement>("#chk-vps-bypass")?.addEventListener("change", (e) => {
    h.onUpdateVPSOptions({ bypassProxy: (e.target as HTMLInputElement).checked });
  });
  container.querySelector<HTMLSelectElement>("#sel-vps-pings")?.addEventListener("change", (e) => {
    h.onUpdateVPSOptions({ pingCount: Number((e.target as HTMLSelectElement).value) });
  });
  container.querySelector<HTMLSelectElement>("#sel-vps-dur")?.addEventListener("change", (e) => {
    h.onUpdateVPSOptions({ streamDurationSec: Number((e.target as HTMLSelectElement).value) });
  });
  container.querySelector<HTMLInputElement>("#chk-vps-multi")?.addEventListener("change", (e) => {
    h.onUpdateVPSOptions({ includeMultiStream: (e.target as HTMLInputElement).checked });
  });
  container.querySelector<HTMLInputElement>("#chk-vps-upload")?.addEventListener("change", (e) => {
    h.onUpdateVPSOptions({ includeUpload: (e.target as HTMLInputElement).checked });
  });
  container.querySelector<HTMLInputElement>("#chk-vps-skipbw")?.addEventListener("change", (e) => {
    h.onUpdateVPSOptions({ skipBandwidth: (e.target as HTMLInputElement).checked });
  });
  container.querySelector<HTMLInputElement>("#inp-vps-key")?.addEventListener("change", (e) => {
    h.onUpdateVPSKeyPath((e.target as HTMLInputElement).value.trim());
  });

  const selAuth = container.querySelector<HTMLSelectElement>("#inp-node-auth");
  const inpPass = container.querySelector<HTMLInputElement>("#inp-node-pass");
  selAuth?.addEventListener("change", () => {
    if (!inpPass) return;
    const isPwd = selAuth.value === "password";
    inpPass.style.display = isPwd ? "" : "none";
    if (isPwd) inpPass.focus();
  });

  container.querySelector("#btn-vps-add")?.addEventListener("click", () => {
    const name = container.querySelector<HTMLInputElement>("#inp-node-name")?.value.trim() || "";
    const host = container.querySelector<HTMLInputElement>("#inp-node-host")?.value.trim() || "";
    const user = container.querySelector<HTMLInputElement>("#inp-node-user")?.value.trim() || "root";
    const sshPort = Number(container.querySelector<HTMLInputElement>("#inp-node-ssh")?.value || 22);
    const tcpPort = Number(container.querySelector<HTMLInputElement>("#inp-node-tcp")?.value || 443);
    const authType = selAuth?.value === "password" ? "password" : "key";
    const password = authType === "password" ? inpPass?.value ?? "" : "";
    if (!host) return;
    h.onAddVPSNode({
      name: name || host,
      host,
      user,
      sshPort: sshPort > 0 ? sshPort : 22,
      tcpPort: tcpPort > 0 ? tcpPort : 443,
      authType,
      identityFile: authType === "key" ? state.vpsKeyPath : "",
      password,
    });
  });

  container.querySelectorAll<HTMLInputElement>(".vps-node-pass-inline").forEach((inp) => {
    inp.addEventListener("input", () => {
      h.onUpdateVPSNodePassword(Number(inp.dataset.idx), inp.value);
    });
  });

  container.querySelectorAll<HTMLButtonElement>(".remove-vps-node").forEach((b) => {
    b.addEventListener("click", () => {
      h.onRemoveVPSNode(Number(b.dataset.idx));
    });
  });
}

function renderLANSpeedSubView(container: HTMLElement, state: SpeedViewState, h: SpeedViewHandlers): void {
  const srv = state.lanServerInfo;
  const rep = state.lanReport;

  container.innerHTML = `
    <div class="grid-2">
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">1. 本机内置局域网测速服务端</h3>
            <p class="card-desc">零依赖开启轻量 HTTP 测速服务（/ping, /download, /upload），供另一台电脑或本机回环直连测速，不走外网宽带。</p>
          </div>
          <span class="badge ${srv?.running ? "ok" : "muted"}">${srv?.running ? `监听中 :${srv.port}` : "未启动"}</span>
        </div>

        <div style="display:flex;gap:8px;align-items:center;margin-bottom:10px;flex-wrap:wrap;">
          <input class="input" id="inp-lan-srv-port" type="number" min="1024" max="65535" value="${state.lanServerPort}" style="width:110px;" ${srv?.running ? "disabled" : ""} />
          ${
            srv?.running
              ? `<button class="btn btn-sm" id="btn-stop-lan-srv" style="border-color:var(--danger);color:var(--danger);">停止服务端</button>`
              : `<button class="btn btn-primary btn-sm" id="btn-start-lan-srv">启动内置服务端</button>`
          }
        </div>
        ${
          srv?.error
            ? `<div class="notice-banner warn"><span>${esc(srv.error)}</span></div>`
            : srv?.running
              ? `
            <div style="font-size:12px;color:var(--text-secondary);">
              <div style="margin-bottom:4px;">可用接入地址（可在同局域网另一台设备打开 NetLens 填入以下地址）：</div>
              <div style="display:flex;gap:6px;flex-wrap:wrap;">
                ${srv.urls.map((u) => `<button class="btn btn-sm lan-fill-url" data-url="${esc(u)}">${esc(u)}</button>`).join("")}
              </div>
            </div>
          `
              : `<div style="font-size:12px;color:var(--text-muted);">提示：点击「启动内置服务端」后，点击生成的局域网 URL 即可快速填入右侧测试目标。</div>`
        }
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">2. 发起内网真实吞吐测速（区分 Wi-Fi 瓶颈与宽带瓶颈）</h3>
            <p class="card-desc">强制经物理网卡直连局域网目标，绕过代理/TUN 并计算相对于当前 Wi-Fi PHY 协商速率的实际无线效率。</p>
          </div>
          <button class="btn btn-primary btn-sm" id="btn-run-lan-speed" ${state.lanRunning ? "disabled" : ""}>
            ${state.lanRunning ? "内网测速中…" : "开始内网测速"}
          </button>
        </div>

        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
          <select class="select" id="sel-lan-mode">
            <option value="netlens" ${state.lanOptions.mode === "netlens" ? "selected" : ""}>NetLens 内置服务端</option>
            <option value="http_url" ${state.lanOptions.mode === "http_url" ? "selected" : ""}>局域网 HTTP 文件 URL (NAS/路由)</option>
            <option value="iperf3" ${state.lanOptions.mode === "iperf3" ? "selected" : ""}>iPerf3 客户端</option>
          </select>
          <input class="input" id="inp-lan-target" value="${esc(state.lanOptions.target)}" placeholder="192.168.50.10:18999 或 http://..." style="flex:1;min-width:190px;" />
          <select class="select" id="sel-lan-dur">
            ${[3, 5, 8].map((d) => `<option value="${d}" ${state.lanOptions.durationSec === d ? "selected" : ""}>${d} 秒</option>`).join("")}
          </select>
        </div>
      </div>
    </div>

    ${
      rep
        ? `
      <div class="card section-gap">
        <div class="card-header">
          <div>
            <h3 class="card-title">局域网测速结果 (${esc(rep.target)})</h3>
            <p class="card-desc">${esc(rep.error || rep.summary)}</p>
          </div>
          <span class="mono" style="font-size:11.5px;color:var(--text-muted);">${esc(fmtTime(rep.timestamp))}</span>
        </div>
        ${
          rep.error
            ? `<div class="notice-banner warn"><span>${esc(rep.error)}</span></div>`
            : `
          <div class="grid-4">
            <div class="kpi-card-nested">
              <div class="kpi-head"><span>内网下行吞吐</span></div>
              <div class="kpi-main"><span class="kpi-value" style="font-size:22px;color:var(--ok);">${rep.downloadMbps.toFixed(1)}</span><span class="kpi-unit">Mbps</span></div>
            </div>
            <div class="kpi-card-nested">
              <div class="kpi-head"><span>内网上行吞吐</span></div>
              <div class="kpi-main"><span class="kpi-value" style="font-size:22px;color:var(--accent-text);">${rep.uploadMbps > 0 ? rep.uploadMbps.toFixed(1) : "-"}</span>${rep.uploadMbps > 0 ? `<span class="kpi-unit">Mbps</span>` : ""}</div>
            </div>
            <div class="kpi-card-nested">
              <div class="kpi-head"><span>内网 RTT 延迟</span></div>
              <div class="kpi-main"><span class="kpi-value" style="font-size:22px;">${rep.rttMs > 0 ? rep.rttMs.toFixed(1) : "-"}</span>${rep.rttMs > 0 ? `<span class="kpi-unit">ms</span>` : ""}</div>
            </div>
            <div class="kpi-card-nested">
              <div class="kpi-head"><span>Wi-Fi PHY 实测效率</span></div>
              <div class="kpi-main"><span class="kpi-value" style="font-size:22px;color:var(--purple);">${rep.efficiencyPct > 0 ? rep.efficiencyPct.toFixed(0) : "-"}</span>${rep.efficiencyPct > 0 ? `<span class="kpi-unit">%</span>` : ""}</div>
              <div class="subscore-meta">协商速率 ${rep.wifiTxRateMbps > 0 ? `${rep.wifiTxRateMbps.toFixed(0)} Mbps` : "非 Wi-Fi"}</div>
            </div>
          </div>
        `
        }
      </div>
    `
        : ""
    }
  `;

  container.querySelector("#btn-start-lan-srv")?.addEventListener("click", () => {
    const port = Number(container.querySelector<HTMLInputElement>("#inp-lan-srv-port")?.value || 18999);
    h.onStartLANServer(port);
  });
  container.querySelector("#btn-stop-lan-srv")?.addEventListener("click", h.onStopLANServer);
  const inpTarget = container.querySelector<HTMLInputElement>("#inp-lan-target");
  container.querySelectorAll<HTMLButtonElement>(".lan-fill-url").forEach((b) => {
    b.addEventListener("click", () => {
      if (inpTarget && b.dataset.url) inpTarget.value = b.dataset.url;
    });
  });
  container.querySelector("#btn-run-lan-speed")?.addEventListener("click", () => {
    const mode = container.querySelector<HTMLSelectElement>("#sel-lan-mode")?.value || "netlens";
    const target = inpTarget?.value.trim() || "";
    const durationSec = Number(container.querySelector<HTMLSelectElement>("#sel-lan-dur")?.value || 5);
    h.onRunLANSpeed({ mode, target, durationSec, streams: 2 });
  });
}

export function renderSpeedView(container: HTMLElement, state: SpeedViewState, h: SpeedViewHandlers): void {
  const switcherHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;flex-wrap:wrap;gap:10px;">
      <div class="segmented" id="speed-subtabs">
        <button class="seg-btn ${state.subTab === "nq" ? "active" : ""}" data-sub="nq">宽带与缓冲膨胀</button>
        <button class="seg-btn ${state.subTab === "vps" ? "active" : ""}" data-sub="vps">VPS 节点对比测速</button>
        <button class="seg-btn ${state.subTab === "lan" ? "active" : ""}" data-sub="lan">局域网内网测速</button>
      </div>
      <span style="font-size:12px;color:var(--text-muted);">
        ${
          state.subTab === "nq"
            ? "Apple networkQuality RPM 与物理直连对照"
            : state.subTab === "vps"
              ? "多台 VPS 物理网卡旁路直测（Ping / TCP / 持续吞吐 / 稳定性）"
              : "内置局域网测速服务端 & Wi-Fi 真实吞吐效率验证"
        }
      </span>
    </div>
  `;

  if (state.subTab === "vps") {
    container.innerHTML = `${switcherHTML}<div id="speed-vps-mount"></div>`;
    const mount = container.querySelector<HTMLElement>("#speed-vps-mount");
    if (mount) renderVPSBenchSubView(mount, state, h);
  } else if (state.subTab === "lan") {
    container.innerHTML = `${switcherHTML}<div id="speed-lan-mount"></div>`;
    const mount = container.querySelector<HTMLElement>("#speed-lan-mount");
    if (mount) renderLANSpeedSubView(mount, state, h);
  } else {
    container.innerHTML = `
      ${switcherHTML}
      <div class="notice-banner">
        <div>
          <strong>什么是响应性 (RPM) 与缓冲膨胀 (Bufferbloat)？</strong>
          <div style="font-size:12px;color:var(--text-secondary);margin-top:2px;">
            苹果 <code>networkQuality</code> 不仅测最大带宽，更测试<strong>满载传输时的每分钟往返次数 (RPM)</strong>。若带宽很高但 RPM &lt; 150，说明路由器/光猫或代理节点排队严重，看视频或下载时会直接导致游戏/会议卡顿。
          </div>
        </div>
      </div>

      <div class="grid-2">
        ${renderSpeedCard(
          "系统默认路径测速（含当前代理/TUN）",
          "调用 macOS 原生 /usr/bin/networkQuality -c，反映浏览器与系统实际体感。",
          state.defaultResult,
          state.runningDefault,
          "btn-speed-default",
          "测试默认路径",
          "purple",
        )}
        ${renderSpeedCard(
          "物理网卡直连测速（绕过代理）",
          "优先通过 networkQuality -I 绑定物理网卡；若受 TUN 限制则自动回退至 IP_BOUND_IF 多线程物理直测。",
          state.bypassResult,
          state.runningBypass,
          "btn-speed-bypass",
          "测试物理直连",
          "ok",
        )}
      </div>
    `;
    container.querySelector("#btn-speed-default")?.addEventListener("click", h.onRunDefault);
    container.querySelector("#btn-speed-bypass")?.addEventListener("click", h.onRunBypass);
  }

  container.querySelectorAll<HTMLButtonElement>("#speed-subtabs .seg-btn").forEach((b) => {
    b.addEventListener("click", () => {
      const sub = b.dataset.sub as SpeedSubTab | undefined;
      if (sub) h.onSubTab(sub);
    });
  });
}
