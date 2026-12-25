import type { FullReport, HistoryEntry, WatchdogOptions, WatchdogStatus } from "../mygo";
import { esc, fmtTime, scoreTone, severityBadgeClass, severityLabel } from "./helpers";
import { UI_ICONS } from "./icons";

export interface ToolboxViewState {
  report: FullReport | null;
  history: HistoryEntry[];
  editingHistoryId: string;
  watchdogStatus: WatchdogStatus;
  watchdogOptions: WatchdogOptions;
}

export interface ToolboxHandlers {
  onAction: (actionId: string, param: string) => void;
  onCopyMarkdown: () => void;
  onExportMarkdown: () => void;
  onStartWatchdog: (opts: WatchdogOptions) => void;
  onStopWatchdog: () => void;
  onClearWatchdogEvents: () => void;
  onStartEditHistoryLabel: (id: string) => void;
  onSaveHistoryLabel: (id: string, label: string) => void;
  onDeleteHistoryEntry: (id: string) => void;
  onClearHistory: () => void;
}

function fmtShortDate(iso: string): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")} ${fmtTime(iso)}`;
}

function renderTrendSVG(history: HistoryEntry[]): string {
  if (history.length < 2) return "";
  const pts = history.slice(0, 24).reverse(); // oldest -> newest
  const width = 880;
  const height = 160;
  const padL = 42;
  const padR = 46;
  const padT = 24;
  const padB = 26;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const maxLat = Math.max(50, ...pts.map((p) => Math.max(p.physIspAvgMs || 0, p.gatewayAvgMs || 0)));

  const xFor = (i: number) => padL + (i / Math.max(1, pts.length - 1)) * plotW;
  const yScore = (s: number) => padT + (1 - Math.max(0, Math.min(100, s)) / 100) * plotH;
  const yLat = (ms: number) => padT + (1 - Math.max(0, Math.min(maxLat, ms)) / maxLat) * plotH;

  const scorePath = pts.map((p, i) => `${i === 0 ? "M" : "L"} ${xFor(i).toFixed(1)} ${yScore(p.overallScore).toFixed(1)}`).join(" ");
  const ispPath = pts.map((p, i) => `${i === 0 ? "M" : "L"} ${xFor(i).toFixed(1)} ${yLat(p.physIspAvgMs).toFixed(1)}`).join(" ");

  const dots = pts
    .map(
      (p, i) => `
    <circle cx="${xFor(i).toFixed(1)}" cy="${yScore(p.overallScore).toFixed(1)}" r="3.4" fill="#22c55e">
      <title>${esc(fmtShortDate(p.timestamp))}${p.label ? ` [${esc(p.label)}]` : ""} · 综合 ${p.overallScore} 分 · 物理直连 ${p.physIspAvgMs.toFixed(1)} ms</title>
    </circle>
    <circle cx="${xFor(i).toFixed(1)}" cy="${yLat(p.physIspAvgMs).toFixed(1)}" r="2.8" fill="#3b82f6" />
  `,
    )
    .join("");

  return `
    <div class="spectrum-box" style="margin-bottom:14px;">
      <svg viewBox="0 0 ${width} ${height}" style="width:100%;height:auto;display:block;">
        <g transform="translate(${padL}, 6)">
          <circle cx="6" cy="7" r="3.5" fill="#22c55e" />
          <text x="14" y="10.5" font-size="10.5" font-weight="600" fill="#22c55e">综合健康评分 (0–100)</text>
          <circle cx="152" cy="7" r="3.5" fill="#3b82f6" />
          <text x="160" y="10.5" font-size="10.5" font-weight="600" fill="#3b82f6">物理宽带直连延迟 (ms)</text>
        </g>
        <line x1="${padL}" y1="${padT}" x2="${width - padR}" y2="${padT}" stroke="currentColor" stroke-opacity="0.08" stroke-dasharray="2 3" />
        <line x1="${padL}" y1="${padT + plotH / 2}" x2="${width - padR}" y2="${padT + plotH / 2}" stroke="currentColor" stroke-opacity="0.08" stroke-dasharray="2 3" />
        <line x1="${padL}" y1="${padT + plotH}" x2="${width - padR}" y2="${padT + plotH}" stroke="currentColor" stroke-opacity="0.18" />
        <text x="${padL - 6}" y="${padT + 4}" text-anchor="end" font-size="9.5" fill="#22c55e">100</text>
        <text x="${padL - 6}" y="${padT + plotH / 2 + 3}" text-anchor="end" font-size="9.5" fill="#22c55e">50</text>
        <text x="${padL - 6}" y="${padT + plotH + 3}" text-anchor="end" font-size="9.5" fill="#22c55e">0</text>
        <text x="${width - padR + 6}" y="${padT + 4}" font-size="9.5" fill="#3b82f6">${maxLat.toFixed(0)}ms</text>
        <text x="${width - padR + 6}" y="${padT + plotH + 3}" font-size="9.5" fill="#3b82f6">0ms</text>
        <path d="${scorePath}" fill="none" stroke="#22c55e" stroke-width="2" stroke-linejoin="round" />
        <path d="${ispPath}" fill="none" stroke="#3b82f6" stroke-width="1.8" stroke-dasharray="4 2" stroke-linejoin="round" />
        ${dots}
        <text x="${padL}" y="${height - 6}" font-size="9.5" fill="currentColor" opacity="0.5">${esc(fmtShortDate(pts[0]!.timestamp))}</text>
        <text x="${width - padR}" y="${height - 6}" text-anchor="end" font-size="9.5" fill="currentColor" opacity="0.5">${esc(fmtShortDate(pts[pts.length - 1]!.timestamp))}</text>
      </svg>
    </div>
  `;
}

export function renderToolboxView(
  container: HTMLElement,
  state: ToolboxViewState,
  h: ToolboxHandlers,
): void {
  const { report, history, watchdogStatus: wd, watchdogOptions: wdOpts } = state;
  const gwIP = report?.diag.proxy.routing.physicalGateway ?? "";
  const physSvc = report?.diag.proxy.routing.physicalService ?? "Wi-Fi";
  const sp = report?.diag.proxy.systemProxy;
  const hasSysProxy = Boolean(sp && (sp.httpEnable || sp.httpsEnable || sp.socksEnable || sp.pacEnable));

  const latest = history[0];
  const prev = history[1];

  const deltaBadge = (cur: number, old: number, higherBetter = true) => {
    const diff = cur - old;
    if (Math.abs(diff) < 0.1) return `<span class="badge muted">持平</span>`;
    const improved = higherBetter ? diff > 0 : diff < 0;
    const sign = diff > 0 ? "+" : "";
    return `<span class="badge ${improved ? "ok" : "warn"}">${sign}${diff.toFixed(1)}</span>`;
  };

  const actions = [
    {
      action: "open_router",
      param: gwIP,
      disabled: !gwIP,
      tone: "accent",
      icon: UI_ICONS.router,
      title: "打开路由器后台",
      sub: gwIP ? `访问网关 ${gwIP} 调整信道与频宽` : "未检测到网关地址",
    },
    {
      action: "flush_dns",
      param: "",
      disabled: false,
      tone: "ok",
      icon: UI_ICONS.broom,
      title: "清理本机 DNS 缓存",
      sub: "刷新 mDNSResponder 与系统解析缓存",
    },
    {
      action: "open_location_settings",
      param: "",
      disabled: false,
      tone: "purple",
      icon: UI_ICONS.location,
      title: "打开定位权限设置",
      sub: "授权后可读取周边热点完整 SSID 与 BSSID",
    },
    {
      action: "open_wifi_settings",
      param: "",
      disabled: false,
      tone: "cyan",
      icon: UI_ICONS.wifi,
      title: "打开系统 Wi-Fi 设置",
      sub: "在 macOS 系统设置中管理无线连接",
    },
    {
      action: "open_proxy_settings",
      param: "",
      disabled: false,
      tone: "warn",
      icon: UI_ICONS.settings,
      title: "打开系统网络/代理设置",
      sub: "检查网卡顺序、DNS 与系统代理配置",
    },
    {
      action: "disable_dead_proxy",
      param: physSvc,
      disabled: !hasSysProxy,
      tone: "danger",
      icon: UI_ICONS.plug,
      title: `关闭当前系统代理 (${physSvc})`,
      sub: hasSysProxy ? "安全关闭失效或残留的系统 HTTP/SOCKS 代理" : "当前未开启系统代理",
    },
  ];

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">轻量后台守护监控 & 异常事件时间线</h3>
          <p class="card-desc">默认关闭零后台占用；开启后仅在发生断网、丢包、跳 Ping 尖峰或 Wi-Fi 切频/漫游时记录事件并持久化到本地，方便事后复盘偶发卡顿。</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <select class="select" id="sel-wd-interval" ${wd.running ? "disabled" : ""}>
            ${[5, 10, 15].map((s) => `<option value="${s}" ${(wd.running ? wd.intervalSec : wdOpts.intervalSec) === s ? "selected" : ""}>每 ${s} 秒巡检</option>`).join("")}
          </select>
          <label class="mac-switch">
            <input type="checkbox" id="chk-wd-notify" ${(wd.running ? wd.notifyOnAlert : wdOpts.notifyOnAlert) ? "checked" : ""} ${wd.running ? "disabled" : ""} />
            <span class="mac-switch-track"></span>
            <span>系统通知预警</span>
          </label>
          ${
            wd.running
              ? `<button class="btn btn-sm" id="btn-stop-wd" style="border-color:var(--danger);color:var(--danger);">停止守护</button>`
              : `<button class="btn btn-primary btn-sm" id="btn-start-wd">开启守护监控</button>`
          }
        </div>
      </div>

      <div class="grid-4" style="margin-bottom:12px;">
        <div class="kpi-card-nested">
          <div class="kpi-head"><span>守护状态</span><span class="badge ${wd.running ? "ok" : "muted"}">${wd.running ? "巡检中" : "已停止"}</span></div>
          <div class="kpi-main"><span class="kpi-value" style="font-size:20px;">${wd.checksRun}</span><span class="kpi-unit">次巡检</span></div>
          <div class="subscore-meta">${wd.lastCheckAt ? `最近 ${esc(fmtTime(wd.lastCheckAt))}` : "点击开启轻量巡检"}</div>
        </div>
        <div class="kpi-card-nested">
          <div class="kpi-head"><span>网关 / 宽带实时</span></div>
          <div class="kpi-main"><span class="kpi-value" style="font-size:20px;">${wd.lastIspMs > 0 ? wd.lastIspMs.toFixed(1) : "-"}</span>${wd.lastIspMs > 0 ? `<span class="kpi-unit">ms</span>` : ""}</div>
          <div class="subscore-meta">网关 ${wd.lastGatewayMs > 0 ? `${wd.lastGatewayMs.toFixed(1)} ms` : "-"}</div>
        </div>
        <div class="kpi-card-nested">
          <div class="kpi-head"><span>当前无线状态</span></div>
          <div class="kpi-main"><span class="kpi-value" style="font-size:15px;">${esc(wd.lastWifiInfo || "-")}</span></div>
          <div class="subscore-meta">${wd.running ? (wd.lastOnline ? "链路在线" : "链路异常") : "未运行"}</div>
        </div>
        <div class="kpi-card-nested">
          <div class="kpi-head"><span>捕获异常事件</span></div>
          <div class="kpi-main"><span class="kpi-value" style="font-size:20px;color:var(--${wd.anomalyCount > 0 ? "warn" : "ok"});">${wd.anomalyCount}</span><span class="kpi-unit">条</span></div>
          <div class="subscore-meta">${wd.anomalyCount > 0 ? `<button class="btn btn-sm" id="btn-clear-wd" style="padding:1px 7px;font-size:11px;">清空事件</button>` : "网络平稳"}</div>
        </div>
      </div>

      ${
        wd.recentEvents.length === 0
          ? `<div class="empty-state" style="padding:14px;">暂无异常事件记录（正常无波动时保持静默，不写入冗余日志）</div>`
          : `
        <div class="table-wrap" style="max-height:240px;overflow-y:auto;">
          <table>
            <thead>
              <tr>
                <th>时间</th>
                <th>级别</th>
                <th>事件</th>
                <th class="num-col">网关 / 宽带</th>
                <th>Wi-Fi</th>
                <th>详情</th>
              </tr>
            </thead>
            <tbody>
              ${wd.recentEvents
                .slice(0, 40)
                .map(
                  (ev) => `
                <tr>
                  <td class="mono">${esc(fmtShortDate(ev.timestamp))}</td>
                  <td><span class="badge ${severityBadgeClass(ev.severity)}">${esc(severityLabel(ev.severity))}</span></td>
                  <td><strong>${esc(ev.title)}</strong></td>
                  <td class="num-col mono">${ev.gatewayMs > 0 ? ev.gatewayMs.toFixed(1) : "-"} / ${ev.ispMs > 0 ? ev.ispMs.toFixed(1) : "-"} ms</td>
                  <td class="mono">${ev.wifiCh > 0 ? `${esc(ev.wifiBand)} Ch${ev.wifiCh} (${ev.rssi})` : "-"}</td>
                  <td style="color:var(--text-secondary);">${esc(ev.detail)}</td>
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

    <div class="card section-gap">
      <div class="card-header">
        <div>
          <h3 class="card-title">本地持久化诊断历史与趋势对比（共 ${history.length} 次）</h3>
          <p class="card-desc">每次全面诊断均自动保存至本地（跨重启保留，最多 60 条），支持标注「换信道前 / 晚高峰」进行优化前后对比。</p>
        </div>
        ${history.length > 0 ? `<button class="btn btn-sm" id="btn-clear-history">清空历史</button>` : ""}
      </div>
      ${
        history.length === 0
          ? `<div class="empty-state" style="padding:20px;">暂无持久化历史快照，点击右上角「开始诊断」自动记录</div>`
          : `
        ${renderTrendSVG(history)}
        ${
          latest && prev
            ? `
          <div class="grid-4" style="margin-bottom:14px;">
            <div class="kpi-card-nested">
              <div class="kpi-head"><span>综合评分变化</span>${deltaBadge(latest.overallScore, prev.overallScore, true)}</div>
              <div class="kpi-main"><span class="kpi-value" style="font-size:20px;">${prev.overallScore} → ${latest.overallScore}</span></div>
            </div>
            <div class="kpi-card-nested">
              <div class="kpi-head"><span>Wi-Fi 评分变化</span>${deltaBadge(latest.wifiScore, prev.wifiScore, true)}</div>
              <div class="kpi-main"><span class="kpi-value" style="font-size:20px;">${prev.wifiScore} → ${latest.wifiScore}</span></div>
            </div>
            <div class="kpi-card-nested">
              <div class="kpi-head"><span>网关延迟变化</span>${deltaBadge(latest.gatewayAvgMs, prev.gatewayAvgMs, false)}</div>
              <div class="kpi-main"><span class="kpi-value" style="font-size:20px;">${prev.gatewayAvgMs.toFixed(1)} → ${latest.gatewayAvgMs.toFixed(1)}</span><span class="kpi-unit">ms</span></div>
            </div>
            <div class="kpi-card-nested">
              <div class="kpi-head"><span>物理直连变化</span>${deltaBadge(latest.physIspAvgMs, prev.physIspAvgMs, false)}</div>
              <div class="kpi-main"><span class="kpi-value" style="font-size:20px;">${prev.physIspAvgMs.toFixed(1)} → ${latest.physIspAvgMs.toFixed(1)}</span><span class="kpi-unit">ms</span></div>
            </div>
          </div>
        `
            : ""
        }
        <div class="table-wrap" style="max-height:280px;overflow-y:auto;">
          <table>
            <thead>
              <tr>
                <th>时间 / 标注</th>
                <th>综合评分</th>
                <th>Wi-Fi 信道</th>
                <th>代理模式</th>
                <th class="num-col">网关延迟</th>
                <th class="num-col">物理宽带</th>
                <th>诊断结论</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              ${history
                .map(
                  (item, idx) => `
                <tr>
                  <td>
                    <div class="mono">${esc(fmtShortDate(item.timestamp))} ${idx === 0 ? `<span class="badge accent">最新</span>` : ""}</div>
                    ${
                      state.editingHistoryId === item.id
                        ? `<div style="display:flex;gap:4px;margin-top:4px;">
                            <input class="input hist-label-inp" data-id="${esc(item.id)}" value="${esc(item.label || "")}" placeholder="如：换149信道前" style="padding:3px 6px;font-size:11.5px;max-width:130px;" />
                            <button class="btn btn-sm save-hist-label" data-id="${esc(item.id)}" style="padding:2px 7px;font-size:11px;">保存</button>
                          </div>`
                        : item.label
                          ? `<span class="badge purple" style="margin-top:3px;">${esc(item.label)}</span>`
                          : ""
                    }
                  </td>
                  <td><span class="badge ${scoreTone(item.overallScore)}">${item.overallScore} 分</span></td>
                  <td class="mono">${item.wifiChannel > 0 ? `${esc(item.wifiBand)} Ch ${item.wifiChannel}` : "-"}</td>
                  <td>${esc(item.proxyModeLabel)}</td>
                  <td class="num-col">${item.gatewayAvgMs > 0 ? `${item.gatewayAvgMs.toFixed(1)} ms` : "-"}</td>
                  <td class="num-col">${item.physIspAvgMs > 0 ? `${item.physIspAvgMs.toFixed(1)} ms` : "-"}</td>
                  <td>${esc(item.rootCauseTitle)}</td>
                  <td>
                    <div style="display:flex;gap:4px;">
                      <button class="btn btn-sm edit-hist-label" data-id="${esc(item.id)}" style="padding:2px 7px;font-size:11px;">标注</button>
                      <button class="btn btn-sm del-hist-entry" data-id="${esc(item.id)}" style="padding:2px 7px;font-size:11px;">删除</button>
                    </div>
                  </td>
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

    <div class="card section-gap">
      <div class="card-header">
        <div>
          <h3 class="card-title">安全快捷工具箱</h3>
          <p class="card-desc">所有系统级操作均显式提示且安全可控，不修改路由表或强杀用户代理程序。</p>
        </div>
      </div>

      <div class="grid-3">
        ${actions
          .map(
            (a) => `
          <button class="action-tile tool-action" data-action="${esc(a.action)}" data-param="${esc(a.param)}" ${a.disabled ? "disabled" : ""}>
            <div class="icon-tile ${a.tone}">${a.icon}</div>
            <div class="action-tile-body">
              <div class="action-tile-title">${esc(a.title)}</div>
              <div class="action-tile-sub">${esc(a.sub)}</div>
            </div>
            <span class="action-tile-chevron">${UI_ICONS.chevronRight}</span>
          </button>
        `,
          )
          .join("")}
      </div>
    </div>

    <div class="card section-gap">
      <div class="card-header">
        <div>
          <h3 class="card-title">Markdown 诊断报告</h3>
          <p class="card-desc">可一键复制或导出为 .md 文件，方便发送排查或归档。</p>
        </div>
        <div style="display:flex;gap:8px;">
          <button class="btn btn-sm" id="btn-copy-md" ${report ? "" : "disabled"}>${UI_ICONS.copy}<span>复制报告</span></button>
          <button class="btn btn-primary btn-sm" id="btn-export-md" ${report ? "" : "disabled"}>${UI_ICONS.download}<span>导出 .md 文件</span></button>
        </div>
      </div>
      <div class="markdown-preview">${esc(report?.markdown ?? "尚无诊断报告，请先执行一次全面诊断。")}</div>
    </div>
  `;

  container.querySelector("#btn-start-wd")?.addEventListener("click", () => {
    const intervalSec = Number(container.querySelector<HTMLSelectElement>("#sel-wd-interval")?.value || 10);
    const notifyOnAlert = Boolean(container.querySelector<HTMLInputElement>("#chk-wd-notify")?.checked);
    h.onStartWatchdog({ intervalSec, notifyOnAlert });
  });
  container.querySelector("#btn-stop-wd")?.addEventListener("click", h.onStopWatchdog);
  container.querySelector("#btn-clear-wd")?.addEventListener("click", h.onClearWatchdogEvents);
  container.querySelector("#btn-clear-history")?.addEventListener("click", h.onClearHistory);

  container.querySelectorAll<HTMLButtonElement>(".edit-hist-label").forEach((b) => {
    b.addEventListener("click", () => {
      if (b.dataset.id) h.onStartEditHistoryLabel(b.dataset.id);
    });
  });
  container.querySelectorAll<HTMLButtonElement>(".save-hist-label").forEach((b) => {
    b.addEventListener("click", () => {
      const id = b.dataset.id;
      if (!id) return;
      const inp = container.querySelector<HTMLInputElement>(`.hist-label-inp[data-id="${id}"]`);
      h.onSaveHistoryLabel(id, inp?.value.trim() ?? "");
    });
  });
  container.querySelectorAll<HTMLButtonElement>(".del-hist-entry").forEach((b) => {
    b.addEventListener("click", () => {
      if (b.dataset.id) h.onDeleteHistoryEntry(b.dataset.id);
    });
  });

  container.querySelectorAll<HTMLButtonElement>(".tool-action").forEach((btn) => {
    btn.addEventListener("click", () => {
      h.onAction(btn.dataset.action ?? "", btn.dataset.param ?? "");
    });
  });
  container.querySelector("#btn-copy-md")?.addEventListener("click", h.onCopyMarkdown);
  container.querySelector("#btn-export-md")?.addEventListener("click", h.onExportMarkdown);
}
