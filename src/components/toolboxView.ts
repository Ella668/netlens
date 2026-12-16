import type { FullReport } from "../mygo";
import { esc, fmtTime, scoreTone } from "./helpers";
import { UI_ICONS } from "./icons";

export function renderToolboxView(
  container: HTMLElement,
  report: FullReport | null,
  history: FullReport[],
  onAction: (actionId: string, param: string) => void,
  onCopyMarkdown: () => void,
  onExportMarkdown: () => void,
): void {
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
          <h3 class="card-title">优化前后对比（本次会话快照：${history.length} 次）</h3>
          <p class="card-desc">修改路由器信道或调整代理规则后再次点击「重新诊断」，即可在此对比改善幅度。</p>
        </div>
      </div>
      ${
        history.length === 0
          ? `<div class="empty-state" style="padding:20px;">暂无历史诊断快照</div>`
          : `
        ${
          latest && prev
            ? `
          <div class="grid-4" style="margin-bottom:14px;">
            <div class="kpi-card-nested">
              <div class="kpi-head"><span>综合评分变化</span>${deltaBadge(latest.diag.scores.overall, prev.diag.scores.overall, true)}</div>
              <div class="kpi-main"><span class="kpi-value" style="font-size:20px;">${prev.diag.scores.overall} → ${latest.diag.scores.overall}</span></div>
            </div>
            <div class="kpi-card-nested">
              <div class="kpi-head"><span>Wi-Fi 评分变化</span>${deltaBadge(latest.diag.scores.wifi, prev.diag.scores.wifi, true)}</div>
              <div class="kpi-main"><span class="kpi-value" style="font-size:20px;">${prev.diag.scores.wifi} → ${latest.diag.scores.wifi}</span></div>
            </div>
            <div class="kpi-card-nested">
              <div class="kpi-head"><span>网关延迟变化</span>${deltaBadge(latest.diag.gatewayPing.avgMs, prev.diag.gatewayPing.avgMs, false)}</div>
              <div class="kpi-main"><span class="kpi-value" style="font-size:20px;">${prev.diag.gatewayPing.avgMs.toFixed(1)} → ${latest.diag.gatewayPing.avgMs.toFixed(1)}</span><span class="kpi-unit">ms</span></div>
            </div>
            <div class="kpi-card-nested">
              <div class="kpi-head"><span>物理直连变化</span>${deltaBadge(latest.diag.physIspPing.avgMs, prev.diag.physIspPing.avgMs, false)}</div>
              <div class="kpi-main"><span class="kpi-value" style="font-size:20px;">${prev.diag.physIspPing.avgMs.toFixed(1)} → ${latest.diag.physIspPing.avgMs.toFixed(1)}</span><span class="kpi-unit">ms</span></div>
            </div>
          </div>
        `
            : ""
        }
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>时间</th>
                <th>综合评分</th>
                <th>Wi-Fi 信道</th>
                <th>代理模式</th>
                <th class="num-col">网关延迟</th>
                <th class="num-col">物理宽带</th>
                <th>诊断结论</th>
              </tr>
            </thead>
            <tbody>
              ${history
                .map(
                  (h, idx) => `
                <tr>
                  <td class="mono">${esc(fmtTime(h.timestamp))} ${idx === 0 ? `<span class="badge accent">最新</span>` : ""}</td>
                  <td><span class="badge ${scoreTone(h.diag.scores.overall)}">${h.diag.scores.overall} 分</span></td>
                  <td class="mono">${h.wifi.interface.connected ? `${esc(h.wifi.interface.band)} Ch ${h.wifi.interface.channel}` : "-"}</td>
                  <td>${esc(h.diag.proxy.modeLabel)}</td>
                  <td class="num-col">${h.diag.gatewayPing.success ? `${h.diag.gatewayPing.avgMs.toFixed(1)} ms` : "-"}</td>
                  <td class="num-col">${h.diag.physIspPing.success ? `${h.diag.physIspPing.avgMs.toFixed(1)} ms` : "-"}</td>
                  <td>${esc(h.diag.rootCause.title)}</td>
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

  container.querySelectorAll<HTMLButtonElement>(".tool-action").forEach((btn) => {
    btn.addEventListener("click", () => {
      onAction(btn.dataset.action ?? "", btn.dataset.param ?? "");
    });
  });
  container.querySelector("#btn-copy-md")?.addEventListener("click", onCopyMarkdown);
  container.querySelector("#btn-export-md")?.addEventListener("click", onExportMarkdown);
}
