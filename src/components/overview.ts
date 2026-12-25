import type { FullReport } from "../mygo";
import { esc, scoreTone, severityBadgeClass, severityLabel } from "./helpers";
import { UI_ICONS } from "./icons";
import { renderTopologySVG } from "./topology";

function severityTileClass(sev: string): string {
  switch (sev) {
    case "critical":
      return "danger";
    case "warning":
      return "warn";
    case "ok":
      return "ok";
    default:
      return "accent";
  }
}

function severityTileIcon(sev: string): string {
  switch (sev) {
    case "critical":
    case "warning":
      return UI_ICONS.alert;
    case "ok":
      return UI_ICONS.check;
    default:
      return UI_ICONS.bolt;
  }
}

export function renderOverview(
  container: HTMLElement,
  report: FullReport | null,
  onAction: (actionId: string, param: string) => void,
  onNavigate: (tab: string) => void,
  onDiagnose?: () => void,
): void {
  if (!report) {
    container.innerHTML = `
      <div class="card empty-state">
        <div class="icon-tile accent" style="margin:0 auto 12px;width:42px;height:42px;border-radius:12px;">${UI_ICONS.activity}</div>
        <h3 style="margin:0 0 6px;font-size:15px;">准备就绪，等待手动诊断</h3>
        <p style="margin:0 0 16px;color:var(--text-secondary);">启动后保持零后台扫描与低资源占用；点击下方按钮将并发执行 Wi-Fi 信道、物理直连、代理分流与 DNS 测速。</p>
        ${onDiagnose ? `<button class="btn btn-primary btn-sm" id="btn-empty-diag">立即开始全面诊断</button>` : ""}
      </div>
    `;
    container.querySelector("#btn-empty-diag")?.addEventListener("click", () => onDiagnose?.());
    return;
  }

  const { wifi, diag } = report;
  const s = diag.scores;
  const r = diag.proxy.routing;
  const tone = scoreTone(s.overall);

  // Card 1 segments (Wi-Fi, ISP, Proxy, DNS)
  const proxyWeight = s.hasProxy ? Math.max(10, s.proxy) : 90;
  const scoreSum = Math.max(1, s.wifi + s.lanAndIsp + proxyWeight + s.dns);
  const wWifi = (s.wifi / scoreSum) * 100;
  const wIsp = (s.lanAndIsp / scoreSum) * 100;
  const wProxy = (proxyWeight / scoreSum) * 100;
  const wDns = (s.dns / scoreSum) * 100;

  // Card 2 segments (Gateway, DNS, ISP Direct)
  const gwMs = diag.gatewayPing.success ? Math.max(0.5, diag.gatewayPing.avgMs) : 0;
  const dnsMs = diag.systemDnsCheck.success ? Math.max(1, diag.systemDnsCheck.latencyMs) : 0;
  const physMs = diag.physIspPing.success ? Math.max(1, diag.physIspPing.avgMs) : 0;
  const latSum = Math.max(1, gwMs + dnsMs + physMs);
  const segGw = (gwMs / latSum) * 100;
  const segDns = (dnsMs / latSum) * 100;
  const segPhys = Math.max(12, 100 - segGw - segDns);

  // Card 3 Wi-Fi cleanliness segments
  const activeBandBest = wifi.activeBandBest;
  const curClean = wifi.interface.connected
    ? Math.max(10, Math.min(100, s.wifi))
    : 0;
  const bestClean = activeBandBest ? activeBandBest.score : wifi.band5.bestScore;

  const wifiEnvText = wifi.interface.connected
    ? `${wifi.interface.band} Ch ${wifi.interface.channel} · ${wifi.interface.rssi} dBm`
    : "未连接";

  container.innerHTML = `
    <!-- Row 1: 3-Column Loon-Style Hero KPI Strip -->
    <div class="grid-3">
      <div class="kpi-card">
        <div class="kpi-head">
          <span>综合健康评分</span>
          <div style="display:flex;align-items:center;gap:6px;">
            <span class="badge ${severityBadgeClass(diag.rootCause.severity)}">${esc(severityLabel(diag.rootCause.severity))}</span>
            ${
              onDiagnose
                ? `<button class="icon-btn-ghost" id="btn-overview-refresh" title="重新诊断">${UI_ICONS.refresh}</button>`
                : ""
            }
          </div>
        </div>
        <div class="kpi-main">
          <span class="kpi-value" style="color:var(--${tone});">${s.overall}</span>
          <span class="kpi-unit">/ 100</span>
        </div>
        <div class="seg-bar">
          <span class="seg-part" style="width:${wWifi.toFixed(1)}%;background:var(--accent);"></span>
          <span class="seg-part" style="width:${wIsp.toFixed(1)}%;background:var(--ok);"></span>
          <span class="seg-part" style="width:${wProxy.toFixed(1)}%;background:var(--purple);"></span>
          <span class="seg-part" style="width:${wDns.toFixed(1)}%;background:var(--warn);"></span>
        </div>
        <div class="kpi-subrow">
          <div class="kpi-subitem clickable" data-nav="wifi">
            <span class="kpi-sublabel"><span class="dot accent"></span>Wi-Fi</span>
            <span class="kpi-subval">${s.wifi}</span>
          </div>
          <div class="kpi-subitem clickable" data-nav="proxy">
            <span class="kpi-sublabel"><span class="dot ok"></span>宽带</span>
            <span class="kpi-subval">${s.lanAndIsp}</span>
          </div>
          <div class="kpi-subitem clickable" data-nav="proxy">
            <span class="kpi-sublabel"><span class="dot" style="background:var(--purple);"></span>代理</span>
            <span class="kpi-subval">${s.hasProxy ? s.proxy : "直连"}</span>
          </div>
          <div class="kpi-subitem clickable" data-nav="proxy">
            <span class="kpi-sublabel"><span class="dot warn"></span>DNS</span>
            <span class="kpi-subval">${s.dns}</span>
          </div>
        </div>
      </div>

      <div class="kpi-card">
        <div class="kpi-head">
          <span>物理直连基准</span>
          <span class="badge ${diag.physIspPing.success ? (diag.physIspPing.lossPct > 2 ? "warn" : "ok") : "danger"}">
            ${diag.physIspPing.success ? "IP_BOUND_IF" : "直连异常"}
          </span>
        </div>
        <div class="kpi-main">
          <span class="kpi-value">${diag.physIspPing.success ? diag.physIspPing.avgMs.toFixed(1) : "超时"}</span>
          ${diag.physIspPing.success ? `<span class="kpi-unit">ms</span>` : ""}
        </div>
        <div class="seg-bar">
          <span class="seg-part" style="width:${Math.max(8, segGw).toFixed(1)}%;background:var(--accent);"></span>
          <span class="seg-part" style="width:${Math.max(8, segDns).toFixed(1)}%;background:var(--warn);"></span>
          <span class="seg-part" style="width:${segPhys.toFixed(1)}%;background:var(--ok);"></span>
        </div>
        <div class="kpi-subrow">
          <div class="kpi-subitem">
            <span class="kpi-sublabel"><span class="dot accent"></span>路由器网关</span>
            <span class="kpi-subval">${diag.gatewayPing.success ? `${diag.gatewayPing.avgMs.toFixed(1)} ms` : "超时"}</span>
          </div>
          <div class="kpi-subitem">
            <span class="kpi-sublabel"><span class="dot warn"></span>系统 DNS</span>
            <span class="kpi-subval">${diag.systemDnsCheck.success ? `${diag.systemDnsCheck.latencyMs.toFixed(1)} ms` : "失败"}</span>
          </div>
          <div class="kpi-subitem">
            <span class="kpi-sublabel"><span class="dot ${diag.physIspPing.lossPct > 0 ? "danger" : "ok"}"></span>物理丢包</span>
            <span class="kpi-subval">${diag.physIspPing.lossPct.toFixed(0)}%</span>
          </div>
        </div>
      </div>

      <div class="kpi-card">
        <div class="kpi-head">
          <span>Wi-Fi 与信道</span>
          <button class="icon-btn-ghost" data-nav="wifi" title="前往 Wi-Fi 信道优化" style="width:auto;padding:0 6px;font-size:11.5px;color:var(--accent-text);">
            信道分析 →
          </button>
        </div>
        <div class="kpi-main">
          <span class="kpi-value">${wifi.interface.connected ? `Ch ${wifi.interface.channel}` : "未连接"}</span>
          ${wifi.interface.connected ? `<span class="kpi-unit">${esc(wifi.interface.band)} · ${wifi.interface.channelWidth}MHz</span>` : ""}
        </div>
        <div class="seg-bar">
          <span class="seg-part" style="width:${curClean}%;background:var(--ok);"></span>
          <span class="seg-part" style="width:${Math.max(4, 100 - curClean)}%;background:var(--surface-control);"></span>
        </div>
        <div class="kpi-subrow">
          <div class="kpi-subitem clickable" data-nav="wifi">
            <span class="kpi-sublabel"><span class="dot ${wifi.interface.rssi >= -68 ? "ok" : "warn"}"></span>信号强度</span>
            <span class="kpi-subval">${wifi.interface.connected ? `${wifi.interface.rssi} dBm` : "-"}</span>
          </div>
          <div class="kpi-subitem clickable" data-nav="wifi">
            <span class="kpi-sublabel"><span class="dot accent"></span>推荐信道</span>
            <span class="kpi-subval">Ch ${activeBandBest ? activeBandBest.channel : wifi.band5.bestChannel} (${bestClean}分)</span>
          </div>
          <div class="kpi-subitem clickable" data-nav="proxy">
            <span class="kpi-sublabel"><span class="dot ${diag.proxy.mode === "none" ? "ok" : "warn"}"></span>代理模式</span>
            <span class="kpi-subval">${esc(diag.proxy.detectedClients[0] || (diag.proxy.mode === "none" ? "直连" : diag.proxy.modeLabel))}</span>
          </div>
        </div>
      </div>
    </div>

    <!-- Row 2: Verdict + Dual-Path Topology -->
    <div class="card section-gap">
      <div class="card-header" style="margin-bottom:10px;">
        <div>
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
            <span class="badge ${severityBadgeClass(diag.rootCause.severity)}">${esc(severityLabel(diag.rootCause.severity))}</span>
            <span class="badge purple">${esc(diag.proxy.modeLabel)}</span>
            ${diag.proxy.fakeIcmpDetected ? `<span class="badge accent">已识别 Fake-ICMP</span>` : ""}
            ${diag.proxy.fakeIpDetected ? `<span class="badge accent">Fake-IP DNS</span>` : ""}
            ${diag.awdl?.affected ? `<span class="badge warn">隔空投送信道冲突</span>` : ""}
            ${diag.rfCoex?.affected ? `<span class="badge warn">2.4GHz 射频共存干扰</span>` : ""}
            ${wifi.locationRedacted ? `<span class="badge muted">隐私模式 (SSID 隐藏)</span>` : ""}
          </div>
          <h3 class="card-title" style="font-size:15px;">${esc(diag.rootCause.title)}</h3>
          <p class="card-desc">${esc(diag.rootCause.summary)}</p>
        </div>
        <button class="btn btn-sm" data-nav="proxy">查看详细对比</button>
      </div>
      <div class="card-divider"></div>
      ${renderTopologySVG(wifi, diag)}
    </div>

    <!-- Row 3: Advice + Network Environment -->
    <div class="grid-overview-bottom section-gap">
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">优先优化建议 (${diag.advice.length})</h3>
            <p class="card-desc">按影响程度排序，可直接跳转路由器后台或安全清理异常代理。</p>
          </div>
          <button class="btn btn-sm" data-nav="wifi">Wi-Fi 信道分析 →</button>
        </div>
        <div class="advice-list">
          ${diag.advice
            .map(
              (a) => `
            <div class="advice-item">
              <div class="advice-left">
                <div class="icon-tile ${severityTileClass(a.severity)}">${severityTileIcon(a.severity)}</div>
                <div style="min-width:0;">
                  <div class="advice-title">
                    <span>${esc(a.title)}</span>
                    <span class="badge ${severityBadgeClass(a.severity)}">${esc(severityLabel(a.severity))}</span>
                  </div>
                  <div class="advice-desc">${esc(a.description)}</div>
                </div>
              </div>
              ${
                a.actionId
                  ? `<button class="btn btn-sm action-btn" data-action="${esc(a.actionId)}" data-param="${esc(a.actionParam ?? "")}">${esc(a.actionLabel || "执行")}</button>`
                  : ""
              }
            </div>
          `,
            )
            .join("")}
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">当前网络环境</h3>
            <p class="card-desc">物理网卡、网关与活跃路由参数</p>
          </div>
          <span class="mono" style="font-size:11.5px;color:var(--text-muted);">接口参数</span>
        </div>
        <div class="env-list">
          <div class="env-row">
            <div class="env-left">
              <div class="icon-tile ${wifi.interface.connected ? "accent" : "muted"}">${UI_ICONS.wifi}</div>
              <span class="dot ${wifi.interface.connected ? "ok" : "muted"}"></span>
              <span class="env-name">Wi-Fi</span>
            </div>
            <span class="env-val">${esc(wifiEnvText)}</span>
          </div>
          <div class="env-row">
            <div class="env-left">
              <div class="icon-tile cyan">${UI_ICONS.network}</div>
              <span class="dot ${r.physicalIp ? "ok" : "muted"}"></span>
              <span class="env-name">物理网卡 (${esc(r.physicalInterface || "en0")})</span>
            </div>
            <span class="env-val">${esc(r.physicalIp || "未分配 IP")}</span>
          </div>
          <div class="env-row">
            <div class="env-left">
              <div class="icon-tile ok">${UI_ICONS.router}</div>
              <span class="dot ${diag.gatewayPing.success ? "ok" : "warn"}"></span>
              <span class="env-name">路由器网关</span>
            </div>
            <span class="env-val">${esc(r.physicalGateway || "-")}</span>
          </div>
          <div class="env-row">
            <div class="env-left">
              <div class="icon-tile ${diag.proxy.mode === "none" ? "muted" : "purple"}">${UI_ICONS.globe}</div>
              <span class="dot ${diag.proxy.conflictDetected ? "warn" : diag.proxy.mode === "none" ? "muted" : "ok"}"></span>
              <span class="env-name">默认路由 / 隧道</span>
            </div>
            <span class="env-val">${esc(r.defaultInterface || "-")} · ${esc(diag.proxy.modeLabel)}</span>
          </div>
          <div class="env-row">
            <div class="env-left">
              <div class="icon-tile warn">${UI_ICONS.shield}</div>
              <span class="dot ${diag.systemDnsCheck.success ? "ok" : "danger"}"></span>
              <span class="env-name">系统 DNS</span>
            </div>
            <span class="env-val">${esc(r.systemDns[0] || r.dhcpDns[0] || "-")}</span>
          </div>
        </div>
      </div>
    </div>
  `;

  container.querySelector("#btn-overview-refresh")?.addEventListener("click", () => onDiagnose?.());

  container.querySelectorAll<HTMLElement>("[data-nav]").forEach((el) => {
    el.addEventListener("click", () => {
      if (el.dataset.nav) onNavigate(el.dataset.nav);
    });
  });

  container.querySelectorAll<HTMLButtonElement>(".action-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      onAction(btn.dataset.action ?? "", btn.dataset.param ?? "");
    });
  });
}
