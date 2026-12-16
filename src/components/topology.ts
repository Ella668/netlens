import type { DiagReport, HTTPProbeResult, WiFiReport } from "../mygo";
import { esc } from "./helpers";

function findProbe(probes: HTTPProbeResult[], path: string, urlSub: string): HTTPProbeResult | undefined {
  return probes.find((p) => p.path === path && p.url.includes(urlSub));
}

function edgeColor(ok: boolean, ms: number): string {
  if (!ok) return "#ef4444";
  if (ms > 250) return "#f59e0b";
  return "#22c55e";
}

function truncateText(s: string, maxLen: number): string {
  if (s.length <= maxLen) return s;
  return s.slice(0, maxLen - 1) + "…";
}

function edgePill(cx: number, cy: number, text: string, color: string): string {
  // Estimate width conservatively for mixed CJK + ASCII characters
  let units = 0;
  for (const ch of text) {
    units += ch.charCodeAt(0) > 255 ? 10 : 6;
  }
  const w = Math.max(46, Math.round(units + 16));
  const h = 20;
  const x = cx - w / 2;
  const y = cy - h / 2;
  return `
    <g>
      <rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${w}" height="${h}" rx="10"
            fill="var(--surface-elevated)" stroke="${color}" stroke-opacity="0.32" stroke-width="1" />
      <text x="${cx.toFixed(1)}" y="${(cy + 3.5).toFixed(1)}" text-anchor="middle"
            font-size="10" font-weight="600" fill="${color}">${esc(text)}</text>
    </g>
  `;
}

/**
 * Renders an interactive SVG 5-Hop dual-path (Physical Direct vs Proxy/TUN) network topology diagram.
 */
export function renderTopologySVG(wifi: WiFiReport, diag: DiagReport): string {
  const proxy = diag.proxy;
  const r = proxy.routing;
  const gw = diag.gatewayPing;
  const phys = diag.physIspPing;
  const defPing = diag.defaultIspPing;

  const domPhys =
    findProbe(diag.httpProbes, "physical_direct", "baidu.com") ??
    findProbe(diag.httpProbes, "physical_direct", "miui");
  const domProxy = findProbe(diag.httpProbes, "system_proxy", "baidu.com");
  const globalProbes = diag.httpProbes.filter((p) => p.path === "system_proxy" && p.category === "global");
  const globalOK = globalProbes.filter((p) => p.success);
  const avgGlobalMs = globalOK.length > 0 ? globalOK.reduce((s, p) => s + p.totalMs, 0) / globalOK.length : 0;

  const gwColor = gw.success ? (gw.avgMs > 30 || gw.jitterMs > 30 || gw.lossPct >= 10 ? "#f59e0b" : "#22c55e") : "#f59e0b";
  const physColor = phys.success ? (phys.lossPct > 2 || phys.avgMs > 90 ? "#f59e0b" : "#22c55e") : "#ef4444";
  const domPhysColor = domPhys ? edgeColor(domPhys.success, domPhys.totalMs) : physColor;
  const hasProxy = proxy.mode !== "none";
  const proxyBroken =
    (proxy.systemProxy.httpEnable || proxy.systemProxy.httpsEnable || proxy.systemProxy.socksEnable) &&
    !proxy.systemProxy.reachable;
  const proxyNodeColor = !hasProxy ? "#64748b" : proxyBroken ? "#ef4444" : proxy.conflictDetected ? "#f59e0b" : "#a78bfa";
  const globalColor = globalOK.length > 0 ? "#22c55e" : hasProxy ? "#ef4444" : "#f59e0b";

  const wifiLabel = wifi.interface.connected
    ? `Ch ${wifi.interface.channel} · ${wifi.interface.rssi} dBm`
    : "未连接 Wi-Fi";
  const gwLabel = gw.success ? `${gw.avgMs.toFixed(1)}ms ${gw.method}` : "禁Ping/超时";
  const physLabel = phys.success ? `${phys.avgMs.toFixed(1)} ms · 丢包 ${phys.lossPct.toFixed(0)}%` : "直连超时";
  const domPhysLabel = domPhys?.success ? `${domPhys.totalMs.toFixed(0)} ms` : "失败";

  const proxyClients = truncateText(
    proxy.detectedClients.length > 0 ? proxy.detectedClients.join(" · ") : proxy.modeLabel,
    20,
  );
  const proxyTargetSub = proxy.tunActive
    ? `${r.defaultInterface} (MTU ${r.defaultMtu || "-"})`
    : hasProxy
      ? proxy.modeLabel
      : "未开启";

  const splitBadge = domProxy?.success
    ? `国内 ${domProxy.totalMs.toFixed(0)} ms`
    : hasProxy
      ? "国内异常"
      : "直连";
  const globalBadge =
    globalOK.length > 0
      ? `国际 ${avgGlobalMs.toFixed(0)} ms (${globalOK.length}/${globalProbes.length})`
      : `国际不可达 (0/${globalProbes.length})`;

  const bottomEdgeLabel =
    proxy.fakeIcmpDetected && defPing
      ? `假Ping ${defPing.avgMs.toFixed(2)}ms · Fake-ICMP`
      : hasProxy
        ? "系统默认路由 / 代理"
        : "无代理";

  return `
  <svg viewBox="0 0 980 256" style="width: 100%; height: auto; display: block;">
    <!-- Edges (drawn behind pills and nodes) -->
    <line x1="162" y1="128" x2="268" y2="128" stroke="${gwColor}" stroke-opacity="0.85" stroke-width="2" />
    <path d="M 414 112 C 464 112, 514 60, 574 60" fill="none" stroke="${physColor}" stroke-opacity="0.85" stroke-width="2" />
    <path d="M 414 144 C 464 144, 514 194, 574 194" fill="none" stroke="${proxyNodeColor}" stroke-opacity="0.85" stroke-width="2" ${hasProxy ? "" : 'stroke-dasharray="4 4"'} />
    <line x1="740" y1="60" x2="810" y2="60" stroke="${domPhysColor}" stroke-opacity="0.85" stroke-width="2" />
    <line x1="740" y1="194" x2="810" y2="194" stroke="${globalColor}" stroke-opacity="0.85" stroke-width="2" />

    <!-- Edge Pill Labels -->
    ${edgePill(215, 110, gwLabel, gwColor)}
    ${edgePill(494, 58, "IP_BOUND_IF 直测", physColor)}
    ${edgePill(494, 196, bottomEdgeLabel, proxyNodeColor)}
    ${edgePill(775, 42, domPhysLabel, domPhysColor)}

    <!-- Node 1: Mac -->
    <g transform="translate(12, 84)">
      <rect width="150" height="88" rx="12" fill="var(--surface-nested)" stroke="var(--border-strong)" stroke-width="1" />
      <circle cx="136" cy="18" r="3.5" fill="${wifi.interface.connected ? "#22c55e" : "#f59e0b"}" />
      <text x="14" y="25" font-size="12" font-weight="650" fill="var(--text)">本机 Mac (${esc(r.physicalInterface || "en0")})</text>
      <text x="14" y="47" font-size="11" fill="var(--text-secondary)" font-family="var(--mono)">${esc(r.physicalIp || "未分配 IP")}</text>
      <text x="14" y="68" font-size="10.5" fill="var(--accent-text)" font-weight="600">${esc(wifiLabel)}</text>
    </g>

    <!-- Node 2: Router Gateway -->
    <g transform="translate(268, 84)">
      <rect width="146" height="88" rx="12" fill="var(--surface-nested)" stroke="var(--border-strong)" stroke-width="1" />
      <circle cx="132" cy="18" r="3.5" fill="${gwColor}" />
      <text x="14" y="25" font-size="12" font-weight="650" fill="var(--text)">路由器网关</text>
      <text x="14" y="47" font-size="11" fill="var(--text-secondary)" font-family="var(--mono)">${esc(r.physicalGateway || "未知")}</text>
      <text x="14" y="68" font-size="10.5" fill="var(--text-muted)">DHCP: ${esc(truncateText(r.dhcpDns?.[0] || "-", 15))}</text>
    </g>

    <!-- Node 3A: Physical ISP Direct -->
    <g transform="translate(574, 20)">
      <rect width="166" height="80" rx="12" fill="var(--surface-nested)" stroke="var(--border-strong)" stroke-width="1" />
      <circle cx="152" cy="18" r="3.5" fill="${physColor}" />
      <text x="14" y="24" font-size="12" font-weight="650" fill="var(--text)">物理宽带直连</text>
      <text x="14" y="45" font-size="10.5" fill="${physColor}" font-weight="600">${esc(physLabel)}</text>
      <text x="14" y="64" font-size="10" fill="var(--text-muted)">真实 TTL ${phys.ttl || "-"} · 纯净物理通道</text>
    </g>

    <!-- Node 4A: Domestic Direct Target -->
    <g transform="translate(810, 20)">
      <rect width="158" height="80" rx="12" fill="var(--surface-nested)" stroke="var(--border-strong)" stroke-width="1" />
      <circle cx="144" cy="18" r="3.5" fill="${domPhysColor}" />
      <text x="14" y="24" font-size="12" font-weight="650" fill="var(--text)">国内直连基准</text>
      <text x="14" y="45" font-size="10.5" fill="${domPhysColor}" font-weight="600">HTTP ${esc(domPhysLabel)}</text>
      <text x="14" y="64" font-size="10" fill="var(--text-muted)">对比是否误走代理</text>
    </g>

    <!-- Node 3B: Proxy / TUN Layer -->
    <g transform="translate(574, 154)">
      <rect width="166" height="80" rx="12" fill="var(--surface-nested)" stroke="var(--border-strong)" stroke-width="1" />
      <circle cx="152" cy="18" r="3.5" fill="${proxyNodeColor}" />
      <text x="14" y="24" font-size="12" font-weight="650" fill="var(--text)">代理与分流层</text>
      <text x="14" y="45" font-size="10.5" fill="${proxyNodeColor}" font-weight="600">${esc(proxyClients)}</text>
      <text x="14" y="64" font-size="10" fill="var(--text-muted)">${esc(truncateText(proxyTargetSub, 18))}${proxy.fakeIpDetected ? " · Fake-IP" : ""}</text>
    </g>

    <!-- Node 4B: System / Global Path -->
    <g transform="translate(810, 154)">
      <rect width="158" height="80" rx="12" fill="var(--surface-nested)" stroke="var(--border-strong)" stroke-width="1" />
      <circle cx="144" cy="18" r="3.5" fill="${globalColor}" />
      <text x="14" y="24" font-size="12" font-weight="650" fill="var(--text)">系统路径访问结果</text>
      <text x="14" y="45" font-size="10.5" fill="var(--text-secondary)" font-weight="600">${esc(splitBadge)}</text>
      <text x="14" y="64" font-size="10.5" fill="${globalColor}" font-weight="600">${esc(globalBadge)}</text>
    </g>
  </svg>
  `;
}
