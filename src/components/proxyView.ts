import type { DiagReport } from "../mygo";
import { esc, fmtMs } from "./helpers";
import { UI_ICONS } from "./icons";

export function renderProxyView(
  container: HTMLElement,
  diag: DiagReport | null,
  onRunDNS: () => void,
  onAction: (actionId: string, param: string) => void,
  onDiagnose?: () => void,
): void {
  if (!diag) {
    container.innerHTML = `
      <div class="card empty-state">
        <div class="icon-tile purple" style="margin:0 auto 12px;width:42px;height:42px;border-radius:12px;">${UI_ICONS.globe}</div>
        <h3 style="margin:0 0 6px;font-size:15px;">暂无代理与链路诊断数据</h3>
        <p style="margin:0 0 16px;color:var(--text-secondary);">点击下方按钮开始全面诊断，将同步检测 TUN / 系统代理、物理直连与 DNS 测速。</p>
        ${onDiagnose ? `<button class="btn btn-primary btn-sm" id="btn-proxy-start-diag">立即开始全面诊断</button>` : ""}
      </div>
    `;
    container.querySelector("#btn-proxy-start-diag")?.addEventListener("click", () => onDiagnose?.());
    return;
  }

  const p = diag.proxy;
  const r = p.routing;
  const sp = p.systemProxy;
  const envEntries = Object.entries(p.envProxies || {});

  const sysProxyDesc: string[] = [];
  if (sp.httpEnable) sysProxyDesc.push(`HTTP ${sp.httpProxy}:${sp.httpPort}`);
  if (sp.httpsEnable) sysProxyDesc.push(`HTTPS ${sp.httpsProxy}:${sp.httpsPort}`);
  if (sp.socksEnable) sysProxyDesc.push(`SOCKS ${sp.socksProxy}:${sp.socksPort}`);
  if (sp.pacEnable) sysProxyDesc.push(`PAC ${sp.pacUrl}`);

  container.innerHTML = `
    ${
      p.conflictDetected && p.conflictReason
        ? `
      <div class="notice-banner warn">
        <div>
          <strong>检测到代理配置冲突或异常</strong>
          <div style="font-size:12px;color:var(--text-secondary);">${esc(p.conflictReason)}</div>
        </div>
        ${
          (sp.httpEnable || sp.httpsEnable || sp.socksEnable) && !sp.reachable
            ? `<button class="btn btn-sm" id="btn-fix-dead-proxy">一键关闭失效系统代理</button>`
            : `<button class="btn btn-sm" id="btn-open-net-settings">打开网络设置</button>`
        }
      </div>
    `
        : ""
    }

    <div class="grid-2">
      <div class="card">
        <div class="card-header">
          <div style="display:flex;align-items:flex-start;gap:11px;">
            <div class="icon-tile purple">${UI_ICONS.globe}</div>
            <div style="min-width:0;">
              <h3 class="card-title">代理与虚拟网卡状态</h3>
              <p class="card-desc">${esc(p.summary)}</p>
            </div>
          </div>
          <span class="badge purple">${esc(p.modeLabel)}</span>
        </div>
        <div class="kv-row"><span class="kv-k">识别客户端</span><span class="kv-v">${esc(p.detectedClients.join(", ") || "未检测到")}</span></div>
        <div class="kv-row"><span class="kv-k">默认路由接口</span><span class="kv-v mono">${esc(r.defaultInterface || "-")} (MTU ${r.defaultMtu || "-"})</span></div>
        <div class="kv-row"><span class="kv-k">物理网卡接口</span><span class="kv-v mono">${esc(r.physicalInterface)} (${esc(r.physicalService)})</span></div>
        <div class="kv-row"><span class="kv-k">物理 IP / 网关</span><span class="kv-v mono">${esc(r.physicalIp || "-")} / ${esc(r.physicalGateway || "-")}</span></div>
        <div class="kv-row"><span class="kv-k">系统代理配置</span><span class="kv-v mono">${sysProxyDesc.length > 0 ? `<span class="dot ${sp.reachable ? "ok" : "danger"}" style="margin-right:6px;"></span>` : ""}${esc(sysProxyDesc.join(" · ") || "未开启")}${sysProxyDesc.length > 0 ? (sp.reachable ? " (端口正常)" : " (端口无响应!)") : ""}</span></div>
        <div class="kv-row"><span class="kv-k">终端环境变量</span><span class="kv-v mono">${envEntries.length > 0 ? esc(envEntries.map(([k, v]) => `${k}=${v}`).join("; ")) : "无"}</span></div>
        <div class="kv-row"><span class="kv-k">Fake-IP / Fake-ICMP</span><span class="kv-v">${p.fakeIpDetected ? "Fake-IP DNS 活跃" : "常规解析"} · ${p.fakeIcmpDetected ? "已识破假 Ping" : "无假 Ping"}</span></div>
      </div>

      <div class="card">
        <div class="card-header">
          <div style="display:flex;align-items:flex-start;gap:11px;">
            <div class="icon-tile cyan">${UI_ICONS.network}</div>
            <div style="min-width:0;">
              <h3 class="card-title">活跃隧道 (utun) 与 VPN 服务</h3>
              <p class="card-desc">用于识别 Loon / Clash / Surge / Tailscale 等虚拟网卡接管情况。</p>
            </div>
          </div>
        </div>
        ${
          p.utuns.length === 0 && p.vpnServices.length === 0
            ? `<div style="color:var(--text-muted);padding:16px 0;">未检测到活跃的 utun 隧道或 VPN 服务。</div>`
            : `
          <div style="margin-bottom:10px;">
            ${p.utuns
              .map(
                (u) => `
              <div class="kv-row">
                <span class="kv-k mono">${esc(u.name)} (MTU ${u.mtu})</span>
                <span class="kv-v mono">${esc(u.ip)} · <span class="badge accent">${esc(u.hint)}</span></span>
              </div>
            `,
              )
              .join("")}
          </div>
          <div>
            ${p.vpnServices
              .map(
                (v) => `
              <div class="kv-row">
                <span class="kv-k">${esc(v.name)} <span class="mono" style="font-size:11px;color:var(--text-muted);">(${esc(v.bundleId)})</span></span>
                <span class="kv-v"><span class="badge ${v.connected ? "ok" : "muted"}">${esc(v.status)}</span></span>
              </div>
            `,
              )
              .join("")}
          </div>
        `
        }
      </div>
    </div>

    <div class="card section-gap">
      <div class="card-header">
        <div>
          <h3 class="card-title">物理直连 vs 代理路径 HTTP 分段耗时对比</h3>
          <p class="card-desc">对比同一国内站点在「物理直出 (IP_BOUND_IF)」与「系统/代理路径」的耗时，可一眼识别国内流量是否误走代理。</p>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>测试目标</th>
              <th>测试路径</th>
              <th>状态</th>
              <th class="num-col">DNS</th>
              <th class="num-col">TCP</th>
              <th class="num-col">TLS</th>
              <th class="num-col">TTFB</th>
              <th class="num-col">总耗时</th>
              <th>解析 IP</th>
            </tr>
          </thead>
          <tbody>
            ${diag.httpProbes
              .map(
                (h) => `
              <tr>
                <td><strong>${esc(h.name)}</strong></td>
                <td><span class="badge ${h.path === "physical_direct" ? "ok" : "purple"}">${h.path === "physical_direct" ? "物理直出" : "系统/代理"}</span></td>
                <td>${h.success ? `<span class="badge ok">HTTP ${h.statusCode}</span>` : `<span class="badge danger">${esc(h.error || "失败")}</span>`}</td>
                <td class="num-col">${fmtMs(h.dnsMs)}</td>
                <td class="num-col">${fmtMs(h.tcpMs)}</td>
                <td class="num-col">${fmtMs(h.tlsMs)}</td>
                <td class="num-col">${fmtMs(h.ttfbMs)}</td>
                <td class="num-col"><strong>${fmtMs(h.totalMs)}</strong></td>
                <td class="mono">${esc(h.remoteIp || "-")}</td>
              </tr>
            `,
              )
              .join("")}
          </tbody>
        </table>
      </div>
    </div>

    <div class="card section-gap">
      <div class="card-header">
        <div>
          <h3 class="card-title">DNS 测速对比（经物理网卡直测 UDP/53）</h3>
          <p class="card-desc">系统当前解析器：${esc(r.systemDns.join(", ") || "-")} (${esc(r.systemDnsInterface || "-")}) · DHCP 下发 DNS：${esc(r.dhcpDns.join(", ") || "-")}</p>
        </div>
        <button class="btn btn-sm" id="btn-dns-rebench">重测 DNS</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>DNS 服务商</th>
              <th>服务器 IP</th>
              <th>类型</th>
              <th>状态</th>
              <th class="num-col">物理直连延迟</th>
              <th>解析结果</th>
            </tr>
          </thead>
          <tbody>
            ${diag.dnsBenchmarks
              .map(
                (d, idx) => `
              <tr>
                <td><strong>${esc(d.name)}</strong> ${idx === 0 && d.success ? `<span class="badge ok">最快</span>` : ""}</td>
                <td class="mono">${esc(d.server)}</td>
                <td><span class="badge muted">${d.source === "dhcp" ? "路由器 DHCP" : d.source === "public_cn" ? "国内公共" : "海外公共"}</span></td>
                <td>${d.success ? `<span class="badge ok">正常</span>` : `<span class="badge danger">${esc(d.error || "超时")}</span>`}</td>
                <td class="num-col"><strong>${d.success ? `${d.latencyMs.toFixed(1)} ms` : "-"}</strong></td>
                <td class="mono">${esc(d.resolvedIp || "-")}</td>
              </tr>
            `,
              )
              .join("")}
          </tbody>
        </table>
      </div>
    </div>
  `;

  container.querySelector("#btn-dns-rebench")?.addEventListener("click", onRunDNS);
  container.querySelector("#btn-fix-dead-proxy")?.addEventListener("click", () => onAction("disable_dead_proxy", r.physicalService));
  container.querySelector("#btn-open-net-settings")?.addEventListener("click", () => onAction("open_proxy_settings", ""));
}
