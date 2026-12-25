import type { DNSSecurityReport, DiagReport } from "../mygo";
import { esc, fmtMs, fmtTime } from "./helpers";
import { UI_ICONS } from "./icons";

export function renderProxyView(
  container: HTMLElement,
  diag: DiagReport | null,
  onRunDNS: () => void,
  onAction: (actionId: string, param: string) => void,
  onDiagnose?: () => void,
  dnsSec?: { running: boolean; report: DNSSecurityReport | null },
  onRunDNSSec?: () => void,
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

    <div class="card section-gap">
      <div class="card-header">
        <div>
          <h3 class="card-title">DNS 劫持 / 污染检测与 DoH / DoT 加密测速</h3>
          <p class="card-desc">对比本地 UDP/53 与加密 DoH 解析结果识别 NXDOMAIN 劫持或域名污染，并实测主流 DoH (HTTPS) / DoT (TCP:853) 加密解析延迟。</p>
        </div>
        ${
          onRunDNSSec
            ? `<button class="btn btn-primary btn-sm" id="btn-dns-sec-run" ${dnsSec?.running ? "disabled" : ""}>
                ${dnsSec?.running ? "检测中…" : dnsSec?.report ? "重新检测安全与加密 DNS" : "检测劫持并测速 DoH/DoT"}
              </button>`
            : ""
        }
      </div>
      ${
        !dnsSec?.report
          ? `<div class="empty-state" style="padding:20px 12px;">${dnsSec?.running ? "正在并发测试 NXDOMAIN 劫持、UDP/DoH 一致性及 9 台 DoH/DoT 加密解析器…" : "点击右上角按钮排查运营商 DNS 劫持/污染，并选出最快的加密 DNS"}</div>`
          : `
        <div class="notice-banner ${dnsSec.report.overallStatus === "hijacked" ? "danger" : dnsSec.report.overallStatus === "warning" ? "warn" : ""}" style="margin-bottom:12px;">
          <div>
            <strong>${esc(dnsSec.report.summary)}</strong>
            <div style="font-size:12px;color:var(--text-secondary);margin-top:3px;">
              ${dnsSec.report.fastestDoh ? `最快 DoH: <b>${esc(dnsSec.report.fastestDoh)}</b>` : ""}
              ${dnsSec.report.fastestDot ? ` · 最快 DoT: <b>${esc(dnsSec.report.fastestDot)}</b>` : ""}
            </div>
          </div>
          <span class="mono" style="font-size:11.5px;color:var(--text-muted);">${esc(fmtTime(dnsSec.report.timestamp))}</span>
        </div>

        <div class="table-wrap" style="margin-bottom:14px;">
          <table>
            <thead>
              <tr>
                <th>探测域名 / 类型</th>
                <th>本地 UDP/53</th>
                <th>可信 DoH 对照</th>
                <th>状态</th>
                <th>判定说明</th>
              </tr>
            </thead>
            <tbody>
              ${dnsSec.report.hijackProbes
                .map(
                  (hp) => `
                <tr>
                  <td><strong>${esc(hp.domain)}</strong> <span class="badge muted">${hp.checkType === "nxdomain" ? "NXDOMAIN" : "一致性"}</span></td>
                  <td class="mono">${esc(hp.localUdpResult)}</td>
                  <td class="mono">${esc(hp.trustedDohResult)}</td>
                  <td><span class="badge ${hp.status === "clean" ? "ok" : hp.status === "hijacked" ? "danger" : hp.status === "unknown" ? "muted" : "warn"}">${esc(hp.status === "clean" ? "正常" : hp.status === "hijacked" ? "劫持" : hp.status === "poisoned" ? "污染/跨区" : hp.status === "inconsistent" ? "不一致" : "未知")}</span></td>
                  <td style="color:var(--text-secondary);">${esc(hp.detail)}</td>
                </tr>
              `,
                )
                .join("")}
            </tbody>
          </table>
        </div>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>加密 DNS 服务商</th>
                <th>协议</th>
                <th>区域</th>
                <th>TLS 版本</th>
                <th>状态</th>
                <th class="num-col">实测延迟</th>
                <th>解析结果</th>
              </tr>
            </thead>
            <tbody>
              ${dnsSec.report.encryptedResults
                .map(
                  (er) => `
                <tr>
                  <td><strong>${esc(er.name)}</strong></td>
                  <td><span class="badge ${er.protocol === "DoH" ? "accent" : "purple"}">${esc(er.protocol)}</span></td>
                  <td><span class="badge muted">${er.region === "cn" ? "国内" : "海外"}</span></td>
                  <td class="mono">${esc(er.tlsVersion || "-")}</td>
                  <td>${er.success ? `<span class="badge ok">可用</span>` : `<span class="badge danger">${esc(er.error || "超时")}</span>`}</td>
                  <td class="num-col"><strong>${er.success ? `${er.latencyMs.toFixed(1)} ms` : "-"}</strong></td>
                  <td class="mono">${esc(er.resolvedIp || "-")}</td>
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

  container.querySelector("#btn-dns-rebench")?.addEventListener("click", onRunDNS);
  container.querySelector("#btn-dns-sec-run")?.addEventListener("click", () => onRunDNSSec?.());
  container.querySelector("#btn-fix-dead-proxy")?.addEventListener("click", () => onAction("disable_dead_proxy", r.physicalService));
  container.querySelector("#btn-open-net-settings")?.addEventListener("click", () => onAction("open_proxy_settings", ""));
}
