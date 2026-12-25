import type { EgressQualityReport, LeakReport } from "../mygo";
import { esc, fmtTime } from "./helpers";
import { UI_ICONS } from "./icons";

export interface BrowserWebRTCResult {
  supported: boolean;
  publicIPs: string[];
  localIPs: string[];
  mdnsHosts: string[];
  error?: string;
}

export interface PrivacyViewState {
  running: boolean;
  report: LeakReport | null;
  webrtc: BrowserWebRTCResult | null;
  egressRunning: boolean;
  egressReport: EgressQualityReport | null;
}

/**
 * Probes real WKWebView RTCPeerConnection ICE candidates (host / srflx / mDNS) to detect WebRTC leaks.
 */
export async function runBrowserWebRTCProbe(timeoutMs = 3200): Promise<BrowserWebRTCResult> {
  if (typeof RTCPeerConnection === "undefined") {
    return { supported: false, publicIPs: [], localIPs: [], mdnsHosts: [], error: "当前 WebView 不支持 RTCPeerConnection" };
  }

  const publicSet = new Set<string>();
  const localSet = new Set<string>();
  const mdnsSet = new Set<string>();

  return new Promise((resolve) => {
    let settled = false;
    let pc: RTCPeerConnection | null = null;
    const finish = (err?: string) => {
      if (settled) return;
      settled = true;
      window.clearTimeout(timer);
      try {
        pc?.close();
      } catch {
        // ignore close errors
      }
      resolve({
        supported: true,
        publicIPs: Array.from(publicSet),
        localIPs: Array.from(localSet),
        mdnsHosts: Array.from(mdnsSet),
        error: err,
      });
    };

    const timer = window.setTimeout(() => finish(), timeoutMs);

    try {
      pc = new RTCPeerConnection({
        iceServers: [
          { urls: "stun:stun.l.google.com:19302" },
          { urls: "stun:stun1.l.google.com:19302" },
          { urls: "stun:stun.cloudflare.com:3478" },
        ],
      });
      pc.createDataChannel("netlens");

      pc.onicecandidate = (ev) => {
        if (!ev.candidate) {
          finish();
          return;
        }
        const cand = ev.candidate.candidate || "";
        // Candidate format: candidate:<foundation> <component> <proto> <prio> <ip> <port> typ <type> ...
        const parts = cand.trim().split(/\s+/);
        const addr = parts[4] ?? "";
        const typIdx = parts.indexOf("typ");
        const candType = typIdx >= 0 ? parts[typIdx + 1] : "";

        if (!addr) return;
        if (addr.endsWith(".local")) {
          mdnsSet.add(addr);
        } else if (candType === "srflx" || candType === "prflx") {
          publicSet.add(addr);
        } else if (candType === "host") {
          if (isPrivateOrLinkLocal(addr)) {
            localSet.add(addr);
          } else {
            publicSet.add(addr);
          }
        }
      };

      pc.onicegatheringstatechange = () => {
        if (pc?.iceGatheringState === "complete") {
          finish();
        }
      };

      void pc
        .createOffer()
        .then((offer) => pc?.setLocalDescription(offer))
        .catch((err) => finish(err instanceof Error ? err.message : String(err)));
    } catch (err) {
      finish(err instanceof Error ? err.message : String(err));
    }
  });
}

function isPrivateOrLinkLocal(ip: string): boolean {
  if (ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("127.") || ip.startsWith("169.254.") || ip.startsWith("fe80:")) {
    return true;
  }
  if (ip.startsWith("172.")) {
    const second = Number(ip.split(".")[1]);
    if (second >= 16 && second <= 31) return true;
  }
  return false;
}

function statusBadge(status: string): { cls: string; text: string } {
  switch (status) {
    case "safe":
      return { cls: "ok", text: "安全 · 无泄漏" };
    case "leaked":
      return { cls: "danger", text: "检测到泄漏" };
    case "warning":
      return { cls: "warn", text: "需核查" };
    case "disabled":
      return { cls: "ok", text: "已隔离/未启用" };
    case "direct":
      return { cls: "accent", text: "直连基准" };
    default:
      return { cls: "muted", text: status };
  }
}

function renderEgressQualityCard(state: PrivacyViewState): string {
  const eq = state.egressReport;
  const ipBadgeCls = eq?.ipType === "residential" ? "ok" : eq?.ipType === "datacenter" ? "warn" : "muted";
  return `
    <div class="card section-gap">
      <div class="card-header">
        <div>
          <h3 class="card-title">出口 IP 纯净度与常用服务可达性矩阵</h3>
          <p class="card-desc">识别当前出口属于原生家宽或机房云主机 IP，并实测 Cloudflare、Google、GitHub、OpenAI、Claude、YouTube 与 Netflix 的可用性与风控拦截情况。</p>
        </div>
        <button class="btn btn-sm" id="btn-run-egress" ${state.egressRunning ? "disabled" : ""}>
          ${state.egressRunning ? "检测中…" : eq ? "重新检测出口质量" : "检测出口与服务可用性"}
        </button>
      </div>
      ${
        !eq
          ? `<div class="empty-state" style="padding:20px 12px;">${state.egressRunning ? "正在并发探测出口 ASN 归属与 7 项核心服务可达性…" : "点击右上角按钮排查代理出口是否被 AI/流媒体风控拦截"}</div>`
          : `
        <div class="notice-banner ${eq.restrictedCount > 0 ? "warn" : ""}" style="margin-bottom:12px;">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <span class="badge ${ipBadgeCls}">${esc(eq.ipTypeLabel)}</span>
            ${eq.cloudflareColo ? `<span class="badge accent">CF 节点 ${esc(eq.cloudflareColo)}${eq.cloudflareLoc ? ` (${esc(eq.cloudflareLoc)})` : ""}</span>` : ""}
            <strong>${esc(eq.summary)}</strong>
          </div>
          <span class="mono" style="font-size:11.5px;color:var(--text-muted);">${esc(fmtTime(eq.timestamp))}</span>
        </div>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>服务名称</th>
                <th>类别</th>
                <th>状态</th>
                <th class="num-col">响应耗时</th>
                <th>探测详情</th>
              </tr>
            </thead>
            <tbody>
              ${eq.services
                .map(
                  (s) => `
                <tr>
                  <td><strong>${esc(s.name)}</strong></td>
                  <td><span class="badge muted">${esc(s.category.toUpperCase())}</span></td>
                  <td><span class="badge ${s.status === "reachable" ? "ok" : s.status === "restricted" ? "warn" : "danger"}">${s.status === "reachable" ? "可用" : s.status === "restricted" ? "受限/风控" : "不可达"}</span></td>
                  <td class="num-col">${s.latencyMs > 0 ? `${s.latencyMs.toFixed(0)} ms` : "-"}</td>
                  <td style="color:var(--text-secondary);">${esc(s.detail)}</td>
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
}

export function renderPrivacyView(
  container: HTMLElement,
  state: PrivacyViewState,
  onRunLeakTest: () => void,
  onRunEgressCheck?: () => void,
): void {
  const r = state.report;
  const rtc = state.webrtc;

  if (!r) {
    container.innerHTML = `
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">DNS / WebRTC / IPv6 隐私与泄漏检测</h3>
            <p class="card-desc">检测代理开启时是否存在 DNS 回落本地解析、WebRTC/UDP 暴露真实公网 IP，或 IPv6 绕过代理直出物理宽带。</p>
          </div>
          <button class="btn btn-primary btn-sm" id="btn-run-leak" ${state.running ? "disabled" : ""}>
            ${state.running ? "检测中…" : "立即开始检测"}
          </button>
        </div>
        <div class="empty-state" style="padding:36px 16px;">
          ${state.running ? "正在并发探测出口 IPv4/IPv6、EDNS 递归节点、原生 UDP STUN 与浏览器 WebRTC ICE…" : "点击右上角按钮开始检测。"}
        </div>
      </div>
      ${renderEgressQualityCard(state)}
    `;
    container.querySelector("#btn-run-leak")?.addEventListener("click", onRunLeakTest);
    container.querySelector("#btn-run-egress")?.addEventListener("click", () => onRunEgressCheck?.());
    return;
  }

  // Cross-check browser WebRTC srflx against physical/proxy IPs
  const physIP = r.physicalExitIpv4.success ? r.physicalExitIpv4.ip : "";
  const proxyIP = r.proxyExitIpv4.success ? r.proxyExitIpv4.ip : "";
  const rtcLeaked = Boolean(
    r.proxyActive &&
      rtc &&
      rtc.publicIPs.some((ip) => ip === physIP && ip !== proxyIP),
  );

  const effectiveWebRTCStatus = rtcLeaked ? "leaked" : r.stunLeak.status;
  const overallCls = statusBadge(rtcLeaked ? "leaked" : r.overallStatus);
  const dnsBadge = statusBadge(r.dnsLeak.status);
  const stunBadge = statusBadge(effectiveWebRTCStatus);
  const v6Badge = statusBadge(r.ipv6Leak.status);

  const rtcPublicText =
    rtc && rtc.publicIPs.length > 0
      ? rtc.publicIPs.join(", ")
      : rtc?.supported
        ? "未暴露公网 IP（已被隔离或阻断）"
        : rtc?.error || "未检测";
  const rtcLocalText =
    rtc && rtc.mdnsHosts.length > 0
      ? `mDNS 隐私混淆 (${rtc.mdnsHosts.length} 个 .local)`
      : rtc && rtc.localIPs.length > 0
        ? `局域网直出 IP: ${rtc.localIPs.join(", ")}`
        : "无额外本地候选";

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px;">
            <span class="badge ${overallCls.cls}">${esc(overallCls.text)}</span>
            <span class="badge purple">${esc(r.proxyModeLabel)}</span>
            <span class="mono" style="font-size:11.5px;color:var(--text-muted);">检测于 ${esc(fmtTime(r.timestamp))}</span>
          </div>
          <h3 class="card-title">${esc(rtcLeaked ? "检测到浏览器 WebRTC 暴露了物理公网 IP" : r.overallSummary)}</h3>
        </div>
        <button class="btn btn-primary btn-sm" id="btn-run-leak" ${state.running ? "disabled" : ""}>
          ${state.running ? "重新检测中…" : "重新检测泄漏"}
        </button>
      </div>

      <div class="grid-3">
        <div class="kpi-card-nested">
          <div class="card-header" style="margin-bottom:4px;">
            <div style="display:flex;align-items:center;gap:9px;">
              <div class="icon-tile ${dnsBadge.cls === "danger" ? "danger" : dnsBadge.cls === "warn" ? "warn" : "accent"}">${UI_ICONS.globe}</div>
              <h4 class="card-title">1. DNS 泄漏检测</h4>
            </div>
            <span class="badge ${dnsBadge.cls}">${esc(dnsBadge.text)}</span>
          </div>
          <div class="card-body-fill" style="justify-content:flex-start;">
            <div style="font-weight:600;margin-bottom:4px;">${esc(r.dnsLeak.title)}</div>
            <p class="card-desc">${esc(r.dnsLeak.summary)}</p>
          </div>
        </div>

        <div class="kpi-card-nested">
          <div class="card-header" style="margin-bottom:4px;">
            <div style="display:flex;align-items:center;gap:9px;">
              <div class="icon-tile ${stunBadge.cls === "danger" ? "danger" : stunBadge.cls === "warn" ? "warn" : "purple"}">${UI_ICONS.shield}</div>
              <h4 class="card-title">2. WebRTC / UDP 泄漏</h4>
            </div>
            <span class="badge ${stunBadge.cls}">${esc(stunBadge.text)}</span>
          </div>
          <div class="card-body-fill" style="justify-content:flex-start;">
            <div style="font-weight:600;margin-bottom:4px;">${esc(rtcLeaked ? "浏览器 WebRTC 暴露真实 IP" : r.stunLeak.title)}</div>
            <p class="card-desc">${esc(
              rtcLeaked
                ? `WKWebView WebRTC ICE 收集到物理公网 IP (${rtc?.publicIPs.join(", ")})，与代理出口 (${proxyIP || "-"}) 不一致。`
                : r.stunLeak.summary,
            )}</p>
          </div>
        </div>

        <div class="kpi-card-nested">
          <div class="card-header" style="margin-bottom:4px;">
            <div style="display:flex;align-items:center;gap:9px;">
              <div class="icon-tile ${v6Badge.cls === "danger" ? "danger" : v6Badge.cls === "warn" ? "warn" : "ok"}">${UI_ICONS.network}</div>
              <h4 class="card-title">3. IPv6 旁路泄漏</h4>
            </div>
            <span class="badge ${v6Badge.cls}">${esc(v6Badge.text)}</span>
          </div>
          <div class="card-body-fill" style="justify-content:flex-start;">
            <div style="font-weight:600;margin-bottom:4px;">${esc(r.ipv6Leak.title)}</div>
            <p class="card-desc">${esc(r.ipv6Leak.summary)}</p>
          </div>
        </div>
      </div>
    </div>

    <div class="card section-gap">
      <div class="card-header">
        <div>
          <h3 class="card-title">出口身份对比矩阵（物理直连 vs 代理路径 vs 浏览器 WebRTC）</h3>
          <p class="card-desc">如果代理已开启，而任意系统出口、DNS 或 STUN/WebRTC 显示与物理宽带一致，即代表存在旁路泄漏。</p>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>检测通道</th>
              <th>观测地址 / IP</th>
              <th>归属地 / 运营商</th>
              <th class="num-col">耗时</th>
              <th>判定说明</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td><strong>物理宽带直连 IPv4</strong> <span class="badge muted">IP_BOUND_IF</span></td>
              <td class="mono">${esc(r.physicalExitIpv4.success ? r.physicalExitIpv4.ip : "-")}</td>
              <td>${esc(r.physicalExitIpv4.success ? `${r.physicalExitIpv4.country} · ${r.physicalExitIpv4.isp}` : r.physicalExitIpv4.error || "失败")}</td>
              <td class="num-col">${r.physicalExitIpv4.latencyMs ? `${r.physicalExitIpv4.latencyMs.toFixed(0)} ms` : "-"}</td>
              <td>物理网卡真实公网基准</td>
            </tr>
            <tr>
              <td><strong>代理 / 系统路径 IPv4</strong></td>
              <td class="mono">${esc(r.proxyExitIpv4.success ? r.proxyExitIpv4.ip : "-")}</td>
              <td>${esc(r.proxyExitIpv4.success ? `${r.proxyExitIpv4.country} · ${r.proxyExitIpv4.isp}` : r.proxyExitIpv4.error || "失败")}</td>
              <td class="num-col">${r.proxyExitIpv4.latencyMs ? `${r.proxyExitIpv4.latencyMs.toFixed(0)} ms` : "-"}</td>
              <td>${r.proxyActive ? "当前代理出站 IP" : "当前未启用代理"}</td>
            </tr>
            <tr>
              <td><strong>系统 / 代理路径 IPv6</strong></td>
              <td class="mono">${esc(r.proxyExitIpv6.success ? r.proxyExitIpv6.ip : "无 IPv6 出站")}</td>
              <td>${esc(r.proxyExitIpv6.success ? `${r.proxyExitIpv6.country} · ${r.proxyExitIpv6.isp}` : "-")}</td>
              <td class="num-col">${r.proxyExitIpv6.success ? `${r.proxyExitIpv6.latencyMs.toFixed(0)} ms` : "-"}</td>
              <td><span class="badge ${v6Badge.cls}">${esc(v6Badge.text)}</span></td>
            </tr>
            <tr>
              <td><strong>系统出口递归 DNS</strong> <span class="badge muted">EDNS</span></td>
              <td class="mono">${esc(r.dnsLeak.systemResolvers.map((d) => d.ip).join(", ") || "-")}</td>
              <td>${esc(r.dnsLeak.systemResolvers.map((d) => d.geo).join(" / ") || "-")}</td>
              <td class="num-col">${r.dnsLeak.systemResolvers[0] ? `${r.dnsLeak.systemResolvers[0].latencyMs.toFixed(0)} ms` : "-"}</td>
              <td><span class="badge ${dnsBadge.cls}">${esc(dnsBadge.text)}</span>${r.dnsLeak.physicalBaseline ? ` (物理基线: ${esc(r.dnsLeak.physicalBaseline.geo)})` : ""}</td>
            </tr>
            <tr>
              <td><strong>原生 UDP STUN 探测</strong> <span class="badge muted">RFC 5389</span></td>
              <td class="mono">${esc(r.stunLeak.systemStunIp || (r.stunLeak.systemStunBlocked ? "已阻断 / 超时" : "-"))}</td>
              <td>${esc(r.stunLeak.systemStunServer || "-")}</td>
              <td class="num-col">-</td>
              <td>物理直连 STUN: <span class="mono">${esc(r.stunLeak.physicalStunIp || "超时")}</span></td>
            </tr>
            <tr>
              <td><strong>WebView WebRTC ICE</strong> <span class="badge muted">浏览器内核</span></td>
              <td class="mono">${esc(rtcPublicText)}</td>
              <td>${esc(rtcLocalText)}</td>
              <td class="num-col">-</td>
              <td><span class="badge ${rtcLeaked ? "danger" : "ok"}">${rtcLeaked ? "WebRTC 暴露物理 IP" : "无 WebRTC 泄漏"}</span></td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    ${
      r.recommendations.length > 0 || rtcLeaked
        ? `
      <div class="card section-gap">
        <div class="card-header">
          <h3 class="card-title">泄漏修复建议</h3>
        </div>
        <div class="advice-list">
          ${r.recommendations
            .map(
              (rec) => `
            <div class="advice-item critical">
              <div class="advice-desc" style="color:var(--text);">${esc(rec)}</div>
            </div>
          `,
            )
            .join("")}
          ${
            rtcLeaked && r.stunLeak.status !== "leaked"
              ? `
            <div class="advice-item critical">
              <div class="advice-desc" style="color:var(--text);">浏览器 WebRTC 泄漏修复：当前系统底层 UDP STUN 未泄漏但浏览器内核仍采集到物理 IP，请在浏览器中禁用 WebRTC 非代理 UDP 或安装隐私扩展屏蔽 ICE srflx 候选。</div>
            </div>
          `
              : ""
          }
        </div>
      </div>
    `
        : ""
    }
    ${renderEgressQualityCard(state)}
  `;

  container.querySelector("#btn-run-leak")?.addEventListener("click", onRunLeakTest);
  container.querySelector("#btn-run-egress")?.addEventListener("click", () => onRunEgressCheck?.());
}
