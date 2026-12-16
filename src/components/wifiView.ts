import type { AnalyzeOptions, BandAnalysis, WiFiReport } from "../mygo";
import { esc, scoreTone } from "./helpers";
import { UI_ICONS } from "./icons";
import { renderSpectrumChart } from "./spectrum";

export interface WiFiViewState {
  selectedBand: "2.4GHz" | "5GHz" | "6GHz";
  options: AnalyzeOptions;
}

export function renderWiFiView(
  container: HTMLElement,
  report: WiFiReport | null,
  state: WiFiViewState,
  onRescan: () => void,
  onOptionsChange: (opts: AnalyzeOptions) => void,
  onBandChange: (band: "2.4GHz" | "5GHz" | "6GHz") => void,
  onAction: (actionId: string, param: string) => void,
  gatewayIP: string,
): void {
  if (!report) {
    container.innerHTML = `
      <div class="card empty-state">
        <div class="icon-tile accent" style="margin:0 auto 12px;width:42px;height:42px;border-radius:12px;">${UI_ICONS.wifi}</div>
        <h3 style="margin:0 0 6px;font-size:15px;">暂无 Wi-Fi 扫描数据</h3>
        <p style="margin:0 0 16px;color:var(--text-secondary);">点击下方按钮单独扫描周边 Wi-Fi 信道与信号分布，或点击右上角执行全面诊断。</p>
        <button class="btn btn-primary btn-sm" id="btn-rescan-wifi">${UI_ICONS.refresh}<span>立即扫描 Wi-Fi</span></button>
      </div>
    `;
    container.querySelector("#btn-rescan-wifi")?.addEventListener("click", onRescan);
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
              <span class="badge ${idx === 0 ? "ok" : "muted"}">${idx === 0 ? "首选推荐" : `备选 #${idx + 1}`}</span>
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

  container.querySelector("#btn-rescan-wifi")?.addEventListener("click", onRescan);
  container.querySelector("#btn-loc-perm")?.addEventListener("click", () => onAction("open_location_settings", ""));
  container.querySelector("#btn-open-router-wifi")?.addEventListener("click", () => onAction("open_router", gatewayIP));

  container.querySelectorAll<HTMLButtonElement>("#band-switch .seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const b = btn.dataset.band as "2.4GHz" | "5GHz" | "6GHz";
      if (b) onBandChange(b);
    });
  });

  container.querySelectorAll<HTMLButtonElement>("#width-switch .seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const w = Number(btn.dataset.width);
      if (w) onOptionsChange({ ...state.options, targetWidth5G: w });
    });
  });

  const chkDFS = container.querySelector<HTMLInputElement>("#chk-dfs");
  chkDFS?.addEventListener("change", () => {
    onOptionsChange({ ...state.options, includeDFS: chkDFS.checked });
  });

  const chkMesh = container.querySelector<HTMLInputElement>("#chk-mesh");
  chkMesh?.addEventListener("change", () => {
    onOptionsChange({ ...state.options, meshRepeaterMode: chkMesh.checked });
  });
}
