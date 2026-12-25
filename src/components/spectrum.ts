import type { BandAnalysis, ChannelScore, NetworkAP, WiFiReport } from "../mygo";
import { esc } from "./helpers";

interface AxisPoint {
  channel: number;
  freqMHz: number;
  x: number;
}

interface BBox {
  x1: number;
  y1: number;
  x2: number;
  y2: number;
}

const AP_COLORS = [
  "#38bdf8",
  "#a78bfa",
  "#f59e0b",
  "#ec4899",
  "#14b8a6",
  "#fb923c",
  "#818cf8",
  "#22c55e",
];

function boxesOverlap(a: BBox, b: BBox): boolean {
  return !(a.x2 <= b.x1 || a.x1 >= b.x2 || a.y2 <= b.y1 || a.y1 >= b.y2);
}

/**
 * Renders an interactive SVG Wi-Fi channel spectrum chart with collision-free labels and hover tooltips.
 */
export function renderSpectrumChart(
  container: HTMLElement,
  report: WiFiReport,
  selectedBand: "2.4GHz" | "5GHz" | "6GHz",
): void {
  const analysis: BandAnalysis | undefined =
    selectedBand === "2.4GHz"
      ? report.band24
      : selectedBand === "5GHz"
        ? report.band5
        : report.band6;

  if (!analysis) {
    container.innerHTML = `<div class="empty-state">未检测到 ${esc(selectedBand)} 频段活动</div>`;
    return;
  }

  const width = 880;
  const height = 318;
  const padL = 48;
  const padR = 24;
  const padT = 48;
  const padB = 58;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const aps = report.networks.filter((n) => n.band === selectedBand);
  const candidates = analysis.candidates;

  // Map frequency (MHz) -> X coordinate
  let freqToX: (mhz: number) => number;
  const axisTicks: AxisPoint[] = [];
  const splitNotes: Array<{ x: number; label: string }> = [];

  if (selectedBand === "2.4GHz") {
    const minF = 2400;
    const maxF = 2484;
    freqToX = (f) => padL + ((f - minF) / (maxF - minF)) * plotW;
    for (const c of candidates) {
      axisTicks.push({ channel: c.channel, freqMHz: c.centerFreqMHz, x: freqToX(c.centerFreqMHz) });
    }
  } else if (selectedBand === "5GHz") {
    const hasMid = candidates.some((c) => c.channel >= 100 && c.channel <= 144);
    const segments = hasMid
      ? [
          { min: 5160, max: 5340, weight: 0.34, label: "UNII-1 / 2A" },
          { min: 5480, max: 5720, weight: 0.40, label: "UNII-2C (DFS)" },
          { min: 5730, max: 5850, weight: 0.26, label: "UNII-3" },
        ]
      : [
          { min: 5160, max: 5340, weight: 0.54, label: "UNII-1 / 2A (36–64)" },
          { min: 5730, max: 5850, weight: 0.46, label: "UNII-3 (149–165)" },
        ];

    const gapPx = 20;
    const availW = plotW - gapPx * (segments.length - 1);
    let cursor = padL;
    const mapped = segments.map((s) => {
      const segW = availW * s.weight;
      const item = { ...s, x0: cursor, x1: cursor + segW };
      cursor += segW + gapPx;
      return item;
    });

    for (const s of mapped) {
      splitNotes.push({ x: (s.x0 + s.x1) / 2, label: s.label });
    }

    freqToX = (f: number) => {
      for (const s of mapped) {
        if (f >= s.min - 40 && f <= s.max + 40) {
          const clamped = Math.max(s.min, Math.min(s.max, f));
          return s.x0 + ((clamped - s.min) / (s.max - s.min)) * (s.x1 - s.x0);
        }
      }
      return f < 5500 ? mapped[0]!.x0 : mapped[mapped.length - 1]!.x1;
    };

    for (const c of candidates) {
      axisTicks.push({ channel: c.channel, freqMHz: c.centerFreqMHz, x: freqToX(c.centerFreqMHz) });
    }
  } else {
    const minF = 5940;
    const maxF = 7125;
    freqToX = (f) => padL + ((f - minF) / (maxF - minF)) * plotW;
    for (const c of candidates) {
      axisTicks.push({ channel: c.channel, freqMHz: c.centerFreqMHz, x: freqToX(c.centerFreqMHz) });
    }
  }

  const rssiToY = (rssi: number) => {
    const clamped = Math.max(-100, Math.min(-20, rssi));
    return padT + ((clamped - -20) / (-100 - -20)) * plotH;
  };
  const baseY = padT + plotH;

  const curCand = candidates.find((c) => c.isCurrent);
  const bestCand: ChannelScore | undefined = analysis.topRecommendations[0];

  // Clean horizontal legend strip at top (prevents current vs recommended callouts from ever overlapping!)
  let legendSVG = "";
  let legendX = padL;
  if (curCand) {
    const label = `当前信道: Ch ${curCand.channel} (${curCand.width}MHz)`;
    const lw = label.length * 7.4 + 26;
    legendSVG += `
      <g transform="translate(${legendX}, 10)">
        <rect width="${lw.toFixed(0)}" height="22" rx="11" fill="rgba(59, 130, 246, 0.12)" stroke="#3b82f6" stroke-width="1" />
        <circle cx="12" cy="11" r="4" fill="#3b82f6" />
        <text x="21" y="14.5" font-size="10.5" font-weight="650" fill="#3b82f6">${esc(label)}</text>
      </g>`;
    legendX += lw + 10;
  }
  if (bestCand) {
    const label = `首选推荐: Ch ${bestCand.channel} (${bestCand.width}MHz · ${bestCand.score}分)`;
    const lw = label.length * 7.4 + 28;
    legendSVG += `
      <g transform="translate(${legendX}, 10)">
        <rect width="${lw.toFixed(0)}" height="22" rx="11" fill="rgba(16, 185, 129, 0.14)" stroke="#10b981" stroke-width="1" />
        <circle cx="12" cy="11" r="4" fill="#10b981" />
        <text x="21" y="14.5" font-size="10.5" font-weight="650" fill="#10b981">${esc(label)}</text>
      </g>`;
    legendX += lw + 10;
  }
  if (selectedBand === "5GHz" && analysis.awdlRecommended) {
    const awdlCh = candidates.find((c) => c.awdlPreferred)?.channel ?? 149;
    const label = `隔空投送同频: Ch ${awdlCh}`;
    const lw = label.length * 7.4 + 28;
    legendSVG += `
      <g transform="translate(${legendX}, 10)">
        <rect width="${lw.toFixed(0)}" height="22" rx="11" fill="rgba(167, 139, 250, 0.14)" stroke="#a78bfa" stroke-width="1" />
        <circle cx="12" cy="11" r="4" fill="#a78bfa" />
        <text x="21" y="14.5" font-size="10.5" font-weight="650" fill="#a78bfa">${esc(label)}</text>
      </g>`;
    legendX += lw + 10;
  }
  legendSVG += `
    <text x="${width - padR}" y="25" text-anchor="end" font-size="10.5" fill="currentColor" opacity="0.55">
      悬停任意波形查看热点详情
    </text>`;

  // Highlight region boxes on plot (no floating text above boxes)
  let highlightSVG = "";
  if (curCand && (!bestCand || curCand.channel !== bestCand.channel)) {
    const x1 = freqToX(curCand.lowFreqMHz);
    const x2 = freqToX(curCand.highFreqMHz);
    const w = Math.max(18, x2 - x1);
    const rx = x2 - x1 < 18 ? (x1 + x2) / 2 - 9 : x1;
    highlightSVG += `
      <rect x="${rx.toFixed(1)}" y="${padT}" width="${w.toFixed(1)}" height="${plotH}"
            fill="rgba(59, 130, 246, 0.08)" stroke="#3b82f6" stroke-dasharray="3 3" stroke-width="1.3" rx="4" />`;
  }
  if (bestCand) {
    const x1 = freqToX(bestCand.lowFreqMHz);
    const x2 = freqToX(bestCand.highFreqMHz);
    const w = Math.max(18, x2 - x1);
    const rx = x2 - x1 < 18 ? (x1 + x2) / 2 - 9 : x1;
    highlightSVG += `
      <rect x="${rx.toFixed(1)}" y="${padT}" width="${w.toFixed(1)}" height="${plotH}"
            fill="rgba(16, 185, 129, 0.12)" stroke="#10b981" stroke-dasharray="5 3" stroke-width="1.5" rx="4" />`;
  }

  // Grid lines (-30, -50, -70, -90 dBm) — delicate Loon-style dashed grid
  let gridSVG = "";
  for (const dbm of [-30, -50, -70, -90]) {
    const y = rssiToY(dbm);
    gridSVG += `
      <line x1="${padL}" y1="${y.toFixed(1)}" x2="${width - padR}" y2="${y.toFixed(1)}"
            stroke="currentColor" stroke-opacity="0.09" stroke-width="1" stroke-dasharray="2 3" />
      <text x="${padL - 8}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" font-size="10" fill="currentColor" opacity="0.5">
        ${dbm}
      </text>`;
  }

  // Compute AP geometry and draw curves first, then place non-overlapping peak labels
  interface CurveGeom {
    idx: number;
    ap: NetworkAP;
    xMid: number;
    peakY: number;
    color: string;
  }
  const geoms: CurveGeom[] = [];
  let defsSVG = "";
  let curvesSVG = "";

  aps.forEach((ap, idx) => {
    const cFreq = ap.centerFreqMHz || (selectedBand === "2.4GHz" ? 2407 + ap.channel * 5 : 5000 + ap.channel * 5);
    const loF = ap.lowFreqMHz || cFreq - Math.max(ap.channelWidth, 20) / 2;
    const hiF = ap.highFreqMHz || cFreq + Math.max(ap.channelWidth, 20) / 2;
    const xL = freqToX(loF);
    const xR = freqToX(hiF);
    const xMid = (xL + xR) / 2;
    const span = Math.max(20, xR - xL);
    const leftEdge = xMid - span / 2;
    const rightEdge = xMid + span / 2;
    const peakY = rssiToY(ap.rssi);

    const shoulderL = leftEdge + span * 0.18;
    const shoulderR = rightEdge - span * 0.18;
    const d = `M ${leftEdge.toFixed(1)} ${baseY} C ${(leftEdge + span * 0.08).toFixed(1)} ${baseY}, ${(shoulderL - span * 0.05).toFixed(1)} ${peakY.toFixed(1)}, ${shoulderL.toFixed(1)} ${peakY.toFixed(1)} L ${shoulderR.toFixed(1)} ${peakY.toFixed(1)} C ${(shoulderR + span * 0.05).toFixed(1)} ${peakY.toFixed(1)}, ${(rightEdge - span * 0.08).toFixed(1)} ${baseY}, ${rightEdge.toFixed(1)} ${baseY} Z`;

    const color = ap.isSelf ? "#3b82f6" : ap.isMeshSibling ? "#22c55e" : AP_COLORS[idx % AP_COLORS.length]!;
    const topOp = ap.isSelf ? "0.34" : ap.isMeshSibling ? "0.26" : "0.20";
    const strokeW = ap.isSelf ? "2.3" : ap.isMeshSibling ? "1.8" : "1.4";
    const dash = ap.isSelf ? "" : ap.isMeshSibling ? 'stroke-dasharray="4 3"' : 'stroke-opacity="0.88"';
    const label = ap.isSelf
      ? `${ap.ssid || "我的 Wi-Fi"} (当前)`
      : ap.isMeshSibling
        ? `${ap.ssid || "自家中继/Mesh"} (${ap.siblingReason || "中继节点"})`
        : ap.ssid || `<隐藏/受限热点 #${idx + 1}>`;

    defsSVG += `
      <linearGradient id="spec-grad-${idx}" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="${color}" stop-opacity="${topOp}" />
        <stop offset="100%" stop-color="${color}" stop-opacity="0.01" />
      </linearGradient>`;

    curvesSVG += `
      <path class="ap-curve" data-ap-idx="${idx}" d="${d}"
            fill="url(#spec-grad-${idx})" fill-opacity="1"
            stroke="${color}" stroke-width="${strokeW}" ${dash}
            style="cursor: pointer; transition: fill-opacity 0.12s, stroke-width 0.12s;" />
      <title>${esc(label)} | Ch ${ap.channel} (${ap.channelWidth}MHz) | ${ap.rssi} dBm</title>`;

    geoms.push({ idx, ap, xMid, peakY, color });
  });

  // Sort peak labels: self AP first, then mesh siblings, then strongest RSSI
  geoms.sort((a, b) => {
    if (a.ap.isSelf !== b.ap.isSelf) return a.ap.isSelf ? -1 : 1;
    if (a.ap.isMeshSibling !== b.ap.isMeshSibling) return a.ap.isMeshSibling ? -1 : 1;
    return b.ap.rssi - a.ap.rssi;
  });

  const placedBoxes: BBox[] = [];
  let labelsSVG = "";
  for (const g of geoms) {
    const txt = g.ap.isSelf ? "★ 当前" : g.ap.isMeshSibling ? "中继" : `Ch${g.ap.channel}`;
    const pillW = g.ap.isSelf ? 44 : g.ap.isMeshSibling ? 34 : txt.length * 6.4 + 10;
    const pillH = 15;

    let chosenBox: BBox | null = null;
    for (const dy of [-11, 10, -27, 25]) {
      const cy = g.peakY + dy;
      const box: BBox = {
        x1: g.xMid - pillW / 2 - 2,
        y1: cy - pillH / 2 - 1,
        x2: g.xMid + pillW / 2 + 2,
        y2: cy + pillH / 2 + 1,
      };
      if (box.y1 < padT + 2 || box.y2 > baseY - 4) continue;
      if (box.x1 < padL || box.x2 > width - padR) continue;
      if (!placedBoxes.some((b) => boxesOverlap(box, b))) {
        chosenBox = box;
        break;
      }
    }

    if (!chosenBox) continue;
    placedBoxes.push(chosenBox);
    const rx = (chosenBox.x1 + chosenBox.x2) / 2 - pillW / 2;
    const ry = (chosenBox.y1 + chosenBox.y2) / 2 - pillH / 2;
    const ty = ry + 11;
    labelsSVG += `
      <g pointer-events="none">
        <rect x="${rx.toFixed(1)}" y="${ry.toFixed(1)}" width="${pillW.toFixed(1)}" height="${pillH}" rx="4"
              fill="var(--surface)" fill-opacity="0.88" stroke="${g.color}" stroke-opacity="0.5" stroke-width="0.9" />
        <text x="${g.xMid.toFixed(1)}" y="${ty.toFixed(1)}" text-anchor="middle"
              font-size="9.5" font-weight="${g.ap.isSelf ? "700" : "600"}" fill="${g.color}">
          ${esc(txt)}
        </text>
      </g>`;
  }

  // Channel X-axis ticks + candidate score dots (compact score formatting prevents overlap on dense axes)
  let axisSVG = `<line x1="${padL}" y1="${baseY}" x2="${width - padR}" y2="${baseY}" stroke="currentColor" stroke-opacity="0.2" />`;
  const compactScore = axisTicks.length > 10;
  for (const t of axisTicks) {
    const cand = candidates.find((c) => c.channel === t.channel);
    const isBest = bestCand?.channel === t.channel;
    const isCur = cand?.isCurrent;
    const tickColor = isBest ? "#10b981" : isCur ? "#2563eb" : "currentColor";
    const opacity = isBest || isCur ? "1" : "0.68";
    const fontWeight = isBest || isCur ? "700" : "500";
    axisSVG += `
      <line x1="${t.x.toFixed(1)}" y1="${baseY}" x2="${t.x.toFixed(1)}" y2="${baseY + 4}" stroke="currentColor" stroke-opacity="0.3" />
      <text x="${t.x.toFixed(1)}" y="${baseY + 18}" text-anchor="middle" font-size="10.5" font-weight="${fontWeight}" fill="${tickColor}" opacity="${opacity}">
        ${t.channel}
      </text>`;
    if (cand) {
      const sColor = cand.score >= 80 ? "#10b981" : cand.score >= 55 ? "#f59e0b" : "#ef4444";
      axisSVG += `
        <text x="${t.x.toFixed(1)}" y="${baseY + 34}" text-anchor="middle" font-size="9" fill="${sColor}" font-family="var(--mono)">
          ${cand.score}${compactScore ? "" : "分"}
        </text>`;
    }
  }

  for (const sn of splitNotes) {
    axisSVG += `
      <text x="${sn.x.toFixed(1)}" y="${height - 6}" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.5">
        ${esc(sn.label)}
      </text>`;
  }

  container.innerHTML = `
    <div class="spectrum-box">
      <svg viewBox="0 0 ${width} ${height}" style="width: 100%; height: auto; display: block;">
        <defs>${defsSVG}</defs>
        <text x="12" y="${padT + 10}" font-size="9.5" fill="currentColor" opacity="0.55">dBm</text>
        ${legendSVG}
        ${gridSVG}
        ${highlightSVG}
        ${curvesSVG}
        ${labelsSVG}
        ${axisSVG}
      </svg>
      <div class="spectrum-tooltip"></div>
    </div>
  `;

  // Wire hover tooltip
  const box = container.querySelector(".spectrum-box") as HTMLElement | null;
  const tooltip = container.querySelector(".spectrum-tooltip") as HTMLElement | null;
  if (!box || !tooltip) return;

  const paths = container.querySelectorAll<SVGPathElement>(".ap-curve");
  paths.forEach((p) => {
    p.addEventListener("mouseenter", () => {
      const idx = Number(p.dataset.apIdx);
      const ap: NetworkAP | undefined = aps[idx];
      if (!ap) return;
      const color = ap.isSelf ? "#3b82f6" : ap.isMeshSibling ? "#22c55e" : AP_COLORS[idx % AP_COLORS.length]!;
      p.setAttribute("fill", color);
      p.setAttribute("fill-opacity", "0.28");
      p.setAttribute("stroke-width", "2.6");
      const name = ap.ssid || (report.locationRedacted ? "<macOS 隐私隐藏>" : "<隐藏 SSID>");
      tooltip.innerHTML = `
        <div style="font-weight:700;margin-bottom:4px;">${esc(name)} ${ap.isSelf ? "★" : ap.isMeshSibling ? "· 自家中继 / Mesh" : ""}</div>
        <div>信道: <b>Ch ${ap.channel}</b> (${ap.channelWidth} MHz · ${esc(ap.band)})</div>
        <div>信号: <b>${ap.rssi} dBm</b> / 噪声 ${ap.noise || "-"} dBm</div>
        <div>安全: ${esc(ap.security || "-")}</div>
        ${ap.isMeshSibling && ap.siblingReason ? `<div style="color:#22c55e;margin-top:2px;">${esc(ap.siblingReason)}</div>` : ""}
        ${ap.bssid ? `<div style="opacity:0.75;font-family:var(--mono);margin-top:2px;">${esc(ap.bssid)}</div>` : ""}
      `;
      tooltip.style.display = "block";
    });
    p.addEventListener("mousemove", (ev: MouseEvent) => {
      const rect = box.getBoundingClientRect();
      const left = Math.min(rect.width - 205, Math.max(8, ev.clientX - rect.left + 12));
      const top = Math.max(8, ev.clientY - rect.top - 72);
      tooltip.style.left = `${left}px`;
      tooltip.style.top = `${top}px`;
    });
    p.addEventListener("mouseleave", () => {
      const idx = Number(p.dataset.apIdx);
      const ap = aps[idx];
      p.setAttribute("fill", `url(#spec-grad-${idx})`);
      p.setAttribute("fill-opacity", "1");
      p.setAttribute("stroke-width", ap?.isSelf ? "2.3" : ap?.isMeshSibling ? "1.8" : "1.4");
      tooltip.style.display = "none";
    });
  });
}
