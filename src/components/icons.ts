export function svgIcon(pathContent: string, cls = "ui-icon", size = 16): string {
  return `<svg class="${cls}" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${pathContent}</svg>`;
}

export const NAV_ICONS = {
  overview: svgIcon(
    `<rect x="3" y="3" width="7.5" height="7.5" rx="2"/><rect x="13.5" y="3" width="7.5" height="7.5" rx="2"/><rect x="3" y="13.5" width="7.5" height="7.5" rx="2"/><rect x="13.5" y="13.5" width="7.5" height="7.5" rx="2"/>`,
    "nav-icon",
    16,
  ),
  wifi: svgIcon(
    `<path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><circle cx="12" cy="20" r="1" fill="currentColor"/>`,
    "nav-icon",
    16,
  ),
  proxy: svgIcon(
    `<circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8"/><path d="M3.6 15h16.8"/><path d="M12 3a14 14 0 0 1 0 18"/><path d="M12 3a14 14 0 0 0 0 18"/>`,
    "nav-icon",
    16,
  ),
  privacy: svgIcon(
    `<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9.5 12l2 2 3.5-3.5"/>`,
    "nav-icon",
    16,
  ),
  speed: svgIcon(
    `<path d="M12 14l4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/>`,
    "nav-icon",
    16,
  ),
  lab: svgIcon(
    `<path d="M3 12h4l2.5-6 4 12 2.5-6H21"/>`,
    "nav-icon",
    16,
  ),
  toolbox: svgIcon(
    `<line x1="4" y1="7" x2="20" y2="7"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="17" x2="20" y2="17"/><circle cx="9" cy="7" r="2" fill="currentColor"/><circle cx="15" cy="12" r="2" fill="currentColor"/><circle cx="11" cy="17" r="2" fill="currentColor"/>`,
    "nav-icon",
    16,
  ),
  guard: svgIcon(
    `<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/><circle cx="12" cy="12" r="1" fill="currentColor"/>`,
    "nav-icon",
    16,
  ),
} as const;

export const UI_ICONS = {
  collapse: svgIcon(
    `<rect x="3" y="4" width="18" height="16" rx="3"/><line x1="9" y1="4" x2="9" y2="20"/>`,
    "nav-icon",
    16,
  ),
  refresh: svgIcon(
    `<path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/>`,
    "ui-icon",
    14,
  ),
  export: svgIcon(
    `<path d="M12 3v12"/><polyline points="7 8 12 3 17 8"/><path d="M5 15v4a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-4"/>`,
    "ui-icon",
    15,
  ),
  router: svgIcon(
    `<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 13V9"/><path d="M17 13V9"/><path d="M5 6.5a10 10 0 0 1 4-2.5"/><path d="M19 6.5a10 10 0 0 0-4-2.5"/><circle cx="7.5" cy="16.5" r="0.8" fill="currentColor"/><circle cx="11" cy="16.5" r="0.8" fill="currentColor"/>`,
    "ui-icon",
    16,
  ),
  broom: svgIcon(
    `<path d="M14.5 3.5l6 6"/><path d="M17.5 6.5L11 13"/><path d="M5 14l5 5 3.5-3.5-5-5L5 14z"/><path d="M3 21l2.5-2.5"/>`,
    "ui-icon",
    16,
  ),
  location: svgIcon(
    `<path d="M12 21s-6-5.33-6-10a6 6 0 1 1 12 0c0 4.67-6 10-6 10z"/><circle cx="12" cy="11" r="2.2"/>`,
    "ui-icon",
    16,
  ),
  settings: svgIcon(
    `<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.77 1.02 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>`,
    "ui-icon",
    16,
  ),
  plug: svgIcon(
    `<path d="M12 22v-5"/><path d="M9 8V3"/><path d="M15 8V3"/><path d="M18 8H6v4a6 6 0 0 0 12 0V8z"/>`,
    "ui-icon",
    16,
  ),
  layers: svgIcon(
    `<polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 12 12 17 22 12"/><polyline points="2 17 12 22 22 17"/>`,
    "ui-icon",
    16,
  ),
  radar: svgIcon(
    `<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12l6.3-6.3"/><circle cx="12" cy="12" r="1" fill="currentColor"/>`,
    "ui-icon",
    16,
  ),
  bolt: svgIcon(
    `<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>`,
    "ui-icon",
    16,
  ),
  check: svgIcon(
    `<circle cx="12" cy="12" r="9"/><path d="M8.5 12.5l2.5 2.5 4.5-5"/>`,
    "ui-icon",
    16,
  ),
  alert: svgIcon(
    `<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>`,
    "ui-icon",
    16,
  ),
  chevronRight: svgIcon(
    `<polyline points="9 18 15 12 9 6"/>`,
    "ui-icon",
    14,
  ),
  copy: svgIcon(
    `<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>`,
    "ui-icon",
    14,
  ),
  download: svgIcon(
    `<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>`,
    "ui-icon",
    14,
  ),
  globe: svgIcon(
    `<circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8"/><path d="M3.6 15h16.8"/><path d="M12 3a14 14 0 0 1 0 18"/><path d="M12 3a14 14 0 0 0 0 18"/>`,
    "ui-icon",
    16,
  ),
  shield: svgIcon(
    `<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>`,
    "ui-icon",
    16,
  ),
  network: svgIcon(
    `<rect x="9" y="3" width="6" height="5" rx="1"/><rect x="3" y="16" width="6" height="5" rx="1"/><rect x="15" y="16" width="6" height="5" rx="1"/><path d="M12 8v4"/><path d="M6 16v-4h12v4"/>`,
    "ui-icon",
    16,
  ),
  wifi: svgIcon(
    `<path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><circle cx="12" cy="20" r="1" fill="currentColor"/>`,
    "ui-icon",
    16,
  ),
  activity: svgIcon(
    `<path d="M3 12h4l2.5-6 4 12 2.5-6H21"/>`,
    "ui-icon",
    16,
  ),
  bluetooth: svgIcon(
    `<polyline points="6.5 6.5 17.5 17.5 12 23 12 1 17.5 6.5 6.5 17.5"/>`,
    "ui-icon",
    16,
  ),
  eye: svgIcon(
    `<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/>`,
    "ui-icon",
    16,
  ),
} as const;
