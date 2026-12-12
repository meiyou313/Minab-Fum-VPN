import "./styles.css";
import { t, setLang, getLang, LANGS, type Lang, type StringKey } from "./i18n";
import {
  loadSettings, getString, getBool, getNumber, getSetting, setSetting,
  activeProfile, exportSettings, replaceSettings, resetSettings,
  fetchLogs, clearLogs, logEvent, clearGatewayCache, type LogEntry,
} from "./settings";

// Phase 2: Home + Connection Mode + Scanner + Settings + Tunnel
// controls + Logs, with persisted settings (settings.ts). No fake
// connection claims — the dial only reflects state reported by the
// Rust core, and rows whose screens land in later phases say so.

const APP_VERSION = "0.1.0"; // keep in sync with src-tauri/tauri.conf.json
// Uncertain: exact repo slug not confirmed; checklist says the About
// source link points at the Minab-Fum-VPN repo.
const GITHUB_URL = "https://github.com/meiyou313/Minab-Fum-VPN";

type ProtocolId = "wireguard" | "masque" | "wow" | "psiphon" | "tor" | "foxy" | "shard";
type Screen = "home" | "mode" | "scanner" | "settings" | "tunnel" | "logs";

// Settings store the Android coreName (WoW = "gool", checklist §8);
// the UI id stays "wow".
const toCoreProtocol = (id: ProtocolId): string => (id === "wow" ? "gool" : id);
const fromCoreProtocol = (core: string): ProtocolId =>
  core === "gool" ? "wow" : (["wireguard", "masque", "psiphon", "tor", "foxy", "shard"].includes(core) ? (core as ProtocolId) : "wireguard");

const PROTOCOLS: { id: ProtocolId; label: string; modeLabel: string; icon: string; desc: StringKey }[] = [
  { id: "wireguard", label: "WireGuard", modeLabel: "WireGuard", icon: "shield", desc: "descWireguard" },
  { id: "masque", label: "MASQUE", modeLabel: "MASQUE", icon: "globe", desc: "descMasque" },
  { id: "wow", label: "WoW", modeLabel: "WARP-on-WARP", icon: "layers", desc: "descWow" },
  { id: "psiphon", label: "Psiphon", modeLabel: "Psiphon", icon: "wind", desc: "descPsiphon" },
  { id: "tor", label: "Tor", modeLabel: "Tor", icon: "onion", desc: "descTor" },
  { id: "foxy", label: "Foxy", modeLabel: "Foxy", icon: "flame", desc: "descFoxy" },
  { id: "shard", label: "SHARD", modeLabel: "SHARD", icon: "gem", desc: "descShard" },
];

const ICONS: Record<string, string> = {
  shield: '<path d="M12 3l7 3v5c0 4.6-3 8.4-7 10-4-1.6-7-5.4-7-10V6l7-3z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>',
  globe: '<circle cx="12" cy="12" r="8.5" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M3.5 12h17M12 3.5c2.6 2.3 3.9 5.2 3.9 8.5s-1.3 6.2-3.9 8.5c-2.6-2.3-3.9-5.2-3.9-8.5S9.4 5.8 12 3.5z" fill="none" stroke="currentColor" stroke-width="1.8"/>',
  layers: '<path d="M12 4l9 4.5-9 4.5-9-4.5L12 4z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/><path d="M4.5 13.5L12 17l7.5-3.5" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>',
  wind: '<path d="M3 8h9.5a2.5 2.5 0 1 0-2.4-3.2M2 12.5h14.5a2.5 2.5 0 1 1-2.4 3.2M3 17h6" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>',
  onion: '<circle cx="12" cy="13" r="7.5" fill="none" stroke="currentColor" stroke-width="1.8"/><circle cx="12" cy="13" r="4" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M12 5.5C12 4 13 3 14.5 2.5" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>',
  flame: '<path d="M12 3c1 3.5 5 5.6 5 10a5 5 0 0 1-10 0c0-2 1-3.6 2.2-5 .4 1.2 1.1 2 2 2.5C11 8 11.3 5.4 12 3z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>',
  gem: '<path d="M7 4h10l3 5-8 11L4 9l3-5z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/><path d="M4 9h16M12 20L8.5 9 12 4l3.5 5L12 20" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/>',
  gear: '<circle cx="12" cy="12" r="3.2" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M12 2.8v3M12 18.2v3M2.8 12h3M18.2 12h3M5.5 5.5l2.1 2.1M16.4 16.4l2.1 2.1M18.5 5.5l-2.1 2.1M7.6 16.4l-2.1 2.1" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>',
  back: '<path d="M15 5l-7 7 7 7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>',
  chevron: '<path d="M9 5l7 7-7 7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>',
  log: '<path d="M4 7h16M4 12h16M4 17h9" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>',
  split: '<path d="M12 21v-8M12 13L5 5M12 13l7-8" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>',
  scan: '<path d="M4 16a9 9 0 0 1 16 0M7.5 16a5.5 5.5 0 0 1 9 0" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/><circle cx="12" cy="17.5" r="1.6" fill="currentColor"/>',
};

function icon(name: string): string {
  return `<svg viewBox="0 0 24 24" aria-hidden="true">${ICONS[name] ?? ""}</svg>`;
}

function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] ?? c);
}

function dialSvg(): string {
  const ticks: string[] = [];
  for (let i = 0; i < 60; i++) {
    const major = i % 5 === 0;
    const a = (i / 60) * Math.PI * 2;
    const r1 = major ? 138 : 142;
    ticks.push(`<line class="tick${major ? " major" : ""}" x1="${150 + r1 * Math.cos(a)}" y1="${150 + r1 * Math.sin(a)}" x2="${150 + 148 * Math.cos(a)}" y2="${150 + 148 * Math.sin(a)}"/>`);
  }
  const circumference = 2 * Math.PI * 128;
  return `<svg viewBox="0 0 300 300" aria-hidden="true">
    <circle class="halo" cx="150" cy="150" r="146"/>
    <circle class="dashed" cx="150" cy="150" r="136"/>
    ${ticks.join("")}
    <circle class="track" cx="150" cy="150" r="128"/>
    <circle class="progress" cx="150" cy="150" r="128" stroke-dasharray="${circumference}" stroke-dashoffset="${circumference}"/>
  </svg>`;
}

function footerWave(): string {
  return `<svg class="footer-wave" viewBox="0 0 420 46" preserveAspectRatio="none" aria-hidden="true">
    <path d="M0 30 C 60 8, 110 44, 175 28 S 300 6, 420 26 L420 46 L0 46 Z" fill="rgba(79,227,193,0.10)"/>
    <path d="M0 36 C 70 18, 130 46, 200 34 S 320 16, 420 34 L420 46 L0 46 Z" fill="rgba(0,200,255,0.08)"/>
    <path d="M0 30 C 60 8, 110 44, 175 28 S 300 6, 420 26" fill="none" stroke="rgba(79,227,193,0.45)" stroke-width="1.4"/>
  </svg>`;
}

interface Status { state: string; protocol: string; }

const state = {
  stack: ["home"] as Screen[],
  status: { state: "disconnected", protocol: "wireguard" } as Status,
  openPicker: null as string | null,
  scroll: {} as Record<string, number>,
  logs: { tab: "all", paused: false, entries: [] as LogEntry[] },
  dialog: null as null | { title: string; body: string; confirm: string; action: string; textarea?: string },
  anim: "" as "" | "enter" | "exit",
};

const screen = (): Screen => state.stack[state.stack.length - 1];
const protocol = (): ProtocolId => fromCoreProtocol(getString("default_protocol"));

function applyAppearance(): void {
  document.documentElement.dataset.theme = getString("theme_mode") === "light" ? "light" : "dark";
}

let toastTimer: number | undefined;
function toast(message: string): void {
  let el = document.getElementById("toast");
  if (!el) {
    el = document.createElement("div");
    el.id = "toast";
    el.setAttribute("role", "status");
    document.body.appendChild(el);
  }
  el.textContent = message;
  el.classList.add("show");
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => el?.classList.remove("show"), 2600);
}

const notYet = (): void => toast(t("notYetImplemented"));

function nav(next: Screen): void {
  saveScroll();
  state.stack.push(next);
  state.openPicker = null;
  state.anim = "enter";
  render();
}

function back(): void {
  if (state.dialog) { state.dialog = null; render(); return; }
  if (state.stack.length <= 1) return;
  const page = document.querySelector(".page");
  const finish = (): void => {
    state.stack.pop();
    state.openPicker = null;
    state.anim = "";
    render();
  };
  if (page) {
    page.classList.add("page-exit");
    window.setTimeout(finish, 160);
  } else {
    finish();
  }
}

function saveScroll(): void {
  const scroller = document.querySelector<HTMLElement>(".page-scroll");
  if (scroller) state.scroll[screen()] = scroller.scrollTop;
}

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") back();
});

// ---------- shared row builders ----------

interface Option { value: string; label: string; desc?: string; }

function optionCard(group: string, opt: Option, current: string, marker: StringKey = "selected"): string {
  const sel = opt.value === current;
  return `<button class="card option-card" data-pick="${group}:${esc(opt.value)}" aria-pressed="${sel}">
    <span class="option-main"><span class="option-title">${esc(opt.label)}</span>
    ${opt.desc ? `<span class="option-desc">${esc(opt.desc)}</span>` : ""}</span>
    ${sel ? `<span class="option-marker">${t(marker)}</span>` : ""}
  </button>`;
}

function pickerRow(id: string, title: string, valueLabel: string, group: string, options: Option[], current: string, sub?: string): string {
  const open = state.openPicker === id;
  return `<div class="row-wrap">
    <button class="row" data-picker="${id}" aria-expanded="${open}">
      <span class="row-main"><span class="row-title">${esc(title)}</span>${sub ? `<span class="row-sub">${esc(sub)}</span>` : ""}</span>
      <span class="row-value">${esc(valueLabel)}</span>
      <span class="row-chevron${open ? " open" : ""}">${icon("chevron")}</span>
    </button>
    ${open ? `<div class="picker-body">${options.map((o) => optionCard(group, o, current)).join("")}</div>` : ""}
  </div>`;
}

function toggleRow(key: string, title: string, sub?: string): string {
  const on = getBool(key);
  return `<button class="row" data-toggle="${key}" role="switch" aria-checked="${on}">
    <span class="row-main"><span class="row-title">${esc(title)}</span>${sub ? `<span class="row-sub">${esc(sub)}</span>` : ""}</span>
    <span class="switch" aria-hidden="true"></span>
  </button>`;
}

function navRow(action: string, title: string, sub?: string, value?: string): string {
  return `<button class="row" data-action="${action}">
    <span class="row-main"><span class="row-title">${esc(title)}</span>${sub ? `<span class="row-sub">${esc(sub)}</span>` : ""}</span>
    ${value ? `<span class="row-value">${esc(value)}</span>` : ""}
    <span class="row-chevron">${icon("chevron")}</span>
  </button>`;
}

function editorRow(id: string, title: string, key: string, opts: { sub?: string; placeholder?: string; multiline?: boolean; applyLabel?: string } = {}): string {
  const open = state.openPicker === id;
  const value = getString(key);
  const field = opts.multiline
    ? `<textarea class="field" id="ed-${key}" rows="4" placeholder="${esc(opts.placeholder ?? "")}">${esc(value)}</textarea>`
    : `<input class="field" id="ed-${key}" value="${esc(value)}" placeholder="${esc(opts.placeholder ?? "")}" autocomplete="off" spellcheck="false"/>`;
  return `<div class="row-wrap">
    <button class="row" data-picker="${id}" aria-expanded="${open}">
      <span class="row-main"><span class="row-title">${esc(title)}</span>${opts.sub ? `<span class="row-sub">${esc(opts.sub)}</span>` : ""}</span>
      <span class="row-value">${esc(value ? (value.length > 22 ? value.slice(0, 22) + "…" : value) : "—")}</span>
      <span class="row-chevron${open ? " open" : ""}">${icon("chevron")}</span>
    </button>
    ${open ? `<div class="picker-body editor-body">${field}
      <button class="btn-primary" data-editor-save="${key}">${esc(opts.applyLabel ?? t("save"))}</button></div>` : ""}
  </div>`;
}

function section(id: string, title: string, inner: string): string {
  const openMap = getSetting<Record<string, boolean>>("sections_open") ?? {};
  const open = openMap[id] === true;
  return `<section class="card settings-section">
    <button class="section-head" data-section="${id}" aria-expanded="${open}">
      <span>${esc(title)}</span><span class="row-chevron${open ? " open" : ""}">${icon("chevron")}</span>
    </button>
    ${open ? `<div class="section-body">${inner}</div>` : ""}
  </section>`;
}

function pageHead(title: string, subtitle?: string): string {
  return `<header class="page-head">
    <button class="icon-btn" data-back aria-label="${t("back")}">${icon("back")}</button>
    <div class="page-titles"><h1>${esc(title)}</h1>${subtitle ? `<p>${esc(subtitle)}</p>` : ""}</div>
  </header>`;
}

const labelOf = (options: Option[], value: string): string =>
  options.find((o) => o.value === value)?.label ?? value;

// ---------- Home ----------

function slotInfo(): { title: string; sub: string; key: string | null; badgeOn: string } {
  switch (protocol()) {
    case "psiphon": return { title: "PSIPHON OVER WARP", sub: getBool("chain_armed") ? t("chained") : t("off"), key: "chain_armed", badgeOn: t("chained") };
    case "tor": return { title: "TOR OVER WARP", sub: getBool("tor_chain_armed") ? t("chained") : t("off"), key: "tor_chain_armed", badgeOn: t("chained") };
    case "masque": return { title: "MASQUE OVER MASQUE", sub: getBool("mim_armed") ? t("on") : t("off"), key: "mim_armed", badgeOn: t("chained") };
    case "shard": return { title: t("smartSplit"), sub: getBool("smart_split_enabled") ? t("on") : t("off"), key: "smart_split_enabled", badgeOn: t("on") };
    default: return { title: t("connectionMode"), sub: PROTOCOLS.find((p) => p.id === protocol())?.modeLabel ?? "", key: null, badgeOn: t("on") };
  }
}

function homeHtml(): string {
  const slot = slotInfo();
  const slotOn = slot.key ? getBool(slot.key) : false;
  return `<main class="console">
    <header class="header">
      <span class="led" data-state="${state.status.state}" aria-hidden="true"></span>
      <div class="app-name">${t("appName")}</div>
      <button class="icon-btn" data-nav="settings" aria-label="${t("settings")}">${icon("gear")}</button>
    </header>

    <section class="card exit-card" id="exit-card" role="button" tabindex="0" aria-label="${t("yourIp")}">
      <div class="exit-flag" aria-hidden="true">🌐</div>
      <div class="exit-main">
        <div class="exit-label">${t("yourIp")}</div>
        <div class="exit-ip">—</div>
        <div class="exit-sub">${t("notTunnelled")} · ${t("tapToRefresh")}</div>
      </div>
      <svg class="exit-spark" viewBox="0 0 74 30" aria-hidden="true">
        <polyline points="0,24 12,20 24,22 36,14 48,17 60,10 74,13" fill="none" stroke="var(--primary)" stroke-width="1.8" stroke-linecap="round"/>
      </svg>
    </section>

    <section class="dial-wrap">
      <button class="dial" id="dial" data-state="${state.status.state}" aria-label="${t("tapToConnect")}">
        ${dialSvg()}
        <span class="dial-core">
          <span class="dial-shield">${icon("shield")}</span>
          <span class="dial-action">${t("tapToConnect")}</span>
        </span>
      </button>
      <div class="status-line">${t("notConnected")}</div>
      <div class="status-sub"></div>
    </section>

    <div class="rail-head">
      <span class="rail-label">${t("connectionMode").toUpperCase()}</span>
      <button class="rail-more" data-nav="mode" aria-label="${t("connectionMode")}">${icon("chevron")}</button>
    </div>
    <nav class="rail" role="tablist" aria-label="${t("connectionMode")}">
      ${PROTOCOLS.map((p) => `<button class="rail-cell" role="tab" data-protocol="${p.id}" aria-selected="${p.id === protocol()}">${icon(p.icon)}<span>${p.label}</span></button>`).join("")}
    </nav>

    <section class="card slot-card" id="slot-card">
      <div class="slot-title">${esc(slot.title)}<div class="slot-sub">${esc(slot.sub)}</div></div>
      <button class="slot-badge" id="slot-switch" aria-pressed="${slotOn}" aria-label="${esc(slot.title)}">${slotOn ? esc(slot.badgeOn) : t("off")}</button>
    </section>

    <section class="metrics">
      <div class="card metric down"><div class="metric-label">DOWN</div><div class="metric-value">0<span class="metric-unit"> B</span></div></div>
      <div class="card metric up"><div class="metric-label">UP</div><div class="metric-value">0<span class="metric-unit"> B</span></div></div>
      <div class="card metric speed"><div class="metric-label">SPEED</div><div class="metric-value">—</div></div>
    </section>

    <nav class="action-bar">
      <button class="card action-cell" data-nav="logs">${icon("log")}<span>${t("logAction")}</span></button>
      <button class="card action-cell" disabled title="${t("splitLater")}">${icon("split")}<span>${t("splitAction")}</span></button>
      <button class="card action-cell" data-nav="scanner">${icon("scan")}<span>${t("scanAction")}</span></button>
    </nav>
    ${footerWave()}
  </main>`;
}

function bindHome(): void {
  document.querySelectorAll<HTMLButtonElement>(".rail-cell").forEach((cell) => {
    let timer: number | undefined;
    let longPressed = false;
    cell.addEventListener("pointerdown", () => {
      longPressed = false;
      timer = window.setTimeout(() => { longPressed = true; nav("mode"); }, 550);
    });
    const cancel = (): void => window.clearTimeout(timer);
    cell.addEventListener("pointerup", cancel);
    cell.addEventListener("pointerleave", cancel);
    cell.addEventListener("contextmenu", (e) => { e.preventDefault(); nav("mode"); });
    cell.addEventListener("click", () => {
      if (longPressed) return;
      setSetting("default_protocol", toCoreProtocol(cell.dataset.protocol as ProtocolId));
      render();
    });
  });
  document.getElementById("slot-switch")?.addEventListener("click", (e) => {
    e.stopPropagation();
    const slot = slotInfo();
    if (slot.key) {
      setSetting(slot.key, !getBool(slot.key));
      render();
    } else {
      nav("mode");
    }
  });
  document.getElementById("slot-card")?.addEventListener("click", () => {
    if (!slotInfo().key) nav("mode");
  });
  document.getElementById("dial")?.addEventListener("click", () => toast(t("engineLater")));
  document.getElementById("exit-card")?.addEventListener("click", () => toast(t("ipLater")));
}

// ---------- Connection mode ----------

function modeHtml(): string {
  const current = protocol();
  return `<div class="page"><div class="page-scroll">
    ${pageHead(t("connectionMode"), t("chooseHowConnects"))}
    <div class="option-list">
      ${PROTOCOLS.map((p) => optionCard("protocol", { value: p.id, label: p.modeLabel, desc: t(p.desc) }, current, "current")).join("")}
    </div>
  </div></div>`;
}

// ---------- Scanner ----------

const MASQUE_TRANSPORTS = (): Option[] => [
  { value: "h3", label: "HTTP/3", desc: t("descH3") },
  { value: "h2", label: "HTTP/2", desc: t("descH2") },
];
const SCAN_MODES = (): Option[] => [
  { value: "turbo", label: t("scanTurbo"), desc: t("descTurbo") },
  { value: "balanced", label: t("scanBalanced"), desc: t("descBalanced") },
  { value: "thorough", label: t("scanThorough"), desc: t("descThorough") },
  { value: "stealth", label: t("scanStealth"), desc: t("descStealth") },
  { value: "ironclad", label: t("scanIronclad"), desc: t("descIronclad") },
];
const IP_VERSIONS = (): Option[] => [
  { value: "v4", label: "IPv4", desc: t("descIpv4") },
  { value: "v6", label: "IPv6", desc: t("descIpv6") },
  { value: "both", label: t("both"), desc: t("descBoth") },
];
const DISCOVERY = (): Option[] => [
  { value: "cache", label: t("cacheRefresh"), desc: t("descCache") },
  { value: "fresh", label: t("freshScan"), desc: t("descFresh") },
];

function scannerHtml(): string {
  const group = (title: string, key: string, options: Option[]): string =>
    `<h2 class="group-label">${esc(title)}</h2><div class="option-list">
      ${options.map((o) => optionCard(key, o, getString(key))).join("")}</div>`;
  return `<div class="page"><div class="page-scroll">
    ${pageHead(t("scannerOptions"), t("scannerSubtitle"))}
    ${group(t("endpointDiscovery"), "endpoint_discovery", DISCOVERY())}
    ${group(t("masqueTransport"), "default_masque_transport", MASQUE_TRANSPORTS())}
    ${group(t("scanModeSection"), "default_scan_mode", SCAN_MODES())}
    ${group(t("ipVersion"), "default_scan", IP_VERSIONS())}
  </div></div>`;
}

// ---------- Settings ----------

const PERF = (): Option[] => [
  { value: "auto", label: t("perfAuto"), desc: t("descPerfAuto") },
  { value: "low", label: t("perfLow"), desc: t("descPerfLow") },
  { value: "medium", label: t("perfMedium"), desc: t("descPerfMedium") },
  { value: "high", label: t("perfHigh"), desc: t("descPerfHigh") },
];
const LOG_LEVELS = (): Option[] => [
  { value: "error", label: t("logError"), desc: t("descLogError") },
  { value: "warn", label: t("logWarn"), desc: t("descLogWarn") },
  { value: "info", label: t("logInfo"), desc: t("descLogInfo") },
  { value: "debug", label: t("logDebug"), desc: t("descLogDebug") },
  { value: "trace", label: t("logTrace"), desc: t("descLogTrace") },
];
const OUTER = (): Option[] => [
  { value: "auto", label: t("perfAuto"), desc: t("outerAutoDesc") },
  { value: "masque", label: "MASQUE", desc: t("descMasque") },
  { value: "wireguard", label: "WireGuard", desc: t("descWireguard") },
  { value: "gool", label: "WoW", desc: t("descWow") },
];
const COUNTRY = (): Option[] => [
  { value: "auto", label: t("automatic"), desc: t("countryListLater") },
];

function settingsHtml(): string {
  const profileOptions: Option[] = [0, 1, 2, 3].map((n) => ({
    value: String(n),
    label: t((["profileA", "profileB", "profileC", "profileD"] as StringKey[])[n]),
  }));
  const themeOptions: Option[] = [
    { value: "dark", label: t("themeDark") },
    { value: "light", label: t("themeLight") },
  ];
  const langOptions: Option[] = LANGS.map((l) => ({ value: l.code, label: l.label }));

  return `<div class="page"><div class="page-scroll">
    ${pageHead(t("settings"))}

    ${section("profile", t("secProfile"),
      pickerRow("profile", t("profile"), labelOf(profileOptions, String(activeProfile())), "active_profile", profileOptions, String(activeProfile())))}

    ${section("protection", t("secProtection"),
      toggleRow("kill_switch", t("killSwitch"), t("killSwitchSub")) +
      toggleRow("auto_reconnect", t("autoReconnect"), t("autoReconnectSub")) +
      toggleRow("start_with_windows", t("backgroundRunning"), t("startWithWindowsSub")))}

    ${section("routing", t("secRoutingData"),
      navRow("notyet", t("trafficMonitor"), t("waitingTraffic")) +
      navRow("notyet", t("splitTunneling"), t("splitAll")) +
      toggleRow("local_network_access", t("localNetwork"), t("localNetworkSub")) +
      toggleRow("iran_bypass", t("bypassIran"), t("bypassIranSub")) +
      pickerRow("perf", t("performance"), labelOf(PERF(), getString("perf_profile")), "perf_profile", PERF(), getString("perf_profile")))}

    ${section("connection", t("secConnection"),
      pickerRow("tunneltype", t("tunnelType"), getString("tunnel_mode") === "socks" ? t("tunnelSocks") : t("tunnelVpn"), "tunnel_mode",
        [{ value: "vpn", label: t("tunnelVpn") }, { value: "socks", label: t("tunnelSocks") }], getString("tunnel_mode")) +
      editorRow("socksport", t("socksPort"), "proxy_listen_port") +
      pickerRow("tunengine", t("tunEngine"), labelOf([{ value: "legacy", label: t("tunLegacy") }, { value: "zeptun", label: "Zeptun" }, { value: "hev", label: "Hev" }], getString("tun_engine")), "tun_engine",
        [{ value: "legacy", label: t("tunLegacy") }, { value: "zeptun", label: "Zeptun" }, { value: "hev", label: "Hev" }], getString("tun_engine")) +
      navRow("notyet", "MTU") +
      navRow("notyet", t("warpSetting")) +
      navRow("notyet", t("foxySetting")) +
      toggleRow("lan_sharing", t("shareLan"), t("shareLanSub")) +
      navRow("nav:mode", t("connectionMode"), undefined, PROTOCOLS.find((p) => p.id === protocol())?.modeLabel) +
      navRow("nav:tunnel", t("tunnelControls")) +
      pickerRow("loglevel", t("logVerbosity"), labelOf(LOG_LEVELS(), getString("log_level")), "log_level", LOG_LEVELS(), getString("log_level")) +
      navRow("nav:logs", t("log"), t("logSub")) +
      navRow("nav:scanner", t("scanMode"), undefined, labelOf(SCAN_MODES(), getString("default_scan_mode"))))}

    ${section("psiphon", t("secPsiphon"),
      pickerRow("psimode", t("connectionMode"), getString("psiphon_connection_mode") === "cdn_fronting" ? "CDN Fronting" : t("perfAuto"), "psiphon_connection_mode",
        [{ value: "auto", label: t("psiphonModeAuto") }, { value: "cdn_fronting", label: t("psiphonModeCdn") }], getString("psiphon_connection_mode")) +
      editorRow("psicdnips", t("cdnEdgeIps"), "psiphon_cdn_edge_ips", { multiline: true, placeholder: "e.g. 23.215.0.206, 23.12.147.13/32" }) +
      editorRow("psicdnsni", t("cdnSni"), "psiphon_cdn_sni_hostnames", { multiline: true, placeholder: "e.g. a.akamaized.net, www.fastly.com" }) +
      toggleRow("chain_armed", t("psiphonOverWarp"), t("chainSubPsiphon")) +
      pickerRow("psiouter", t("outerTransport"), labelOf(OUTER(), getString("chain_outer_mode")), "chain_outer_mode", OUTER(), getString("chain_outer_mode")) +
      pickerRow("psicountry", t("preferredCountry"), labelOf(COUNTRY(), getString("psiphon_egress_region")), "psiphon_egress_region", COUNTRY(), getString("psiphon_egress_region")))}

    ${section("tor", t("secTor"),
      pickerRow("tormode", t("connectionMode"), labelOf(TOR_MODES(), getString("tor_connection_mode")), "tor_connection_mode", TOR_MODES(), getString("tor_connection_mode"), t("torModeSub")) +
      editorRow("torbridges", t("manualBridge"), "tor_manual_bridges", { multiline: true, placeholder: t("manualBridgeHint") }) +
      toggleRow("tor_chain_armed", t("torOverWarp"), t("chainSubTor")) +
      pickerRow("torouter", t("outerTransport"), labelOf(OUTER(), getString("chain_outer_mode_tor")), "chain_outer_mode_tor", OUTER(), getString("chain_outer_mode_tor")) +
      pickerRow("torcountry", t("preferredCountry"), labelOf(COUNTRY(), getString("tor_exit_region")), "tor_exit_region", COUNTRY(), getString("tor_exit_region")))}

    ${section("shard", t("secShard"),
      navRow("notyet", t("nodeList"), t("nodesAvailable").replace("{n}", "0")) +
      editorRow("shardip", t("customCfIp"), "shard_custom_cf_ip", { sub: t("customCfIpSub"), placeholder: "203.0.113.10", applyLabel: t("apply") }) +
      toggleRow("smart_split_enabled", t("smartSplitRow")) +
      navRow("notyet", t("remeasure")))}

    ${section("appearance", t("secAppearance"),
      pickerRow("theme", t("theme"), labelOf(themeOptions, getString("theme_mode")), "theme_mode", themeOptions, getString("theme_mode")) +
      pickerRow("language", t("language"), labelOf(langOptions, getLang()), "app_language", langOptions, getLang()))}

    ${section("backup", t("secBackup"),
      navRow("backup", t("backupSettings"), t("backupSub")) +
      navRow("restore", t("restoreSettings"), t("restoreSub")) +
      navRow("resetdefaults", t("resetDefaults"), t("resetDefaultsSub")))}

    ${section("about", t("secAbout"),
      navRow("notyet", t("checkUpdates"), `${t("version")} ${APP_VERSION}`) +
      navRow("github", t("sourceGithub")) +
      navRow("telegram", t("telegramChannel")) +
      navRow("notyet", t("donate")))}
  </div></div>`;
}

// Exact Tor mode list is uncertain (checklist §1.5); these are the
// modes named in checklist §2.5.
const TOR_MODES = (): Option[] => [
  { value: "auto", label: t("perfAuto") },
  { value: "direct", label: t("torDirect") },
  { value: "meek", label: "Meek" },
  { value: "obfs4", label: "obfs4" },
  { value: "snowflake", label: "Snowflake" },
  { value: "manual", label: t("torManual") },
];

// ---------- Tunnel controls ----------

const OBFUSCATION = (): Option[] => [
  { value: "off", label: t("off"), desc: t("obfOffDesc") },
  { value: "light", label: t("obfLight"), desc: t("obfLightDesc") },
  { value: "balanced", label: t("scanBalanced"), desc: t("obfBalancedDesc") },
  { value: "aggressive", label: t("obfAggressive"), desc: t("obfAggressiveDesc") },
];

function advancedObfHtml(): string {
  const open = state.openPicker === "advobf";
  const num = (key: string, label: string, max: number): string =>
    `<label class="adv-field"><span>${label}</span>
      <input class="field" id="ed-${key}" type="number" min="0" max="${max}" value="${getNumber(key)}"/></label>`;
  const txt = (key: string, label: string): string =>
    `<label class="adv-field"><span>${label}</span>
      <input class="field" id="ed-${key}" value="${esc(getString(key))}" autocomplete="off" spellcheck="false"/></label>`;
  return `<div class="row-wrap">
    <button class="row" data-picker="advobf" aria-expanded="${open}">
      <span class="row-main"><span class="row-title">${t("advancedObfuscation")}</span>
      <span class="row-sub">${t("advancedObfSub")}</span></span>
      <span class="row-chevron${open ? " open" : ""}">${icon("chevron")}</span>
    </button>
    ${open ? `<div class="picker-body editor-body">
      <div class="adv-grid">
        ${num("obfuscation_jc", "Jc (0–10)", 10)}
        ${num("obfuscation_jmin", "Jmin (0–1024)", 1024)}
        ${num("obfuscation_jmax", "Jmax (0–1024)", 1024)}
        ${txt("obfuscation_i1", "I1")}
        ${txt("obfuscation_i2", "I2")}
      </div>
      <button class="btn-primary" data-adv-save>${t("save")}</button>
    </div>` : ""}
  </div>`;
}

function tunnelHtml(): string {
  const tlsOptions: Option[] = [
    { value: "chrome", label: "Chrome", desc: t("tlsChromeDesc") },
    { value: "compatibility", label: t("tlsCompat"), desc: t("tlsCompatDesc") },
  ];
  const verifyOptions: Option[] = [
    { value: "strict", label: t("strict") },
    { value: "fast", label: t("fast") },
  ];
  const fragOptions: Option[] = [
    { value: "on", label: t("on"), desc: t("tlsFragOnDesc") },
    { value: "off", label: t("off"), desc: t("tlsFragOffDesc") },
  ];
  const verifyCurrent = getBool("wireguard_data_check") ? "strict" : "fast";

  return `<div class="page"><div class="page-scroll">
    ${pageHead(t("tunnelControls"), t("appliedNext"))}

    <h2 class="group-label">${t("secShaping")}</h2>
    <div class="card rows-card">
      ${pickerRow("obf", t("obfuscation"), labelOf(OBFUSCATION(), getString("obfuscation_profile")), "obfuscation_profile", OBFUSCATION(), getString("obfuscation_profile"), t("obfuscationSub"))}
      ${advancedObfHtml()}
      ${toggleRow("retry_obfuscation_profiles", t("wgRetries"), t("wgRetriesSub"))}
    </div>

    <h2 class="group-label">${t("secRouting")}</h2>
    <div class="card rows-card">
      ${editorRow("manualep", t("manualEndpoint"), "manual_endpoint", { sub: t("endpointBlankAuto"), placeholder: "162.159.192.1:2408" })}
      ${editorRow("innerep", t("innerEndpoint"), "manual_inner_endpoint", { sub: t("innerBlankSame"), placeholder: "162.159.192.1:2408" })}
      ${pickerRow("gwcache", t("gatewayCache"), labelOf(DISCOVERY(), getString("endpoint_discovery")), "endpoint_discovery", DISCOVERY(), getString("endpoint_discovery"))}
      ${navRow("cleargateways", t("clearGateways"))}
      ${navRow("resetidentity", t("resetIdentity"), t("resetIdentitySub"))}
      ${navRow("notyet", t("customDns"))}
    </div>

    <h2 class="group-label">${t("secTroubleshooting")}</h2>
    <div class="card rows-card">
      ${pickerRow("tlsfp", t("tlsFingerprint"), labelOf(tlsOptions, getString("tls_curve_preset")), "tls_curve_preset", tlsOptions, getString("tls_curve_preset"), t("tlsFingerprintSub"))}
      ${pickerRow("wgverify", t("wgVerification"), labelOf(verifyOptions, verifyCurrent), "wireguard_verification", verifyOptions, verifyCurrent)}
    </div>

    <h2 class="group-label">${t("secAntiDpi")}</h2>
    <div class="card rows-card">
      ${pickerRow("tlsfrag", t("tlsFragmentation"), labelOf(fragOptions, getString("h2_fragmentation")), "h2_fragmentation", fragOptions, getString("h2_fragmentation"))}
      ${toggleRow("mixed_case_sni", t("mixedCaseSni"))}
    </div>
  </div></div>`;
}

// ---------- Logs ----------

let logsTimer: number | undefined;

function logLinesHtml(): string {
  const entries = state.logs.entries.filter(
    (e) => state.logs.tab === "all" || e.source === state.logs.tab,
  );
  if (entries.length === 0) return `<div class="logs-empty">${t("noEvents")}</div>`;
  return entries
    .map((e) => `<div class="log-line level-${esc(e.level)}"><span class="log-time">${esc(e.time)}</span> <span class="log-src">[${esc(e.source)}]</span> ${esc(e.message)}</div>`)
    .join("");
}

function logsHtml(): string {
  const tab = (id: string, label: string): string =>
    `<button class="log-tab" data-log-tab="${id}" aria-selected="${state.logs.tab === id}">${esc(label)}</button>`;
  return `<div class="page"><div class="page-scroll logs-page">
    ${pageHead(t("logs"), t("logsSub"))}
    <div class="log-tabs" role="tablist">${tab("all", t("tabAll"))}${tab("app", t("tabApp"))}${tab("core", t("tabCore"))}</div>
    <div class="log-toolbar">
      <button class="btn-ghost" data-log-pause>${state.logs.paused ? t("resume") : t("pause")}</button>
      <button class="btn-ghost" data-log-wrap aria-pressed="${getBool("log_wrap")}">${t("wrap")}</button>
      <button class="btn-ghost" data-log-clear>${t("clear")}</button>
      <button class="btn-ghost" data-log-copy>${t("copy")}</button>
    </div>
    <div class="card log-view${getBool("log_wrap") ? " wrap" : ""}" id="log-view">${logLinesHtml()}</div>
  </div></div>`;
}

async function refreshLogs(): Promise<void> {
  state.logs.entries = await fetchLogs();
  const view = document.getElementById("log-view");
  if (view) {
    const nearBottom = view.scrollTop + view.clientHeight >= view.scrollHeight - 40;
    view.innerHTML = logLinesHtml();
    if (nearBottom) view.scrollTop = view.scrollHeight;
  }
}

function startLogsTimer(): void {
  window.clearInterval(logsTimer);
  if (!state.logs.paused || state.logs.entries.length === 0) void refreshLogs();
  logsTimer = window.setInterval(() => {
    if (screen() === "logs" && !state.logs.paused) void refreshLogs();
  }, 750);
}

// ---------- render + event wiring ----------

function dialogHtml(): string {
  const d = state.dialog;
  if (!d) return "";
  return `<div class="dialog-backdrop">
    <div class="card dialog" role="dialog" aria-modal="true" aria-label="${esc(d.title)}">
      <h2>${esc(d.title)}</h2>
      ${d.body ? `<p>${esc(d.body)}</p>` : ""}
      ${d.textarea !== undefined ? `<textarea class="field" id="dialog-text" rows="6" placeholder="${esc(d.textarea)}"></textarea>` : ""}
      <div class="dialog-actions">
        <button class="btn-ghost" data-dialog-cancel>${t("cancel")}</button>
        <button class="btn-primary" data-dialog-confirm>${esc(d.confirm)}</button>
      </div>
    </div>
  </div>`;
}

function render(): void {
  const app = document.getElementById("app");
  if (!app) return;
  window.clearInterval(logsTimer);
  const current = screen();
  const body =
    current === "home" ? homeHtml()
    : current === "mode" ? modeHtml()
    : current === "scanner" ? scannerHtml()
    : current === "settings" ? settingsHtml()
    : current === "tunnel" ? tunnelHtml()
    : logsHtml();
  app.innerHTML = `<div class="screen${state.anim === "enter" ? " page-enter" : ""}">${body}</div>${dialogHtml()}`;
  state.anim = "";
  const scroller = app.querySelector<HTMLElement>(".page-scroll");
  if (scroller && state.scroll[current]) scroller.scrollTop = state.scroll[current];
  bindCommon();
  if (current === "home") bindHome();
  if (current === "logs") startLogsTimer();
}

function rerenderKeepScroll(): void {
  saveScroll();
  render();
}

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch { ok = false; }
    ta.remove();
    return ok;
  }
}

const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
const ENDPOINT_RE = /^(\[[0-9a-fA-F:]+\]|[0-9a-fA-F.:]+):(\d{1,5})$/;

function saveEditor(key: string): void {
  const field = document.getElementById(`ed-${key}`) as HTMLInputElement | HTMLTextAreaElement | null;
  if (!field) return;
  const raw = field.value.trim();
  if (key === "proxy_listen_port") {
    const port = Number(raw);
    if (!Number.isInteger(port) || port < 1 || port > 65535) { toast(t("invalidPort")); return; }
    setSetting(key, port);
  } else if (key === "shard_custom_cf_ip") {
    if (raw && !(IPV4_RE.test(raw) && raw.split(".").every((o) => Number(o) <= 255))) {
      toast(t("invalidIpv4")); return;
    }
    setSetting(key, raw);
    toast(raw ? t("customIpSaved") : t("customIpCleared"));
    state.openPicker = null;
    rerenderKeepScroll();
    return;
  } else if (key === "manual_endpoint" || key === "manual_inner_endpoint") {
    if (raw && !ENDPOINT_RE.test(raw)) { toast(t("invalidEndpoint")); return; }
    setSetting(key, raw);
  } else {
    setSetting(key, raw);
  }
  toast(t("saved"));
  state.openPicker = null;
  rerenderKeepScroll();
}

function handlePick(group: string, value: string): void {
  if (group === "protocol") {
    setSetting("default_protocol", toCoreProtocol(value as ProtocolId));
    logEvent(`Connection mode set to ${value}`);
    toast(t("protocolSaved"));
    back();
    return;
  }
  if (group === "active_profile") {
    setSetting("active_profile", Number(value));
    logEvent(`Switched to Profile ${"ABCD"[Number(value)]}`);
    toast(t("profileSwitched"));
  } else if (group === "theme_mode") {
    setSetting("theme_mode", value);
    applyAppearance();
  } else if (group === "app_language") {
    setSetting("app_language", value);
    setSetting("language_chosen", true);
    setLang(value as Lang);
    logEvent(`Language set to ${value}`);
  } else if (group === "wireguard_verification") {
    setSetting("wireguard_data_check", value === "strict");
  } else {
    setSetting(group, value);
  }
  state.openPicker = null;
  rerenderKeepScroll();
}

async function handleAction(action: string): Promise<void> {
  if (action.startsWith("nav:")) { nav(action.slice(4) as Screen); return; }
  switch (action) {
    case "notyet": notYet(); return;
    case "telegram": toast(t("telegramNotSet")); return;
    case "github": window.open(GITHUB_URL, "_blank"); return;
    case "backup": {
      const ok = await copyText(JSON.stringify(exportSettings(), null, 2));
      toast(ok ? t("backupCopied") : t("notYetImplemented"));
      return;
    }
    case "restore":
      state.dialog = { title: t("restoreSettings"), body: "", confirm: t("restoreSettings"), action: "restore", textarea: t("restorePasteHint") };
      render();
      return;
    case "resetdefaults":
      state.dialog = { title: t("resetDefaults"), body: t("resetConfirm"), confirm: t("resetDefaults"), action: "resetdefaults" };
      render();
      return;
    case "resetidentity":
      state.dialog = { title: t("resetIdentity"), body: t("resetIdentityConfirm"), confirm: t("resetIdentity"), action: "resetidentity" };
      render();
      return;
    case "cleargateways": {
      try {
        const removed = await clearGatewayCache();
        toast(removed > 0 ? t("gatewaysCleared") : t("noGateways"));
      } catch {
        toast(t("noGateways"));
      }
      return;
    }
  }
}

async function handleDialogConfirm(): Promise<void> {
  const d = state.dialog;
  if (!d) return;
  if (d.action === "restore") {
    const text = (document.getElementById("dialog-text") as HTMLTextAreaElement | null)?.value ?? "";
    try {
      const parsed = JSON.parse(text) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("shape");
      await replaceSettings(parsed as Record<string, string | number | boolean>);
      state.dialog = null;
      applyAppearance();
      if (getBool("language_chosen")) setLang(getString("app_language") as Lang);
      toast(t("restoreDone"));
      render();
    } catch {
      toast(t("restoreInvalid"));
    }
    return;
  }
  state.dialog = null;
  if (d.action === "resetdefaults") {
    await resetSettings();
    applyAppearance();
    toast(t("resetDone"));
    render();
  } else if (d.action === "resetidentity") {
    // No WARP/MASQUE accounts exist yet in this build — say so.
    notYet();
    render();
  }
}

function bindCommon(): void {
  document.querySelectorAll<HTMLElement>("[data-nav]").forEach((el) =>
    el.addEventListener("click", () => nav(el.dataset.nav as Screen)));
  document.querySelectorAll<HTMLElement>("[data-back]").forEach((el) =>
    el.addEventListener("click", back));
  document.querySelectorAll<HTMLElement>("[data-action]").forEach((el) =>
    el.addEventListener("click", () => void handleAction(el.dataset.action ?? "")));
  document.querySelectorAll<HTMLElement>("[data-toggle]").forEach((el) =>
    el.addEventListener("click", () => {
      const key = el.dataset.toggle ?? "";
      setSetting(key, !getBool(key));
      rerenderKeepScroll();
    }));
  document.querySelectorAll<HTMLElement>("[data-picker]").forEach((el) =>
    el.addEventListener("click", () => {
      const id = el.dataset.picker ?? "";
      state.openPicker = state.openPicker === id ? null : id;
      rerenderKeepScroll();
    }));
  document.querySelectorAll<HTMLElement>("[data-pick]").forEach((el) =>
    el.addEventListener("click", () => {
      const raw = el.dataset.pick ?? "";
      const sep = raw.indexOf(":");
      handlePick(raw.slice(0, sep), raw.slice(sep + 1));
    }));
  document.querySelectorAll<HTMLElement>("[data-section]").forEach((el) =>
    el.addEventListener("click", () => {
      const id = el.dataset.section ?? "";
      const openMap = { ...(getSetting<Record<string, boolean>>("sections_open") ?? {}) };
      openMap[id] = !(openMap[id] === true);
      setSetting("sections_open", openMap);
      rerenderKeepScroll();
    }));
  document.querySelectorAll<HTMLElement>("[data-editor-save]").forEach((el) =>
    el.addEventListener("click", () => saveEditor(el.dataset.editorSave ?? "")));
  document.querySelector<HTMLElement>("[data-adv-save]")?.addEventListener("click", () => {
    const clamp = (key: string, max: number): void => {
      const field = document.getElementById(`ed-${key}`) as HTMLInputElement | null;
      const n = Math.max(0, Math.min(max, Math.trunc(Number(field?.value ?? 0)) || 0));
      setSetting(key, n);
    };
    clamp("obfuscation_jc", 10);
    clamp("obfuscation_jmin", 1024);
    clamp("obfuscation_jmax", 1024);
    for (const key of ["obfuscation_i1", "obfuscation_i2"]) {
      const field = document.getElementById(`ed-${key}`) as HTMLInputElement | null;
      setSetting(key, (field?.value ?? "").trim());
    }
    toast(t("saved"));
    state.openPicker = null;
    rerenderKeepScroll();
  });
  document.querySelector<HTMLElement>("[data-dialog-cancel]")?.addEventListener("click", () => {
    state.dialog = null;
    render();
  });
  document.querySelector<HTMLElement>("[data-dialog-confirm]")?.addEventListener("click", () =>
    void handleDialogConfirm());

  // Logs toolbar
  document.querySelectorAll<HTMLElement>("[data-log-tab]").forEach((el) =>
    el.addEventListener("click", () => {
      state.logs.tab = el.dataset.logTab ?? "all";
      render();
    }));
  document.querySelector<HTMLElement>("[data-log-pause]")?.addEventListener("click", () => {
    state.logs.paused = !state.logs.paused;
    render();
  });
  document.querySelector<HTMLElement>("[data-log-wrap]")?.addEventListener("click", () => {
    setSetting("log_wrap", !getBool("log_wrap"));
    render();
  });
  document.querySelector<HTMLElement>("[data-log-clear]")?.addEventListener("click", () => {
    void clearLogs().then(() => {
      state.logs.entries = [];
      toast(t("logCleared"));
      render();
    });
  });
  document.querySelector<HTMLElement>("[data-log-copy]")?.addEventListener("click", () => {
    const text = state.logs.entries
      .map((e) => `${e.time} [${e.source}] ${e.level.toUpperCase()} ${e.message}`)
      .join("\n");
    void copyText(text).then((ok) => {
      if (ok) toast(t("logCopied").replace("{n}", String(Math.round(text.length / 1024))));
    });
  });
}

// ---------- init ----------

async function init(): Promise<void> {
  await loadSettings();
  if (getBool("language_chosen")) {
    setLang(getString("app_language") as Lang);
  } else {
    // First run: follow the OS locale until the user picks a language
    // in Settings ▸ Appearance (one-time picker lands later).
    const osLang = (navigator.language || "en").slice(0, 2) as Lang;
    setLang((["en", "fa", "zh", "ru"] as Lang[]).includes(osLang) ? osLang : "en");
  }
  applyAppearance();
  render();
  void pollStatus();
}

async function pollStatus(): Promise<void> {
  try {
    const { invoke } = await import("@tauri-apps/api/core");
    state.status = await invoke<Status>("tunnel_status");
    if (screen() === "home") render();
  } catch {
    /* not running in Tauri */
  }
}

void init();
