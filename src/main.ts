import "./assets/fonts.css";
import "./styles.css";
import { t, setLang, getLang, LANGS, type Lang, type StringKey } from "./i18n";
import {
  loadSettings, isTauri, getString, getBool, getNumber, getSetting, setSetting,
  activeProfile, exportSettings, replaceSettings, resetSettings, validateBackupSettings,
  fetchLogs, clearLogs, logEvent, clearGatewayCache, type LogEntry,
  fetchIdentityStatus, provisionIdentity, exportIdentity, importIdentity,
  resetIdentity, type IdentityStatus,
} from "./settings";

// Phase 2: Home + Connection Mode + Scanner + Settings + Tunnel
// controls + Logs, with persisted settings (settings.ts). No fake
// connection claims — the dial only reflects state reported by the
// Rust core, and rows whose screens land in later phases say so.

const APP_VERSION = "0.1.3"; // keep in sync with src-tauri/tauri.conf.json
// Uncertain: exact repo slug not confirmed; checklist says the About
// source link points at the Minab-Fum-VPN repo.
const GITHUB_URL = "https://github.com/meiyou313/Minab-Fum-VPN";

type ProtocolId = "wireguard" | "masque" | "wow" | "psiphon" | "tor" | "foxy" | "shard" | "lantern";
type Screen = "home" | "mode" | "scanner" | "settings" | "tunnel" | "logs" | "traffic" | "dns" | "mtu" | "warp" | "foxy" | "split" | "splitapps" | "donate" | "dnstunnel";

// Settings store the Android coreName (WoW = "gool", checklist §8);
// the UI id stays "wow".
const toCoreProtocol = (id: ProtocolId): string => (id === "wow" ? "gool" : id);
const fromCoreProtocol = (core: string): ProtocolId =>
  core === "gool" ? "wow" : (["wireguard", "masque", "psiphon", "tor", "foxy", "shard", "lantern"].includes(core) ? (core as ProtocolId) : "wireguard");

const PROTOCOLS: { id: ProtocolId; label: string; modeLabel: string; icon: string; desc: StringKey }[] = [
  { id: "wireguard", label: "WireGuard", modeLabel: "WireGuard", icon: "shield", desc: "descWireguard" },
  { id: "masque", label: "MASQUE", modeLabel: "MASQUE", icon: "globe", desc: "descMasque" },
  { id: "wow", label: "WoW", modeLabel: "WARP-on-WARP", icon: "layers", desc: "descWow" },
  { id: "psiphon", label: "Psiphon", modeLabel: "Psiphon", icon: "wind", desc: "descPsiphon" },
  { id: "tor", label: "Tor", modeLabel: "Tor", icon: "onion", desc: "descTor" },
  { id: "foxy", label: "Foxy", modeLabel: "Foxy", icon: "flame", desc: "descFoxy" },
  { id: "shard", label: "SHARD", modeLabel: "SHARD", icon: "gem", desc: "descShard" },
  { id: "lantern", label: "Lantern", modeLabel: "Lantern", icon: "lantern", desc: "descLantern" },
];

const ICONS: Record<string, string> = {
  shield: '<path d="M12 3l7 3v5c0 4.6-3 8.4-7 10-4-1.6-7-5.4-7-10V6l7-3z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>',
  globe: '<circle cx="12" cy="12" r="8.5" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M3.5 12h17M12 3.5c2.6 2.3 3.9 5.2 3.9 8.5s-1.3 6.2-3.9 8.5c-2.6-2.3-3.9-5.2-3.9-8.5S9.4 5.8 12 3.5z" fill="none" stroke="currentColor" stroke-width="1.8"/>',
  layers: '<path d="M12 4l9 4.5-9 4.5-9-4.5L12 4z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/><path d="M4.5 13.5L12 17l7.5-3.5" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>',
  wind: '<path d="M3 8h9.5a2.5 2.5 0 1 0-2.4-3.2M2 12.5h14.5a2.5 2.5 0 1 1-2.4 3.2M3 17h6" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>',
  onion: '<circle cx="12" cy="13" r="7.5" fill="none" stroke="currentColor" stroke-width="1.8"/><circle cx="12" cy="13" r="4" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M12 5.5C12 4 13 3 14.5 2.5" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>',
  flame: '<path d="M12 3c1 3.5 5 5.6 5 10a5 5 0 0 1-10 0c0-2 1-3.6 2.2-5 .4 1.2 1.1 2 2 2.5C11 8 11.3 5.4 12 3z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>',
  gem: '<path d="M7 4h10l3 5-8 11L4 9l3-5z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/><path d="M4 9h16M12 20L8.5 9 12 4l3.5 5L12 20" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/>',
  lantern: '<path d="M9 4h6M8 7h8l1 3v6l-2 4H9l-2-4v-6l1-3z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/><path d="M12 10v5M9.5 13h5" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>',
  gear: '<circle cx="12" cy="12" r="3.2" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M12 2.8v3M12 18.2v3M2.8 12h3M18.2 12h3M5.5 5.5l2.1 2.1M16.4 16.4l2.1 2.1M18.5 5.5l-2.1 2.1M7.6 16.4l-2.1 2.1" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>',
  back: '<path d="M15 5l-7 7 7 7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>',
  chevron: '<path d="M9 5l7 7-7 7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>',
  log: '<path d="M4 7h16M4 12h16M4 17h9" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>',
  split: '<path d="M12 21v-8M12 13L5 5M12 13l7-8" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>',
  check: '<path d="M5 12.5l4.5 4.5L19 7.5" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>',
  scan: '<path d="M4 16a9 9 0 0 1 16 0M7.5 16a5.5 5.5 0 0 1 9 0" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/><circle cx="12" cy="17.5" r="1.6" fill="currentColor"/>',
};

function icon(name: string): string {
  return `<svg viewBox="0 0 24 24" aria-hidden="true">${ICONS[name] ?? ""}</svg>`;
}

function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] ?? c);
}

function dialSvg(stateName: string): string {
  const ticks: string[] = [];
  for (let i = 0; i < 60; i++) {
    const major = i % 5 === 0;
    const a = (i / 60) * Math.PI * 2;
    const r1 = major ? 138 : 142;
    ticks.push(`<line class="tick${major ? " major" : ""}" x1="${150 + r1 * Math.cos(a)}" y1="${150 + r1 * Math.sin(a)}" x2="${150 + 148 * Math.cos(a)}" y2="${150 + 148 * Math.sin(a)}"/>`);
  }
  const circumference = 2 * Math.PI * 128;
  const frac = stateName === "connected" ? 0.85 : stateName === "degraded" ? 0.55 : stateName === "connecting" ? 0.35 : 0;
  return `<svg viewBox="0 0 300 300" aria-hidden="true">
    <circle class="halo" cx="150" cy="150" r="146"/>
    <circle class="dashed" cx="150" cy="150" r="136"/>
    ${ticks.join("")}
    <circle class="track" cx="150" cy="150" r="128"/>
    <circle class="progress" cx="150" cy="150" r="128" stroke-dasharray="${circumference}" stroke-dashoffset="${circumference * (1 - frac)}"/>
  </svg>`;
}

function footerWave(): string {
  return `<svg class="footer-wave" viewBox="0 0 420 46" preserveAspectRatio="none" aria-hidden="true">
    <path d="M0 30 C 60 8, 110 44, 175 28 S 300 6, 420 26 L420 46 L0 46 Z" fill="rgba(79,227,193,0.10)"/>
    <path d="M0 36 C 70 18, 130 46, 200 34 S 320 16, 420 34 L420 46 L0 46 Z" fill="rgba(0,200,255,0.08)"/>
    <path d="M0 30 C 60 8, 110 44, 175 28 S 300 6, 420 26" fill="none" stroke="rgba(79,227,193,0.45)" stroke-width="1.4"/>
  </svg>`;
}

interface Status {
  state: string; protocol: string;
  exitIp?: string | null; exitCountry?: string | null;
  latencyMs?: number | null; sessionSecs?: number;
  downBps?: number; upBps?: number;
  sessionDownBytes?: number; sessionUpBytes?: number;
  trafficMonthBytes?: number; trafficMonthKey?: string;
  killSwitchDesired?: boolean; killSwitchEnforced?: boolean;
  serviceAvailable?: boolean; message?: string | null;
}

const state = {
  stack: ["home"] as Screen[],
  status: { state: "disconnected", protocol: "wireguard" } as Status,
  openPicker: null as string | null,
  scroll: {} as Record<string, number>,
  logs: { tab: "all", paused: false, entries: [] as LogEntry[] },
  dialog: null as null | { title: string; body: string; confirm: string; action: string; textarea?: string; url?: string; initial?: string },
  warpTransport: "masque" as "masque" | "wireguard" | "wow",
  // Identity Vault: status is only ever what the service reported;
  // null = not checked yet / service unavailable (never guessed).
  vault: {
    status: null as IdentityStatus | null,
    busy: false,
    checked: false,
    message: "",
    passphrase: "",
    bundle: "",
  },
  splitQuery: "",
  shardDelay: "",
  shardNodes: [] as [string, number][],
  // Foxy account state is only ever what the service reported;
  // null = not checked yet (never guessed as signed out/in).
  foxy: {
    status: null as null | {
      signedIn: boolean; pending: boolean;
      quotaRemainingGib: number | null; quotaLimitBytes: number | null;
      quotaRemainingBytes: number | null; quotaResetUnix: number | null;
      countries: { code: string; name: string; pingMs: number | null }[];
      message: string | null;
    },
    loading: false,
    error: "",
    checkedAt: 0,
  },
  shardUser: {
    status: null as null | {
      source: string; nodeCount: number; unsupported: number;
      duplicates: number; subscriptionUrl: string | null; message: string | null;
    },
    loading: false,
    error: "",
  },
  psiphonRegions: [] as string[],
  exit: { ip: "", country: "", colo: "", loading: false, failed: false },
  latencyHistory: [] as number[],
  serviceMsg: "",
  logQuery: "",
  installedApps: [] as { name: string; path: string }[],
  appsLoading: false,
  splash: true,
  langPicker: false,
  anim: "" as "" | "enter" | "exit",
};

const screen = (): Screen => state.stack[state.stack.length - 1] ?? "home";
const protocol = (): ProtocolId => fromCoreProtocol(getString("default_protocol"));

let pointerIsDown = false;
document.addEventListener("pointerdown", () => { pointerIsDown = true; }, true);
document.addEventListener("pointerup", () => { pointerIsDown = false; }, true);
document.addEventListener("pointercancel", () => { pointerIsDown = false; }, true);

let lastProtocolWrite: Promise<unknown> = Promise.resolve();
let backInFlight = false;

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
    el.setAttribute("aria-live", "polite");
    document.body.appendChild(el);
  }
  el.textContent = message;
  el.classList.add("show");
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => el?.classList.remove("show"), 2600);
}

function nav(next: Screen): void {
  if (screen() === next) return;
  backInFlight = false;
  if (next === "warp") state.vault.checked = false;
  if (next === "foxy") void fetchFoxyStatus();
  if (next === "settings") { void fetchShardUser(); void fetchPsiphonRegions(); }
  saveScroll();
  state.stack.push(next);
  state.openPicker = null;
  state.anim = "enter";
  render();
}

function back(): void {
  if (state.dialog) { state.dialog = null; render(); return; }
  if (backInFlight || state.stack.length <= 1) return;
  backInFlight = true;
  const page = document.querySelector(".page");
  const finish = (): void => {
    if (state.stack.length > 1) state.stack.pop();
    backInFlight = false;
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

function noticeRow(text: string): string {
  return `<p class="warp-hint" role="note">⚠ ${esc(text)}</p>`;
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

const isActive = (): boolean => ["connected", "connecting", "degraded"].includes(state.status.state);
const flagEmoji = (cc: string): string =>
  /^[a-zA-Z]{2}$/.test(cc)
    ? String.fromCodePoint(...[...cc.toUpperCase()].map((c) => 0x1f1a5 + c.charCodeAt(0)))
    : "🌐";
function fmtSpeed(bps: number): string {
  if (!bps) return "—";
  const units = ["B/s", "KB/s", "MB/s", "GB/s"];
  let v = bps, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v >= 100 ? 0 : 1)} ${units[i]}`;
}
function fmtDuration(secs: number): string {
  const h = Math.floor(secs / 3600), m = Math.floor((secs % 3600) / 60), sec = Math.floor(secs % 60);
  const mm = String(m).padStart(2, "0"), ss = String(sec).padStart(2, "0");
  return h > 0 ? `${h}:${mm}:${ss}` : `${mm}:${ss}`;
}
function statusText(): string {
  switch (state.status.state) {
    case "connected": return t("connected");
    case "degraded": return t("degraded");
    case "connecting": return t("connecting");
    case "failed": return t("connectionFailed");
    default: return t("notConnected");
  }
}
function statusSub(): string {
  const st = state.status;
  if (st.serviceAvailable === false) return st.message ?? t("serviceNotRunning");
  const bits: string[] = [];
  if (isActive() || st.state === "failed") {
    bits.push(PROTOCOLS.find((x) => x.id === fromCoreProtocol(st.protocol))?.modeLabel ?? st.protocol);
  }
  if (st.latencyMs != null && isActive()) bits.push(`${t("latency")} ${st.latencyMs} ms`);
  if ((st.sessionSecs ?? 0) > 0 && isActive()) bits.push(`${t("session")} ${fmtDuration(st.sessionSecs ?? 0)}`);
  if (st.killSwitchDesired) bits.push(`${t("killSwitch")}: ${st.killSwitchEnforced ? t("killSwitchEnforced") : t("killSwitchNotEnforced")}`);
  if (st.message && (st.state === "failed" || st.state === "disconnected")) bits.push(st.message);
  return bits.join(" · ");
}

/** Live exit-IP lookup (Cloudflare trace, same endpoint the DNS
 * real-fetch test uses). The service-reported exit wins when present. */
async function refreshExitIp(): Promise<void> {
  if (state.exit.loading) return;
  state.exit.loading = true; state.exit.failed = false;
  if (screen() === "home") render();
  try {
    const ctl = new AbortController();
    const timer = window.setTimeout(() => ctl.abort(), 6000);
    const res = await fetch("https://cloudflare.com/cdn-cgi/trace", { cache: "no-store", signal: ctl.signal });
    window.clearTimeout(timer);
    const body = await res.text();
    const get = (k: string): string => body.match(new RegExp(`^${k}=(.*)$`, "m"))?.[1]?.trim() ?? "";
    state.exit.ip = get("ip"); state.exit.country = get("loc"); state.exit.colo = get("colo");
    state.exit.failed = !state.exit.ip;
  } catch { state.exit.failed = true; }
  state.exit.loading = false;
  if (screen() === "home") render();
}

// ---------- Home ----------

function shortIp(ip: string): string {
  if (!ip.includes(":")) return ip;
  const parts = ip.split(":").filter(Boolean);
  return parts.length > 4 ? `${parts.slice(0, 2).join(":")}…${parts.slice(-2).join(":")}` : ip;
}

function sparkPoints(): string {
  const h = state.latencyHistory.slice(-12);
  if (h.length < 2) return "0,15 74,15";
  const max = Math.max(...h, 1), min = Math.min(...h);
  const span = Math.max(max - min, 1);
  return h.map((v, i) => `${(i / (h.length - 1)) * 74},${26 - ((v - min) / span) * 20}`).join(" ");
}


function slotInfo(): { title: string; sub: string; key: string | null; badgeOn: string } {
  switch (protocol()) {
    case "psiphon": return { title: "PSIPHON OVER WARP", sub: getBool("chain_armed") ? t("chained") : t("off"), key: "chain_armed", badgeOn: t("chained") };
    case "tor": return { title: "TOR OVER WARP", sub: getBool("tor_chain_armed") ? t("chained") : t("off"), key: "tor_chain_armed", badgeOn: t("chained") };
    case "masque": return { title: "MASQUE OVER MASQUE", sub: getBool("mim_armed") ? t("on") : t("off"), key: "mim_armed", badgeOn: t("chained") };
    case "shard": return { title: t("smartSplit"), sub: getBool("smart_split_enabled") ? t("on") : t("off"), key: "smart_split_enabled", badgeOn: t("on") };
    case "lantern": return { title: t("lanternSmart").toUpperCase(), sub: getBool("lantern_smart") ? t("on") : t("off"), key: "lantern_smart", badgeOn: t("on") };
    default: return { title: t("connectionMode"), sub: PROTOCOLS.find((p) => p.id === protocol())?.modeLabel ?? "", key: null, badgeOn: t("on") };
  }
}

function homeHtml(): string {
  const slot = slotInfo();
  const slotOn = slot.key ? getBool(slot.key) : false;
  const st = state.status;
  const exitIp = st.exitIp || state.exit.ip;
  const exitCountry = st.exitCountry || state.exit.country;
  const exitSub = state.exit.loading && !exitIp ? t("checkingIp")
    : state.exit.failed && !exitIp ? t("ipLookupFailed")
    : [isActive() ? t("tunnelled") : t("notTunnelled"), exitCountry, state.exit.colo, t("tapToRefresh")]
        .filter(Boolean).join(" · ");
  return `<main class="console">
    <header class="header">
      <span class="led" data-state="${state.status.state}" aria-hidden="true"></span>
      <div class="app-name">${t("appName")}</div>
      <button class="icon-btn" data-nav="settings" aria-label="${t("settings")}">${icon("gear")}</button>
    </header>

    <section class="card exit-card" id="exit-card" role="button" tabindex="0" aria-label="${t("yourIp")}">
      <div class="exit-flag" aria-hidden="true">${flagEmoji(exitCountry)}</div>
      <div class="exit-main">
        <div class="exit-label">${t("yourIp")}</div>
        <div class="exit-ip" title="${esc(exitIp)}">${esc(exitIp ? shortIp(exitIp) : "—")}</div>
        <div class="exit-sub">${esc(exitSub)}</div>
      </div>
      <svg class="exit-spark" viewBox="0 0 74 30" aria-hidden="true">
        <polyline points="${sparkPoints()}" fill="none" stroke="var(--primary)" stroke-width="1.8" stroke-linecap="round"/>
      </svg>
    </section>

    <section class="dial-wrap">
      <button class="dial" id="dial" data-state="${state.status.state}" aria-label="${isActive() ? t("tapToDisconnect") : t("tapToConnect")}">
        ${dialSvg(state.status.state)}
        <span class="dial-core">
          <span class="dial-shield">${icon(state.status.state === "connected" ? "check" : "shield")}</span>
          <span class="dial-action">${state.status.state === "failed" ? t("retry") : state.status.state === "connecting" ? t("connecting") : isActive() ? t("tapToDisconnect") : t("tapToConnect")}</span>
          ${(st.sessionSecs ?? 0) > 0 && isActive() ? `<span class="dial-timer">${fmtDuration(st.sessionSecs ?? 0)}</span>` : ""}
        </span>
      </button>
      <div class="status-line" role="status" aria-live="polite">${statusText()}</div>
      <div class="status-sub">${esc(statusSub())}</div>
      ${st.serviceAvailable === false ? `<button class="btn-primary service-repair" data-action="installservice">${t("installRepairService")}</button>` : ""}
    </section>

    <div class="rail-head">
      <span class="rail-label">${t("connectionMode").toUpperCase()}</span>
      <button class="rail-more" data-nav="mode" aria-label="${t("connectionMode")}">${icon("chevron")}</button>
    </div>
    <nav class="rail" role="tablist" aria-label="${t("connectionMode")}">
      ${PROTOCOLS.map((p) => `<button class="rail-cell" role="tab" data-protocol="${p.id}" aria-selected="${p.id === protocol()}" ${isActive() ? "disabled" : ""}>${icon(p.icon)}<span>${p.label}</span></button>`).join("")}
    </nav>

    <section class="card slot-card" id="slot-card">
      <div class="slot-title">${esc(slot.title)}<div class="slot-sub">${esc(slot.sub)}</div></div>
      <button class="slot-badge" id="slot-switch" ${isActive() ? "disabled" : ""} aria-pressed="${slotOn}" aria-label="${esc(slot.title)}">${slotOn ? esc(slot.badgeOn) : t("off")}</button>
    </section>

    <section class="metrics">
      <div class="card metric down"><div class="metric-label">${t("download").toUpperCase()}</div><div class="metric-value">${esc(fmtBytes(st.sessionDownBytes ?? 0))}</div></div>
      <div class="card metric up"><div class="metric-label">${t("upload").toUpperCase()}</div><div class="metric-value">${esc(fmtBytes(st.sessionUpBytes ?? 0))}</div></div>
      <div class="card metric speed"><div class="metric-label">SPEED</div><div class="metric-value">↓ ${esc(fmtSpeed(st.downBps ?? 0))}</div><div class="metric-sub">↑ ${esc(fmtSpeed(st.upBps ?? 0))}${st.latencyMs != null && isActive() ? ` · ${st.latencyMs} ms` : ""}</div></div>
    </section>

    <nav class="action-bar">
      <button class="card action-cell" data-nav="logs">${icon("log")}<span>${t("logAction")}</span></button>
      <button class="card action-cell" data-nav="split">${icon("split")}<span>${t("splitAction")}</span></button>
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
      if (isActive()) { toast(t("disconnectFirst")); return; }
      lastProtocolWrite = setSetting("default_protocol", toCoreProtocol(cell.dataset.protocol as ProtocolId));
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
  document.getElementById("dial")?.addEventListener("click", () => { void toggleTunnel(); });
  const exitCard = document.getElementById("exit-card");
  exitCard?.addEventListener("click", () => void refreshExitIp());
  exitCard?.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); void refreshExitIp(); }
  });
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
// ISO 3166 alpha-2, lowercase — the form settings_projection and the
// Psiphon/Tor/Foxy/Lantern engines normalise from.
const COUNTRY_CODES = ["us","gb","de","nl","fr","ca","au","jp","sg","ch","se","no","fi","dk","ie","be","at","es","it","pt","pl","cz","hu","ro","gr","ua","tr","ae","il","in","hk","tw","kr","nz","br","mx","za"];
const COUNTRY = (): Option[] => {
  let names: Intl.DisplayNames | null = null;
  try { names = new Intl.DisplayNames([getLang()], { type: "region" }); } catch { names = null; }
  return [
    { value: "auto", label: t("automatic"), desc: t("autoRecommended") },
    ...COUNTRY_CODES.map((cc) => ({
      value: cc,
      label: `${flagEmoji(cc)} ${names?.of(cc.toUpperCase()) ?? cc.toUpperCase()}`,
    })),
  ];
};

// Bundled Psiphon regions (core PSIPHON_REGIONS); the service
// merges the live AvailableEgressRegions list over these and
// fetchPsiphonRegions replaces this list when it answers.
const PSIPHON_BUNDLED = ["us","ca","de","nl","gb","fr","se","ch","at","be","cz","dk","es","fi","hu","ie","it","jp","no","pl","pt","sg","sk","ua","ro"];
const PSIPHON_COUNTRY = (): Option[] => {
  const codes = state.psiphonRegions.length ? state.psiphonRegions : PSIPHON_BUNDLED;
  const current = getString("psiphon_egress_region");
  const all = current && current !== "auto" && !codes.includes(current) ? [...codes, current] : codes;
  let names: Intl.DisplayNames | null = null;
  try { names = new Intl.DisplayNames([getLang()], { type: "region" }); } catch { names = null; }
  return [
    { value: "auto", label: t("automatic"), desc: t("autoRecommended") },
    ...all.map((cc) => ({
      value: cc,
      label: `${flagEmoji(cc)} ${names?.of(cc.toUpperCase()) ?? cc.toUpperCase()}`,
    })),
  ];
};

async function fetchPsiphonRegions(): Promise<void> {
  try {
    const { invoke } = await import("@tauri-apps/api/core");
    const regions = await invoke<string[]>("psiphon_regions");
    if (Array.isArray(regions) && regions.length) {
      state.psiphonRegions = regions;
      if (screen() === "settings") rerenderKeepScroll();
    }
  } catch { /* bundled list stays */ }
}

async function fetchFoxyStatus(): Promise<void> {
  if (state.foxy.loading) return;
  state.foxy.loading = true;
  state.foxy.checkedAt = Date.now();
  if (screen() === "foxy") rerenderKeepScroll();
  try {
    const { invoke } = await import("@tauri-apps/api/core");
    state.foxy.status = await invoke("foxy_status");
    state.foxy.error = "";
  } catch (e) {
    state.foxy.error = String(e);
  }
  state.foxy.loading = false;
  state.foxy.checkedAt = Date.now();
  if (screen() === "foxy") rerenderKeepScroll();
}

async function fetchShardUser(): Promise<void> {
  if (state.shardUser.loading) return;
  state.shardUser.loading = true;
  try {
    const { invoke } = await import("@tauri-apps/api/core");
    state.shardUser.status = await invoke("shard_nodes_status");
    state.shardUser.error = "";
  } catch (e) {
    state.shardUser.error = String(e);
  }
  state.shardUser.loading = false;
  if (screen() === "settings") rerenderKeepScroll();
}

function shardSourceLabel(): string {
  const st = state.shardUser.status;
  if (!st) return state.shardUser.error || "—";
  const source = st.source === "user_file" ? t("shardSourceUserFile")
    : st.source === "user_subscription" ? t("shardSourceUserSub")
    : t("shardSourceDefault");
  return `${source} · ${t("shardNodesCount").replace("{n}", String(st.nodeCount))}`;
}

// Windows ships exactly one TUN bridge (Rust/smoltcp in the
// service). Zeptun/Hev stay listed for Android parity but are
// labelled not-yet-implemented and fail the connect by name.
const TUN_ENGINES = (): Option[] => [
  { value: "rust", label: "Windows (Rust)" },
  { value: "zeptun", label: "Zeptun", desc: t("notYetImplemented") },
  { value: "hev", label: "Hev", desc: t("notYetImplemented") },
];
const tunEngineCurrent = (): string =>
  ["zeptun", "hev"].includes(getString("tun_engine")) ? getString("tun_engine") : "rust";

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
      toggleRow("kill_switch", t("killSwitch"),
        getBool("kill_switch") && state.status.serviceAvailable
          ? `${t("killSwitchSub")} · ${state.status.killSwitchEnforced ? t("killSwitchEnforced") : t("killSwitchNotEnforced")}`
          : t("killSwitchSub")) +
      toggleRow("auto_reconnect", t("autoReconnect"), t("autoReconnectSub")) +
      toggleRow("start_with_windows", t("backgroundRunning"), t("startWithWindowsSub")) +
      toggleRow("auto_connect", t("autoConnect"), t("autoConnectSub")))}

    ${section("service", t("secService"),
      navRow("servicecheck", t("serviceStatus"), state.serviceMsg || undefined,
        state.status.serviceAvailable === undefined ? "—" : state.status.serviceAvailable ? t("serviceRunning") : t("serviceNotRunning")) +
      navRow("installservice", t("installRepairService")) +
      navRow("removeservice", t("removeService")))}

    ${section("routing", t("secRoutingData"),
      navRow("nav:traffic", t("trafficMonitor"), t("waitingTraffic")) +
      navRow("nav:split", t("splitTunneling"), splitSummary()) +
      toggleRow("local_network_access", t("localNetwork"), t("localNetworkSub")) +
      toggleRow("iran_bypass", t("bypassIran"), t("bypassIranSub")) +
      pickerRow("perf", t("performance"), labelOf(PERF(), getString("perf_profile")), "perf_profile", PERF(), getString("perf_profile")))}

    ${section("connection", t("secConnection"),
      pickerRow("tunneltype", t("tunnelType"), getString("tunnel_mode") === "socks" ? t("tunnelSocks") : t("tunnelVpn"), "tunnel_mode",
        [{ value: "vpn", label: t("tunnelVpn") }, { value: "socks", label: t("tunnelSocks") }], getString("tunnel_mode")) +
      editorRow("socksport", t("socksPort"), "proxy_listen_port") +
      // TUN engine honesty: Windows ships one bridge (Rust/smoltcp).
      // Android's BadVPN/Zeptun/Hev do not exist here; the old
      // "legacy" placeholder default displays as Rust, and picking
      // Zeptun/Hev fails the connect by name (core validate) rather
      // than silently substituting the Rust bridge.
      pickerRow("tunengine", t("tunEngine"),
        labelOf(TUN_ENGINES(), tunEngineCurrent()), "tun_engine",
        TUN_ENGINES(), tunEngineCurrent()) +
      navRow("nav:mtu", "MTU", undefined, getBool("mtu_automatic_scan") ? t("autoScan") : (MTU_METHODS.some((m) => mtuValue(m) > 0) ? t("customWord") : t("defaultWord"))) +
      navRow("nav:warp", t("warpSetting")) +
      navRow("nav:foxy", t("foxySetting")) +
      navRow("nav:dnstunnel", t("dnsTunnel"), t("dnsTunnelNeedServer"), DNS_TUNNEL_METHODS.find((m) => m.id === getString("dns_tunnel_method"))?.label) +
      toggleRow("lan_sharing", t("shareLan"), t("shareLanSub")) +
      navRow("nav:mode", t("connectionMode"), undefined, PROTOCOLS.find((p) => p.id === protocol())?.modeLabel) +
      navRow("nav:tunnel", t("tunnelControls")) +
      pickerRow("loglevel", t("logVerbosity"), labelOf(LOG_LEVELS(), getString("log_level")), "log_level", LOG_LEVELS(), getString("log_level")) +
      navRow("nav:logs", t("log"), t("logSub")) +
      navRow("nav:scanner", t("scanMode"), undefined, labelOf(SCAN_MODES(), getString("default_scan_mode"))))}

    ${section("psiphon", t("secPsiphon"),
      noticeRow(t("riskPsiphon")) +
      pickerRow("psimode", t("connectionMode"), getString("psiphon_connection_mode") === "cdn_fronting" ? "CDN Fronting" : t("perfAuto"), "psiphon_connection_mode",
        [{ value: "auto", label: t("psiphonModeAuto") }, { value: "cdn_fronting", label: t("psiphonModeCdn") }], getString("psiphon_connection_mode")) +
      editorRow("psicdnips", t("cdnEdgeIps"), "psiphon_cdn_edge_ips", { multiline: true, placeholder: "e.g. 23.215.0.206, 23.12.147.13/32" }) +
      editorRow("psicdnsni", t("cdnSni"), "psiphon_cdn_sni_hostnames", { multiline: true, placeholder: "e.g. a.akamaized.net, www.fastly.com" }) +
      toggleRow("chain_armed", t("psiphonOverWarp"), t("chainSubPsiphon")) +
      pickerRow("psiouter", t("outerTransport"), labelOf(OUTER(), getString("chain_outer_mode")), "chain_outer_mode", OUTER(), getString("chain_outer_mode")) +
      pickerRow("psicountry", t("preferredCountry"), labelOf(PSIPHON_COUNTRY(), getString("psiphon_egress_region")), "psiphon_egress_region", PSIPHON_COUNTRY(), getString("psiphon_egress_region")))}

    ${section("tor", t("secTor"),
      pickerRow("tormode", t("connectionMode"), labelOf(TOR_MODES(), getString("tor_connection_mode")), "tor_connection_mode", TOR_MODES(), getString("tor_connection_mode"), t("torModeSub")) +
      editorRow("torbridges", t("manualBridge"), "tor_manual_bridges", { multiline: true, placeholder: t("manualBridgeHint") }) +
      toggleRow("tor_chain_armed", t("torOverWarp"), t("chainSubTor")) +
      pickerRow("torouter", t("outerTransport"), labelOf(OUTER(), getString("chain_outer_mode_tor")), "chain_outer_mode_tor", OUTER(), getString("chain_outer_mode_tor")) +
      pickerRow("torcountry", t("preferredCountry"), labelOf(COUNTRY(), getString("tor_exit_region")), "tor_exit_region", COUNTRY(), getString("tor_exit_region")))}

    ${section("shard", t("secShard"),
      navRow("shardimport", t("importNodes"), shardSourceLabel()) +
      (state.shardUser.status?.source === "user_file"
        ? navRow("shardclearimport", t("clearImport")) : "") +
      navRow("shardsub", t("subscriptionUrl"),
        state.shardUser.status?.subscriptionUrl
          ? state.shardUser.status.subscriptionUrl.slice(0, 42) + "…"
          : t("shardSourceDefault")) +
      navRow("shardupdate", t("updateNodes"), state.shardUser.status?.message ?? undefined) +
      navRow("nodelist", t("nodeList"), t("nodesAvailable").replace("{n}", String(state.shardNodes.length))) +
      editorRow("shardip", t("customCfIp"), "shard_custom_cf_ip", { sub: t("customCfIpSub"), placeholder: "203.0.113.10", applyLabel: t("apply") }) +
      toggleRow("shard_public_pool_opt_in", t("shardPublicPool"), t("shardPublicPoolWarn")) +
      toggleRow("smart_split_enabled", t("smartSplitRow")) +
      navRow("sharddelay", t("remeasure"), state.shardDelay))}

    ${section("lantern", t("secLantern"),
      noticeRow(t("riskLantern")) +
      pickerRow("lanterncountry", t("lanternCountry"), labelOf(COUNTRY(), getString("lantern_country")), "lantern_country", COUNTRY(), getString("lantern_country"), t("lanternSub")) +
      toggleRow("lantern_pro", t("lanternPro")) +
      toggleRow("lantern_smart", t("lanternSmart")))}

    ${section("appearance", t("secAppearance"),
      pickerRow("theme", t("theme"), labelOf(themeOptions, getString("theme_mode")), "theme_mode", themeOptions, getString("theme_mode")) +
      pickerRow("language", t("language"), labelOf(langOptions, getLang()), "app_language", langOptions, getLang()))}

    ${section("backup", t("secBackup"),
      navRow("backup", t("backupSettings"), t("backupSub")) +
      navRow("restore", t("restoreSettings"), t("restoreSub")) +
      navRow("resetdefaults", t("resetDefaults"), t("resetDefaultsSub")))}

    ${section("about", t("secAbout"),
      navRow("checkupdates", t("checkUpdates"), `${t("version")} ${APP_VERSION}`) +
      navRow("github", t("sourceGithub")) +
      navRow("telegram", t("telegramChannel")) +
      navRow("nav:donate", t("donate")))}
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
      <span class="row-sub">${t("advancedObfSub")} · Jc/Jmin/Jmax/I1/I2: ${t("notYetImplemented")}</span></span>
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
      ${navRow("nav:dns", t("customDns"), undefined, getString("dns_servers") ? getString("dns_servers") : t("dnsAutomatic"))}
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

function redactLog(text: string): string {
  return text
    .replace(/([A-Za-z0-9+/=_-]{32,})/g, (m) => (/^[0-9a-fA-F-]+$/.test(m) && m.length < 40 ? m : "•••"))
    .replace(/(password|token|secret|key)\s*[:=]\s*\S+/gi, "$1=•••");
}

function inLogTab(e: LogEntry): boolean {
  // Core tab = engine + service lines from the merged service ring.
  return state.logs.tab === "all" || e.source === state.logs.tab ||
    (state.logs.tab === "core" && e.source === "service");
}

function visibleLogText(): string {
  const q = state.logQuery.trim().toLowerCase();
  return state.logs.entries
    .filter((e) => inLogTab(e)
      && (!q || `${e.time} ${e.level} ${e.source} ${e.message}`.toLowerCase().includes(q)))
    .map((e) => `${e.time} [${e.source}] ${e.level.toUpperCase()} ${redactLog(e.message)}`)
    .join("\n");
}

function logLinesHtml(): string {
  const q = state.logQuery.trim().toLowerCase();
  const entries = state.logs.entries.filter(
    (e) => inLogTab(e)
      && (!q || `${e.time} ${e.level} ${e.source} ${e.message}`.toLowerCase().includes(q)),
  );
  if (entries.length === 0) return `<div class="logs-empty">${t("noEvents")}</div>`;
  return entries
    .map((e) => `<div class="log-line level-${esc(e.level)}"><span class="log-time">${esc(e.time)}</span> <span class="log-src">[${esc(e.source)}]</span> ${esc(e.message)}</div>`)
    .join("");
}

// Android LogCipher format: AES-256-GCM, key = SHA-256 of the fixed
// material below (shipped in the app; protects a forwarded log from
// casual readers, not reverse engineers). The Log Key file lets the
// user decrypt their own export without the app.
const LOG_KEY_MATERIAL = "MSN-GUARD-log-cipher-v2.2.0-7a3f9c1e";
const b64 = (bytes: Uint8Array): string => {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
};

async function logCipherKey(): Promise<{ key: CryptoKey; hex: string }> {
  const digest = new Uint8Array(await crypto.subtle.digest(
    "SHA-256", new TextEncoder().encode(LOG_KEY_MATERIAL)));
  const key = await crypto.subtle.importKey(
    "raw", digest, "AES-GCM", false, ["encrypt"]);
  return { key, hex: [...digest].map((b) => b.toString(16).padStart(2, "0")).join("") };
}

async function encryptedLogExport(): Promise<string> {
  const { key } = await logCipherKey();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv }, key,
    new TextEncoder().encode(visibleLogText())));
  return `MSN-GUARD-ENC-V1\n${b64(iv)}\n${b64(ct)}`;
}

async function logKeyFile(): Promise<string> {
  const { hex } = await logCipherKey();
  return [
    "Minab Fum VPN · Log Key",
    "=======================",
    "",
    `This file decrypts connection logs exported by Minab Fum VPN v${APP_VERSION}.`,
    "",
    "KEY MATERIAL (hex):",
    hex,
    "",
    "Algorithm:    AES-256-GCM (12-byte IV, 128-bit tag)",
    "Key derived:  SHA-256 of the literal string below",
    `Key string:   ${LOG_KEY_MATERIAL}`,
    "",
    "An encrypted log is three lines: MSN-GUARD-ENC-V1, base64 IV,",
    "base64 ciphertext with the 16-byte GCM tag appended. In Python",
    "(pip install pycryptodome):",
    "",
    "  from Crypto.Cipher import AES",
    "  import base64, hashlib",
    `  key = hashlib.sha256("${LOG_KEY_MATERIAL}".encode()).digest()`,
    '  lines = open("minab-fum-vpn.log").read().split("\n")',
    "  blob = base64.b64decode(lines[2])",
    "  plain = AES.new(key, AES.MODE_GCM,",
    "      nonce=base64.b64decode(lines[1])).decrypt_and_verify(blob[:-16], blob[-16:])",
    '  print(plain.decode("utf-8"))',
    "",
    "The key ships inside the app, so this protects a forwarded log",
    "from casual readers, not from reverse engineers. Decryption",
    "either succeeds completely or fails (authentication tag).",
    "",
  ].join("\n");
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
      <button class="btn-ghost" data-log-export>${t("exportLog")}</button>
      <button class="btn-ghost" data-log-key>Log Key</button>
    </div>
    <input class="field log-search" id="log-search" value="${esc(state.logQuery)}"
      placeholder="${esc(t("logSearch"))}" autocomplete="off"/>
    <div class="card log-view${getBool("log_wrap") ? " wrap" : ""}" id="log-view">${logLinesHtml()}</div>
  </div></div>`;
}

let logsRefreshing = false;
async function refreshLogs(): Promise<void> {
  if (logsRefreshing) return;
  logsRefreshing = true;
  try {
    state.logs.entries = await fetchLogs();
    const view = document.getElementById("log-view");
    if (view) {
      const nearBottom = view.scrollTop + view.clientHeight >= view.scrollHeight - 40;
      view.innerHTML = logLinesHtml();
      if (nearBottom) view.scrollTop = view.scrollHeight;
    }
  } finally {
    logsRefreshing = false;
  }
}

function startLogsTimer(): void {
  window.clearInterval(logsTimer);
  if (!state.logs.paused || state.logs.entries.length === 0) void refreshLogs();
  logsTimer = window.setInterval(() => {
    if (screen() === "logs" && !state.logs.paused) void refreshLogs();
  }, 750);
}

// ---------- Traffic monitor ----------

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v >= 100 ? 0 : 1)} ${units[i]}`;
}

function monthBytes(): number {
  // Single source: the service accumulator, reported in status.
  // A stale bucket (service idle across a month boundary) reads 0.
  const key = new Date().toISOString().slice(0, 7);
  return state.status.trafficMonthKey === key
    ? (state.status.trafficMonthBytes ?? 0) : 0;
}

function trafficHtml(): string {
  const metric = (title: string, value: string): string =>
    `<section class="card traffic-metric"><div class="traffic-head">${esc(title)}</div>
     <div class="traffic-value">${esc(value)}</div></section>`;
  const st = state.status;
  const live = isActive();
  return `<div class="page"><div class="page-scroll">
    ${pageHead(t("trafficMonitor"), t("trafficSub"))}
    ${metric(t("liveSpeed"), live ? `↓ ${fmtSpeed(st.downBps ?? 0)} · ↑ ${fmtSpeed(st.upBps ?? 0)}` : t("waitingTraffic"))}
    ${metric(t("thisSession"), live || (st.sessionDownBytes ?? 0) + (st.sessionUpBytes ?? 0) > 0
      ? `↓ ${fmtBytes(st.sessionDownBytes ?? 0)} · ↑ ${fmtBytes(st.sessionUpBytes ?? 0)}${(st.sessionSecs ?? 0) > 0 ? ` · ${fmtDuration(st.sessionSecs ?? 0)}` : ""}`
      : t("waitingTraffic"))}
    ${metric(t("thisMonth"), fmtBytes(monthBytes()))}
  </div></div>`;
}

// ---------- DNS ----------

function dnsEntries(raw: string): string[] {
  return [...new Set(raw.split(/[,;\s]+/).map((s) => s.trim()).filter(Boolean))];
}

function validateDnsEntry(entry: string): string | null {
  const low = entry.toLowerCase();
  if (low.startsWith("https://") || low.startsWith("doh:")) {
    try { new URL(low.startsWith("doh:") ? entry.slice(4) : entry); return null; }
    catch { return t("invalidDnsEntry"); }
  }
  const body = low.replace(/^(tls|dot):\/\//, "");
  const host = body.replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
  if (!host || !/^[0-9a-fA-F.:]+$/.test(host)) return t("invalidDnsEntry");
  return null;
}

// Android DNS screen: three resolver lists — Plain UDP, DNS over
// TLS, DNS over HTTPS — each with its own Test button. Storage
// stays the single `dns_servers` list (checklist §8); the lists
// are a view split by entry scheme, merged back on Save.
type DnsKind = "plain" | "dot" | "doh";
const DNS_LISTS: { kind: DnsKind; title: string; hint: string }[] = [
  { kind: "plain", title: "Plain UDP", hint: "1.1.1.1, 8.8.8.8" },
  { kind: "dot", title: "DNS over TLS (DoT)", hint: "tls://1.1.1.1" },
  { kind: "doh", title: "DNS over HTTPS (DoH)", hint: "https://1.1.1.1/dns-query" },
];
function dnsKindOf(entry: string): DnsKind {
  const low = entry.toLowerCase();
  if (low.startsWith("https://") || low.startsWith("doh:")) return "doh";
  if (low.startsWith("tls://") || low.startsWith("dot://")) return "dot";
  return "plain";
}
function validateDnsEntryFor(kind: DnsKind, entry: string): string | null {
  if (dnsKindOf(entry) !== kind) return t("invalidDnsEntry");
  return validateDnsEntry(entry);
}
function dnsListEntries(kind: DnsKind): string[] {
  const field = document.getElementById(`dns-field-${kind}`) as HTMLInputElement | null;
  return field ? dnsEntries(field.value) : [];
}

function dnsHtml(): string {
  const stored = dnsEntries(getString("dns_servers"));
  const cards = DNS_LISTS.map((list) => {
    const value = stored.filter((e) => dnsKindOf(e) === list.kind).join(", ");
    return `<section class="card dns-card">
      <div class="traffic-head">${list.title}</div>
      <p class="dns-desc">${t("dnsFieldDesc")}</p>
      <input class="field" id="dns-field-${list.kind}" value="${esc(value)}"
        placeholder="${esc(list.hint)}" autocomplete="off" spellcheck="false"/>
      <div class="dns-status" id="dns-status-${list.kind}" role="status"></div>
      <button class="btn-primary dns-btn" data-dns-test="${list.kind}">${t("testBtn")}</button>
    </section>`;
  }).join("");
  return `<div class="page"><div class="page-scroll">
    ${pageHead(t("dnsTitle"), t("dnsSub"))}
    ${cards}
    <section class="card dns-card">
      <div class="dns-status" id="dns-status" role="status"></div>
      <button class="btn-ghost dns-btn" data-dns-fetch>${t("realFetchTest")}</button>
    </section>
    <button class="btn-primary dns-save" data-dns-save>${t("save")}</button>
  </div></div>`;
}

async function dnsTest(kind: DnsKind): Promise<void> {
  const status = document.getElementById(`dns-status-${kind}`);
  if (!status) return;
  const entries = dnsListEntries(kind);
  if (entries.length === 0) { toast(t("enterAddressFirst")); return; }
  for (const e of entries) {
    const problem = validateDnsEntryFor(kind, e);
    if (problem) { toast(`${e}: ${problem}`); return; }
  }
  status.textContent = t("testing");
  let results: boolean[] | null = null;
  try {
    const { invoke } = await import("@tauri-apps/api/core");
    results = await invoke<boolean[]>("dns_probe", { entries });
  } catch { results = null; }
  if (!results) { status.textContent = t("notYetImplemented"); return; }
  const parts = entries.map((e, i) => `${e}: ${results?.[i] ? t("dnsOk") : t("dnsUnreachable")}`);
  const ok = results.filter(Boolean).length;
  status.textContent = `${t("dnsAnswered").replace("{ok}", String(ok)).replace("{n}", String(entries.length))} · ${parts.join(" · ")}`;
}

async function dnsRealFetch(): Promise<void> {
  const status = document.getElementById("dns-status");
  if (!status) return;
  status.textContent = t("fetching");
  const targets: [string, string][] = [
    ["Cloudflare 204", "https://cloudflare.com/cdn-cgi/trace"],
    ["Google 204", "https://www.google.com/generate_204"],
    ["example.com", "https://example.com/"],
  ];
  const parts: string[] = [];
  for (const [label, url] of targets) {
    try {
      const res = await fetch(url, { cache: "no-store" });
      const body = await res.text();
      parts.push(`${label} → ${res.ok ? `${body.length} bytes OK` : `HTTP ${res.status}`}`);
    } catch {
      parts.push(`${label} → ${t("dnsUnreachable")}`);
    }
  }
  status.textContent = parts.join(" · ");
}


// ---------- DNS tunnel (phase 5; README-only upstream) ----------

const DNS_TUNNEL_METHODS: { id: string; label: string; ssh: boolean; master: boolean }[] = [
  { id: "stormdns", label: "StormDNS", ssh: false, master: true },
  { id: "masterdns", label: "MasterDNS", ssh: false, master: true },
  { id: "cottendns", label: "CottenDNS", ssh: false, master: true },
  { id: "soar", label: "Soar", ssh: false, master: false },
  { id: "soar_ssh", label: "Soar + SSH", ssh: true, master: false },
  { id: "dnstt", label: "DNSTT", ssh: false, master: false },
  { id: "dnstt_ssh", label: "DNSTT + SSH", ssh: true, master: false },
  { id: "vaydns", label: "VayDNS", ssh: false, master: false },
  { id: "vaydns_ssh", label: "VayDNS + SSH", ssh: true, master: false },
  { id: "noizdns", label: "NoizDNS", ssh: false, master: false },
  { id: "noizdns_ssh", label: "NoizDNS + SSH", ssh: true, master: false },
];

function dnsTunnelHtml(): string {
  const method = DNS_TUNNEL_METHODS.find((m) => m.id === getString("dns_tunnel_method")) ?? DNS_TUNNEL_METHODS[0];
  const methodOptions: Option[] = DNS_TUNNEL_METHODS.map((m) => ({ value: m.id, label: m.label }));
  const transportOptions: Option[] = [
    { value: "udp", label: "UDP" }, { value: "tcp", label: "TCP" },
    { value: "doh", label: "DoH" }, { value: "dot", label: "DoT" },
  ];
  const encryptionOptions: Option[] = [
    { value: "0", label: "None" }, { value: "1", label: "XOR" },
    { value: "2", label: "ChaCha20" }, { value: "3", label: "AES-128-GCM" },
    { value: "4", label: "AES-192-GCM" }, { value: "5", label: "AES-256-GCM" },
  ];
  return `<div class="page"><div class="page-scroll">
    ${pageHead(t("dnsTunnel"), t("dnsTunnelSub"))}
    <div class="card rows-card">
      ${pickerRow("dnstmethod", t("dnsTunnelMethod"), method.label, "dns_tunnel_method", methodOptions, method.id)}
      ${editorRow("dnstdomain", t("dnsTunnelDomain"), "dns_tunnel_domain", { placeholder: t("dnsTunnelDomainHint") })}
      ${editorRow("dnstkey", t("dnsTunnelKey"), "dns_tunnel_key", { placeholder: t("dnsTunnelKeyHint") })}
      ${editorRow("dnstresolvers", t("dnsTunnelResolvers"), "dns_tunnel_resolvers", { multiline: true, placeholder: t("dnsTunnelResolversHint") })}
      ${pickerRow("dnsttransport", t("dnsTunnelTransport"), labelOf(transportOptions, getString("dns_tunnel_transport")), "dns_tunnel_transport", transportOptions, getString("dns_tunnel_transport"))}
      ${method.master ? pickerRow("dnstencryption", t("dnsTunnelEncryption"), labelOf(encryptionOptions, String(getNumber("dns_tunnel_encryption"))), "dns_tunnel_encryption", encryptionOptions, String(getNumber("dns_tunnel_encryption"))) : ""}
    </div>
    <div class="card rows-card">
      ${editorRow("dnstqname", t("dnsTunnelQname"), "dns_tunnel_qname")}
      ${editorRow("dnstrate", t("dnsTunnelRate"), "dns_tunnel_rate")}
      ${editorRow("dnstrecord", t("dnsTunnelRecord"), "dns_tunnel_record", { placeholder: "TXT" })}
    </div>
    ${method.ssh ? `<div class="card rows-card">
      ${editorRow("dnstsshhost", t("dnsTunnelSshHost"), "dns_tunnel_ssh_host", { placeholder: "203.0.113.10" })}
      ${editorRow("dnstsshport", t("dnsTunnelSshPort"), "dns_tunnel_ssh_port")}
      ${editorRow("dnstsshuser", t("dnsTunnelSshUser"), "dns_tunnel_ssh_user")}
    </div>` : ""}
    <p class="page-foot">${t("dnsTunnelNeedServer")}</p>
  </div></div>`;
}

// ---------- MTU ----------

const MTU_METHODS: { key: string; title: string; def: number; fallbackKey?: string }[] = [
  { key: "mtu_masque", title: "MASQUE", def: 1304 },
  { key: "mtu_wireguard", title: "WireGuard", def: 1440 },
  { key: "mtu_wow", title: "WOW", def: 1280 },
  { key: "mtu_psiphon", title: "Psiphon", def: 1500 },
  { key: "mtu_tor", title: "Tor", def: 1500 },
  // Foxy's canonical key is foxy_mtu (Android FoxySettings);
  // mtu_foxy is the legacy MTU-screen key, read as fallback and
  // mirrored on save so the two never disagree.
  { key: "foxy_mtu", title: "Foxy", def: 1400, fallbackKey: "mtu_foxy" },
  { key: "mtu_shard", title: "SHARD", def: 1500 },
  { key: "mtu_lantern", title: "Lantern", def: 1500 },
];
const mtuValue = (m: (typeof MTU_METHODS)[number]): number =>
  getNumber(m.key) || (m.fallbackKey ? getNumber(m.fallbackKey) : 0);

function mtuHtml(): string {
  const auto = getBool("mtu_automatic_scan");
  const rows = MTU_METHODS.map((m) => {
    const v = mtuValue(m);
    const display = v > 0 ? String(v) : `${m.def} (${t("defaultWord").toLowerCase()})`;
    const open = state.openPicker === m.key && !auto;
    return `<div class="row-wrap${auto ? " dimmed" : ""}">
      <button class="row" data-mtu-row="${m.key}" aria-expanded="${open}">
        <span class="row-main"><span class="row-title">${m.title}</span></span>
        <span class="row-value">${esc(display)}</span>
        <span class="row-chevron${open ? " open" : ""}">${icon("chevron")}</span>
      </button>
      ${open ? `<div class="picker-body editor-body">
        <input class="field" id="ed-${m.key}" type="number" min="68" max="1500"
          value="${v > 0 ? v : ""}" placeholder="${m.def}"/>
        <button class="btn-primary" data-mtu-save="${m.key}">${t("save")}</button>
        <button class="btn-ghost" data-mtu-scan="${m.key}">${t("scanMtu")}</button>
      </div>` : ""}
    </div>`;
  }).join("");
  return `<div class="page"><div class="page-scroll">
    ${pageHead("MTU", t("mtuSub"))}
    <div class="card rows-card">
      ${toggleRow("mtu_automatic_scan", t("autoScan"), t("autoScanSub"))}
    </div>
    <div class="card rows-card mtu-rows">${rows}</div>
    <p class="page-foot">${t("mtuFooter")}</p>
  </div></div>`;
}

// ---------- Warp Setting ----------

const WARP_TRANSPORTS = [
  { id: "masque", label: "MASQUE" },
  { id: "wireguard", label: "WireGuard" },
  { id: "wow", label: "WoW" },
] as const;

function warpBox(title: string, right: string, inner: string, dots: string[]): string {
  return `<section class="card warp-box">
    <div class="warp-head">
      <span class="warp-dots">${dots.map((c) => `<i style="background:${c}"></i>`).join("")}</span>
      <span class="warp-title">▸ ${esc(title)}</span>
      <span class="warp-right">${esc(right)}</span>
    </div>${inner}</section>`;
}

function warpHtml(): string {
  const transport = state.warpTransport;
  const modeKey = `warp_exit_mode_${transport}`;
  const customKey = `warp_exit_custom_${transport}`;
  const isCustom = getString(modeKey) === "custom";
  const chain = getString(`warp_exit_chain_mode_${transport}`) || getString("warp_exit_chain_mode");
  const scanner = getString("warp_scanner_mode");
  const vaultMethod = getString("identity_method");
  const strategy = getString("identity_strategy");
  const vaultStatus = state.vault.status;
  const stored: Record<string, boolean> = vaultStatus
    ? {
        masque: vaultStatus.masque,
        mim: vaultStatus.mim,
        wireguard: vaultStatus.wireguard,
        gool: vaultStatus.gool,
      }
    : {};

  const chips = WARP_TRANSPORTS.map((w) =>
    `<button class="warp-chip" data-warp-transport="${w.id}" aria-pressed="${w.id === transport}">${w.label}</button>`).join("");
  const seg = (action: string, value: string, label: string, current: string): string =>
    `<button class="seg-btn" data-seg="${action}:${value}" aria-pressed="${value === current}">${esc(label)}</button>`;

  const exitInner = `
    <p class="warp-desc">${t("exitRouteSub")}</p>
    <div class="seg-row">
      ${seg("exitmode", "freedom", t("direct"), isCustom ? "custom" : "freedom")}
      ${seg("exitmode", "custom", t("exitNode"), isCustom ? "custom" : "freedom")}
    </div>
    ${isCustom ? `<div class="seg-row warp-chain">
      ${seg("chainmode", "v2ray-over-warp", t("v2rayOverWarp"), chain)}
      ${seg("chainmode", "warp-over-v2ray", t("warpOverV2ray"), chain)}
    </div>
    <div class="exit-row">
      <input class="field" id="exit-field" value="${esc(getString(customKey))}"
        placeholder="${esc(t("exitConfigHint"))}" autocomplete="off" spellcheck="false"/>
      <button class="btn-primary" data-exit-save>${t("save")}</button>
    </div>
    <button class="link-btn" data-exit-clear>${t("clearGoDirect")}</button>` : ""}
    <div class="warp-hint">${esc(WARP_TRANSPORTS.find((w) => w.id === transport)?.label ?? "")} · ${isCustom ? t("exitNode") : t("direct")} — ${t("perTransport")}</div>`;

  const scannerInner = `
    <p class="warp-desc">${t("scannerDesc")}</p>
    <div class="seg-row">
      ${seg("scanner", "normal", t("normal"), scanner)}
      ${seg("scanner", "ptech-ipv4", "Ptech-ipv4", scanner)}
      ${seg("scanner", "ptech-ipv6", "Ptech-ipv6", scanner)}
    </div>
    <p class="warp-hint">${t("scannerRevert")}</p>`;

  const vaultProtos = [
    { id: "masque", name: "MASQUE", glyph: "⬢" },
    { id: "mim", name: "MiM", glyph: "⬣" },
    { id: "wireguard", name: "WireGuard", glyph: "⬡" },
    { id: "gool", name: "WoW", glyph: "⬡" },
  ];
  const vaultCards = vaultProtos.map((p) => {
    const has = stored[p.id] === true;
    return `<button class="vault-card${has ? " stored" : ""}" data-vault-method="${p.id}"
      aria-pressed="${vaultMethod === p.id}">
      <span class="vault-glyph">${has ? "✓" : p.glyph}</span>
      <span class="vault-name">${p.name}</span>
      <span class="vault-sub">${has ? t("keyReceived") : t("getKey")}</span>
    </button>`;
  }).join("");
  const vaultBusy = state.vault.busy;
  const vaultMessage = vaultBusy
    ? t("provisioning")
    : state.vault.message || (!state.vault.checked ? t("vaultChecking") : "");
  const vaultInner = `
    <p class="warp-desc">${t("vaultSub")}</p>
    <div class="vault-grid">${vaultCards}</div>
    <div class="seg-row">
      ${seg("strategy", "relay", t("relay"), strategy)}
      ${seg("strategy", "ech", t("quantumEch"), strategy)}
      ${seg("strategy", "shard", "SHARD", strategy)}
      ${seg("strategy", "plain", t("nativeLink"), strategy)}
    </div>
    <button class="btn-primary vault-start" data-vault-start ${vaultBusy ? "disabled" : ""}>${vaultBusy ? t("provisioning") : t("startGetIdentity")}</button>
    <div class="dns-status" id="vault-status" role="status">${esc(vaultMessage)}</div>
    <input class="field" id="vault-passphrase" type="password" value="${esc(state.vault.passphrase)}"
      placeholder="${esc(t("identityPassphrase"))}" autocomplete="off" spellcheck="false"/>
    <textarea class="field" id="vault-bundle" rows="4" placeholder="${esc(t("identityBundleHint"))}"
      autocomplete="off" spellcheck="false">${esc(state.vault.bundle)}</textarea>
    <div class="seg-row">
      <button class="seg-btn" data-vault-export ${vaultBusy ? "disabled" : ""}>${t("exportIdentity")}</button>
      <button class="seg-btn" data-vault-import ${vaultBusy ? "disabled" : ""}>${t("importIdentity")}</button>
    </div>`;

  return `<div class="page"><div class="page-scroll">
    ${pageHead(t("warpSetting"))}
    <div class="warp-rail">${chips}</div>
    ${warpBox(t("exitRoute"), t("directExitNode"), exitInner, ["#FF5F56", "#FFBD2E", "#27C93F"])}
    ${warpBox(t("endpointScanner"), "", scannerInner, ["#FFBD2E", "#27C93F", "#FF5F56"])}
    ${warpBox(t("identityVault"), "Relay  ·  ECH  ·  SHARD", vaultInner, ["#27C93F", "#FF5F56", "#FFBD2E"])}
  </div></div>`;
}

// ---------- Foxy ----------

function foxyHtml(): string {
  const splitOptions: Option[] = [
    { value: "OFF", label: t("disabled") },
    { value: "FIRST_BYTE", label: t("firstByte") },
    { value: "SNI", label: t("beforeSni") },
  ];
  const streams = getNumber("foxy_multiplex_streams") || 32;
  const fs = state.foxy.status;
  const signedIn = fs?.signedIn === true;
  const pending = fs?.pending === true;
  const chip = state.foxy.loading && !fs ? t("checkingIp")
    : signedIn ? t("accountSignedIn")
    : pending ? t("accountPending")
    : t("accountNotSignedIn");
  const quota = !signedIn ? t("showsAfterSignIn")
    : state.foxy.loading ? t("checkingIp")
    : fs?.quotaRemainingGib != null
      ? t("quotaRemaining").replace("{gib}", fs.quotaRemainingGib.toFixed(1))
        + (fs.quotaResetUnix
          ? ` · ${t("quotaResets").replace("{date}", new Date(fs.quotaResetUnix * 1000).toLocaleDateString(getLang()))}`
          : "")
      : fs?.quotaRemainingBytes == null && !fs?.message ? t("quotaUnlimited")
      : (fs?.message ?? "—");
  // Country picker: live server list with measured ping when the
  // service answered, bundled list otherwise. A pinned country
  // missing from the live list stays selectable (honest error at
  // connect, not a silently changed setting).
  const foxyCountries: Option[] = fs?.countries.length
    ? [
        { value: "auto", label: t("automatic"), desc: t("autoRecommended") },
        ...fs.countries.map((c) => ({
          value: c.code,
          label: `${flagEmoji(c.code)} ${c.name}${c.pingMs != null ? ` · ${c.pingMs} ms` : ""}`,
        })),
      ]
    : COUNTRY();
  const pinned = getString("foxy_selected_country");
  if (pinned && pinned !== "auto" && !foxyCountries.some((o) => o.value === pinned)) {
    foxyCountries.push({ value: pinned, label: `${flagEmoji(pinned)} ${pinned.toUpperCase()}` });
  }
  const bestPing = fs?.countries.find((c) => c.pingMs != null);
  const infoRow = (title: string, value: string, action?: string): string =>
    `<button class="row" ${action ? `data-action="${action}"` : "disabled"}>
      <span class="row-main"><span class="row-title">${esc(title)}</span></span>
      <span class="row-value">${esc(value)}</span>
      ${action ? `<span class="row-chevron">${icon("chevron")}</span>` : ""}
    </button>`;
  return `<div class="page"><div class="page-scroll">
    ${pageHead(`🦊  ${t("foxySetting")}`)}
    <section class="card foxy-card">
      <div class="traffic-head">🦊 ${t("foxyAccount")}</div>
      <span class="foxy-chip">${esc(chip)}</span>
      <p class="dns-desc">${signedIn ? t("foxySignedInSub") : t("foxySignedOutSub")}</p>
      ${state.foxy.error ? `<p class="warp-hint">${esc(state.foxy.error)}</p>` : ""}
      ${fs?.message && signedIn ? `<p class="warp-hint">${esc(fs.message)}</p>` : ""}
      ${signedIn || pending ? "" : `<button class="btn-primary dns-btn" data-action="foxysignin">${t("signInFirefox")}</button>`}
      ${signedIn || pending ? `<button class="btn-ghost dns-btn" data-action="foxysignout">${t("signOut")}</button>` : ""}
      <button class="btn-ghost dns-btn" data-action="foxyrefresh">${t("refreshStatus")}</button>
      <p class="warp-hint">⚠ ${esc(t("riskFoxy"))}</p>
      <p class="warp-hint">${t("foxyFastlyLine")}</p>
    </section>
    <section class="card foxy-card">
      <div class="traffic-head">⚡ ${t("connectionWord")}</div>
      ${pickerRow("foxycountry", t("foxyCountry"), labelOf(foxyCountries, pinned), "foxy_selected_country", foxyCountries, pinned)}
      <p class="warp-hint">${t("foxyFallback")}${bestPing ? ` · ${esc(bestPing.name)} ${bestPing.pingMs} ms` : ""}</p>
      ${infoRow(t("statusWord"), protocol() === "foxy" && isActive() ? statusText() : t("disconnected"))}
      ${infoRow(t("monthlyQuota"), quota)}
    </section>
    <section class="card foxy-card">
      <div class="traffic-head">${t("antiCensorship")}</div>
      ${pickerRow("foxysplit", t("tlsFragmentation"), labelOf(splitOptions, getString("foxy_tls_split_mode")), "foxy_tls_split_mode", splitOptions, getString("foxy_tls_split_mode"))}
      <div class="row">
        <span class="row-main"><span class="row-title">${t("multiplex")}</span></span>
        <span class="row-value" id="mux-value">${streams} ${t("streams")}</span>
      </div>
      <input class="mux-range" id="mux-range" type="range" min="1" max="64" value="${streams}"
        aria-label="${t("multiplex")}"/>
      ${toggleRow("foxy_upstream_proxy_enabled", t("upstreamProxy"), t("upstreamProxySub"))}
      <p class="warp-hint">${t("foxyControlsNote")}</p>
    </section>
  </div></div>`;
}

// ---------- Split tunneling ----------

function splitApps(): string[] {
  try {
    const parsed = JSON.parse(getString("split_apps")) as unknown;
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
  } catch { return []; }
}

function splitSummary(): string {
  const mode = getString("split_mode");
  if (mode === "include") return `${t("splitInclude")} · ${splitApps().length}`;
  if (mode === "exclude") return `${t("splitExclude")} · ${splitApps().length}`;
  return t("splitAll");
}

function splitHtml(): string {
  const mode = getString("split_mode");
  const opt = (value: string, label: string): string =>
    optionCard("split_mode", { value, label }, mode);
  return `<div class="page"><div class="page-scroll">
    <header class="page-head">
      <button class="icon-btn" data-back aria-label="${t("back")}">${icon("back")}</button>
      <div class="page-titles"><h1>${t("splitTunneling")}</h1><p>${t("splitSub")}</p></div>
      <button class="btn-primary split-done" data-back>${t("done")}</button>
    </header>
    <h2 class="group-label">${t("modeLabel")}</h2>
    <div class="option-list">
      ${opt("all", t("splitAll"))}
      ${opt("include", t("splitInclude"))}
      ${opt("exclude", t("splitExclude"))}
    </div>
    ${mode !== "all" ? `<div class="card rows-card">${navRow("nav:splitapps", t("apps"), splitSummary())}</div>` : ""}
  </div></div>`;
}

interface InstalledApp { name: string; path: string; }

function splitAppsHtml(): string {
  const mode = getString("split_mode");
  const selected = splitApps();
  const query = state.splitQuery.toLowerCase();
  const known = new Map<string, InstalledApp>();
  for (const a of state.installedApps) known.set(a.path, a);
  for (const p of selected) if (!known.has(p)) known.set(p, { name: p.split(/[\\/]/).pop() ?? p, path: p });
  const list = [...known.values()]
    .filter((a) => !query || a.name.toLowerCase().includes(query) || a.path.toLowerCase().includes(query))
    .sort((a, b) => Number(selected.includes(b.path)) - Number(selected.includes(a.path)) || a.name.localeCompare(b.name));
  const rows = list.map((a) => {
    const sel = selected.includes(a.path);
    return `<button class="row app-row" data-split-app="${esc(a.path)}" aria-pressed="${sel}">
      <span class="app-icon" aria-hidden="true">${esc((a.name[0] ?? "?").toUpperCase())}</span>
      <span class="row-main"><span class="row-title">${esc(a.name)}</span>
      <span class="row-sub app-path">${esc(a.path)}${sel && state.installedApps.length > 0 && !state.installedApps.some((x) => x.path === a.path) ? ` · ${t("staleApp")}` : ""}</span></span>
      ${sel ? `<span class="option-marker">${t("selected").toUpperCase()}</span>` : ""}
    </button>`;
  }).join("");
  return `<div class="page"><div class="page-scroll">
    <header class="page-head">
      <button class="icon-btn" data-back aria-label="${t("back")}">${icon("back")}</button>
      <div class="page-titles"><h1>${t("apps")}</h1>
      <p>${mode === "include" ? t("selectInclude") : t("selectExclude")} · ${t("selectedCount").replace("{n}", String(selected.length))}</p></div>
      <button class="btn-primary split-done" data-back>${t("done")}</button>
    </header>
    <input class="field split-search" id="split-search" value="${esc(state.splitQuery)}"
      placeholder="${esc(t("searchApps"))}" autocomplete="off"/>
    <div class="split-tools">
      <button class="btn-ghost" data-split-browse>${t("browseExe")}</button>
      ${selected.length ? `<button class="btn-ghost" data-split-clear>${t("clearSelected")}</button>` : ""}
    </div>
    <div class="exit-row">
      <input class="field" id="split-path" placeholder="${esc(t("pathHint"))}" autocomplete="off" spellcheck="false"/>
      <button class="btn-primary" data-split-addpath>${t("addPath")}</button>
    </div>
    <div class="card rows-card app-list">
      ${state.appsLoading ? `<div class="logs-empty">${t("scanningApps")}</div>`
        : rows || `<div class="logs-empty">${t("noAppsFound")}</div>`}
    </div>
  </div></div>`;
}

async function loadInstalledApps(): Promise<void> {
  if (state.installedApps.length > 0 || state.appsLoading) return;
  state.appsLoading = true;
  try {
    const { invoke } = await import("@tauri-apps/api/core");
    state.installedApps = await invoke<InstalledApp[]>("list_installed_apps");
  } catch {
    state.installedApps = [];
  }
  state.appsLoading = false;
  if (screen() === "splitapps") render();
}

async function browseExe(): Promise<void> {
  try {
    const { open } = await import("@tauri-apps/plugin-dialog");
    const picked = await open({
      multiple: true,
      filters: [{ name: "Programs", extensions: ["exe"] }],
    });
    const paths = Array.isArray(picked) ? picked : picked ? [picked] : [];
    if (paths.length > 0) {
      const next = [...new Set([...splitApps(), ...paths])];
      setSetting("split_apps", JSON.stringify(next));
      render();
    }
  } catch {
    toast(t("notYetImplemented"));
  }
}

// ---------- Donate ----------

// No donation addresses are shown. The upstream author's addresses
// were removed by product decision (2026-12-12); support options for
// this project will be added later if at all.
function donateHtml(): string {
  return `<div class="page"><div class="page-scroll">
    ${pageHead(t("donate"), t("donateSub"))}
    <section class="card donate-card">
      <div class="traffic-head">${esc(t("donateLater"))}</div>
    </section>
  </div></div>`;
}

// ---------- Update check ----------

function isNewer(remote: string, current: string): boolean {
  const parts = (v: string): number[] => v.replace(/^v/, "").split(".").map((n) => parseInt(n, 10) || 0);
  const a = parts(remote);
  const b = parts(current);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) > (b[i] ?? 0);
  }
  return false;
}

async function openExternal(url: string): Promise<void> {
  if (isTauri()) {
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      await invoke("open_external_url", { url });
      return;
    } catch { /* fallback below */ }
  }
  window.open(url, "_blank");
}

async function checkForUpdates(): Promise<void> {
  toast(t("checkingUpdates"));
  try {
    let remote = "";
    let releaseUrl = `${GITHUB_URL}/releases`;
    if (isTauri()) {
      const { invoke } = await import("@tauri-apps/api/core");
      const info = await invoke<{ latestVersion: string; releaseUrl: string; updateAvailable: boolean }>("check_for_updates");
      remote = info.latestVersion ?? "";
      releaseUrl = info.releaseUrl || releaseUrl;
    } else {
      const res = await fetch(`https://api.github.com/repos/meiyou313/Minab-Fum-VPN/releases/latest`, {
        headers: { Accept: "application/vnd.github+json" },
      });
      if (res.status === 404) { toast(t("noUpdateAvailable")); return; }
      if (!res.ok) throw new Error(String(res.status));
      const data = (await res.json()) as { tag_name?: string; html_url?: string };
      remote = data.tag_name ?? "";
      releaseUrl = data.html_url ?? releaseUrl;
    }
    if (!remote || !isNewer(remote, APP_VERSION)) {
      state.dialog = { title: t("upToDate"), body: `${t("appName")} ${APP_VERSION}`, confirm: t("done"), action: "dismiss" };
    } else {
      state.dialog = {
        title: t("updateAvailable"),
        body: `${t("updateBody").replace("{new}", remote.replace(/^v/, "")).replace("{current}", APP_VERSION)}\n\n${t("updateBrowserNote")}`,
        confirm: t("updateBtn"),
        action: "openupdate",
        url: releaseUrl,
      };
    }
    render();
  } catch {
    toast(t("updateCheckFailed"));
  }
}


// ---------- render + event wiring ----------


function splashHtml(): string {
  if (!state.splash) return "";
  return `<div class="splash" id="splash" aria-hidden="true">
    <div class="splash-logo">${icon("shield")}<div class="splash-name">${t("appName")}</div></div>
  </div>`;
}

function langPickerHtml(): string {
  if (!state.langPicker) return "";
  const rows = LANGS.map((l) =>
    `<button class="lang-row" data-lang-pick="${l.code}" aria-pressed="${getLang() === l.code}">
      <span>${esc(l.label)}</span>
      ${getLang() === l.code ? `<span class="option-marker">${t("selected").toUpperCase()}</span>` : ""}
    </button>`).join("");
  return `<div class="dialog-backdrop lang-backdrop">
    <div class="card lang-sheet" role="dialog" aria-modal="true" aria-label="${t("language")}">
      <h2>${t("language")}</h2>
      <p>${t("chooseLanguageSub")}</p>
      ${rows}
    </div>
  </div>`;
}

function bindScreens(): void {
  document.querySelectorAll<HTMLElement>("[data-lang-pick]").forEach((el) =>
    el.addEventListener("click", () => {
      const code = el.dataset.langPick as Lang;
      setSetting("app_language", code);
      setSetting("language_chosen", true);
      setLang(code);
      logEvent(`First-run language chosen: ${code}`);
      state.langPicker = false;
      render();
    }));
  document.querySelectorAll<HTMLElement>("[data-dns-test]").forEach((el) =>
    el.addEventListener("click", () => void dnsTest(el.dataset.dnsTest as DnsKind)));
  document.querySelector<HTMLElement>("[data-dns-fetch]")?.addEventListener("click", () => void dnsRealFetch());
  document.querySelector<HTMLElement>("[data-dns-save]")?.addEventListener("click", () => {
    // Merge the three lists back into the single stored list;
    // each entry must belong to the list it was typed into.
    const entries: string[] = [];
    for (const list of DNS_LISTS) {
      for (const e of dnsListEntries(list.kind)) {
        const problem = validateDnsEntryFor(list.kind, e);
        if (problem) { toast(`${e}: ${problem}`); return; }
        if (!entries.includes(e)) entries.push(e);
      }
    }
    setSetting("dns_servers", entries.join(", "));
    logEvent(entries.length ? `Custom DNS saved: ${entries.join(", ")}` : "Custom DNS cleared (automatic)");
    toast(t("dnsSaved"));
    back();
  });
  document.querySelectorAll<HTMLElement>("[data-mtu-row]").forEach((el) =>
    el.addEventListener("click", () => {
      if (getBool("mtu_automatic_scan")) { toast(t("autoScanLocked")); return; }
      const id = el.dataset.mtuRow ?? "";
      state.openPicker = state.openPicker === id ? null : id;
      rerenderKeepScroll();
    }));
  document.querySelectorAll<HTMLElement>("[data-mtu-save]").forEach((el) =>
    el.addEventListener("click", () => {
      const key = el.dataset.mtuSave ?? "";
      const method = MTU_METHODS.find((m) => m.key === key);
      const field = document.getElementById(`ed-${key}`) as HTMLInputElement | null;
      if (!method || !field) return;
      const raw = field.value.trim();
      if (raw === "") {
        setSetting(key, 0);
        if (method.fallbackKey) setSetting(method.fallbackKey, 0);
        toast(t("mtuReset").replace("{method}", method.title).replace("{value}", String(method.def)));
      } else {
        const v = Number(raw);
        if (!Number.isInteger(v) || v < 68 || v > 1500) { toast(t("mtuInvalid")); return; }
        setSetting(key, v);
        if (method.fallbackKey) setSetting(method.fallbackKey, v);
        toast(t("mtuSet").replace("{method}", method.title).replace("{value}", String(v)));
      }
      state.openPicker = null;
      rerenderKeepScroll();
    }));
  document.querySelectorAll<HTMLElement>("[data-mtu-scan]").forEach((el) =>
    el.addEventListener("click", async () => {
      const key = el.dataset.mtuScan ?? "";
      const method = MTU_METHODS.find((m) => m.key === key);
      if (!method) return;
      toast(t("autoScan"));
      try {
        const { invoke } = await import("@tauri-apps/api/core");
        const best = await invoke<number>("mtu_scan");
        setSetting(key, best);
        if (method.fallbackKey) setSetting(method.fallbackKey, best);
        toast(t("mtuSet").replace("{method}", method.title).replace("{value}", String(best)));
        state.openPicker = null;
        rerenderKeepScroll();
      } catch (e) {
        toast(String(e));
      }
    }));
  document.querySelectorAll<HTMLElement>("[data-warp-transport]").forEach((el) =>
    el.addEventListener("click", () => {
      state.warpTransport = el.dataset.warpTransport as typeof state.warpTransport;
      setSetting("identity_method", state.warpTransport);
      rerenderKeepScroll();
    }));
  document.querySelectorAll<HTMLElement>("[data-seg]").forEach((el) =>
    el.addEventListener("click", () => {
      const raw = el.dataset.seg ?? "";
      const sep = raw.indexOf(":");
      const group = raw.slice(0, sep);
      const value = raw.slice(sep + 1);
      if (group === "exitmode") setSetting(`warp_exit_mode_${state.warpTransport}`, value);
      else if (group === "chainmode") setSetting(`warp_exit_chain_mode_${state.warpTransport}`, value);
      else if (group === "scanner") { setSetting("warp_scanner_mode", value); toast(`Scanner: ${value === "normal" ? t("normal") : value}`); }
      else if (group === "strategy") setSetting("identity_strategy", value);
      rerenderKeepScroll();
    }));
  document.querySelector<HTMLElement>("[data-exit-save]")?.addEventListener("click", () => {
    const field = document.getElementById("exit-field") as HTMLInputElement | null;
    const raw = field?.value.trim() ?? "";
    if (!raw) { toast(t("pasteConfigFirst")); return; }
    if (!/^(vless|vmess|trojan|ss|socks5?|hysteria2|hy2):\/\//i.test(raw)) { toast(t("invalidConfig")); return; }
    setSetting(`warp_exit_custom_${state.warpTransport}`, raw);
    setSetting(`warp_exit_mode_${state.warpTransport}`, "custom");
    toast(t("warpExitSaved"));
    rerenderKeepScroll();
  });
  document.querySelector<HTMLElement>("[data-exit-clear]")?.addEventListener("click", () => {
    setSetting(`warp_exit_custom_${state.warpTransport}`, "");
    setSetting(`warp_exit_mode_${state.warpTransport}`, "freedom");
    rerenderKeepScroll();
  });
  document.querySelectorAll<HTMLElement>("[data-vault-method]").forEach((el) =>
    el.addEventListener("click", () => {
      setSetting("identity_method", el.dataset.vaultMethod ?? "masque");
      rerenderKeepScroll();
    }));
  document.querySelector<HTMLElement>("[data-vault-start]")?.addEventListener("click", () => {
    void vaultProvision();
  });
  document.querySelector<HTMLElement>("[data-vault-export]")?.addEventListener("click", () => {
    void vaultExport();
  });
  document.querySelector<HTMLElement>("[data-vault-import]")?.addEventListener("click", () => {
    void vaultImport();
  });
  const vaultPassphrase = document.getElementById("vault-passphrase") as HTMLInputElement | null;
  vaultPassphrase?.addEventListener("input", () => {
    state.vault.passphrase = vaultPassphrase.value;
  });
  const vaultBundle = document.getElementById("vault-bundle") as HTMLTextAreaElement | null;
  vaultBundle?.addEventListener("input", () => {
    state.vault.bundle = vaultBundle.value;
  });
  if (screen() === "warp" && !state.vault.checked && !state.vault.busy) {
    void refreshVaultStatus();
  }
  const mux = document.getElementById("mux-range") as HTMLInputElement | null;
  mux?.addEventListener("input", () => {
    const label = document.getElementById("mux-value");
    if (label) label.textContent = `${mux.value} ${t("streams")}`;
  });
  mux?.addEventListener("change", () => {
    setSetting("foxy_multiplex_streams", Number(mux.value));
  });
  document.querySelectorAll<HTMLElement>("[data-split-app]").forEach((el) =>
    el.addEventListener("click", () => {
      const path = el.dataset.splitApp ?? "";
      const current = splitApps();
      const next = current.includes(path) ? current.filter((p) => p !== path) : [...current, path];
      setSetting("split_apps", JSON.stringify(next));
      rerenderKeepScroll();
    }));
  const search = document.getElementById("split-search") as HTMLInputElement | null;
  search?.addEventListener("input", () => {
    state.splitQuery = search.value;
    const pos = search.selectionStart;
    render();
    const again = document.getElementById("split-search") as HTMLInputElement | null;
    again?.focus();
    if (pos !== null) again?.setSelectionRange(pos, pos);
  });
  document.querySelector<HTMLElement>("[data-split-browse]")?.addEventListener("click", () => void browseExe());
  document.querySelector<HTMLElement>("[data-split-clear]")?.addEventListener("click", () => {
    setSetting("split_apps", "[]");
    render();
  });
  document.querySelector<HTMLElement>("[data-split-addpath]")?.addEventListener("click", () => {
    const field = document.getElementById("split-path") as HTMLInputElement | null;
    const raw = field?.value.trim() ?? "";
    if (!raw) return;
    if (!/\.exe$/i.test(raw)) { toast(t("invalidExePath")); return; }
    setSetting("split_apps", JSON.stringify(splitApps().some((p) => p.toLowerCase() === raw.toLowerCase()) ? splitApps() : [...splitApps(), raw]));
    render();
  });
}


// ---------- Identity Vault actions ----------

function syncIdentityStored(status: IdentityStatus): void {
  setSetting("identity_stored", {
    masque: status.masque,
    mim: status.mim,
    wireguard: status.wireguard,
    gool: status.gool,
  });
}

async function refreshVaultStatus(): Promise<void> {
  state.vault.checked = true;
  try {
    const status = await fetchIdentityStatus();
    state.vault.status = status;
    state.vault.message = status.message ?? "";
    syncIdentityStored(status);
  } catch {
    state.vault.status = null;
    state.vault.message = t("vaultServiceUnavailable");
  }
  if (screen() === "warp") rerenderKeepScroll();
}

async function vaultProvision(): Promise<void> {
  if (state.vault.busy) return;
  state.vault.busy = true;
  state.vault.message = "";
  rerenderKeepScroll();
  try {
    const status = await provisionIdentity(
      getString("identity_method"),
      getString("identity_strategy"),
    );
    state.vault.status = status;
    state.vault.checked = true;
    state.vault.message = status.message ?? "";
    syncIdentityStored(status);
    logEvent(`Identity provisioning finished: ${status.message ?? "stored"}`);
    toast(status.message ?? t("done"));
  } catch (error) {
    state.vault.message = error instanceof Error ? error.message : String(error);
    logEvent(`Identity provisioning failed: ${state.vault.message}`, "error");
    toast(state.vault.message);
  } finally {
    state.vault.busy = false;
    if (screen() === "warp") rerenderKeepScroll();
  }
}

async function vaultExport(): Promise<void> {
  if (state.vault.busy) return;
  if (!state.vault.passphrase) { toast(t("passphraseRequired")); return; }
  state.vault.busy = true;
  rerenderKeepScroll();
  try {
    const bundle = await exportIdentity(state.vault.passphrase);
    state.vault.bundle = bundle;
    const copied = await copyText(bundle);
    state.vault.message = t("identityExported");
    toast(copied ? t("identityExported") : t("done"));
  } catch (error) {
    state.vault.message = error instanceof Error ? error.message : String(error);
    toast(state.vault.message);
  } finally {
    state.vault.busy = false;
    if (screen() === "warp") rerenderKeepScroll();
  }
}

async function vaultImport(): Promise<void> {
  if (state.vault.busy) return;
  if (!state.vault.passphrase) { toast(t("passphraseRequired")); return; }
  if (!state.vault.bundle.trim()) { toast(t("bundleRequired")); return; }
  state.vault.busy = true;
  rerenderKeepScroll();
  try {
    const status = await importIdentity(state.vault.bundle, state.vault.passphrase);
    state.vault.status = status;
    state.vault.checked = true;
    state.vault.message = status.message ?? t("identityImported");
    syncIdentityStored(status);
    toast(t("identityImported"));
  } catch (error) {
    state.vault.message = error instanceof Error ? error.message : String(error);
    toast(state.vault.message);
  } finally {
    state.vault.busy = false;
    if (screen() === "warp") rerenderKeepScroll();
  }
}

function dialogHtml(): string {
  const d = state.dialog;
  if (!d) return "";
  return `<div class="dialog-backdrop">
    <div class="card dialog" role="dialog" aria-modal="true" aria-label="${esc(d.title)}">
      <h2>${esc(d.title)}</h2>
      ${d.body ? `<p>${esc(d.body)}</p>` : ""}
      ${d.textarea !== undefined ? `<textarea class="field" id="dialog-text" rows="6" placeholder="${esc(d.textarea)}">${esc(d.initial ?? "")}</textarea>` : ""}
      ${d.action === "restore" ? `<input class="field" id="dialog-file" type="file" accept=".json,application/json"/>` : ""}
      ${d.action === "shardimport" ? `<input class="field" id="dialog-file" type="file" accept=".txt,.json,text/plain"/>` : ""}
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
    : current === "traffic" ? trafficHtml()
    : current === "dns" ? dnsHtml()
    : current === "mtu" ? mtuHtml()
    : current === "warp" ? warpHtml()
    : current === "foxy" ? foxyHtml()
    : current === "split" ? splitHtml()
    : current === "splitapps" ? splitAppsHtml()
    : current === "donate" ? donateHtml()
    : current === "dnstunnel" ? dnsTunnelHtml()
    : current === "logs" ? logsHtml()
    : homeHtml();
  app.innerHTML = `<div class="screen${state.anim === "enter" ? " page-enter" : ""}">${body}</div>${dialogHtml()}${langPickerHtml()}`;
  state.anim = "";
  const scroller = app.querySelector<HTMLElement>(".page-scroll");
  if (scroller && state.scroll[current]) scroller.scrollTop = state.scroll[current];
  bindCommon();
  bindScreens();
  if (current === "home") bindHome();
  if (current === "logs") startLogsTimer();
  if (current === "splitapps") void loadInstalledApps();
  if (state.dialog) document.querySelector<HTMLElement>(".dialog [data-dialog-confirm]")?.focus();
  else if (state.langPicker) document.querySelector<HTMLElement>(".lang-sheet .lang-row")?.focus();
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
  } else if (["dns_tunnel_qname", "dns_tunnel_rate", "dns_tunnel_ssh_port"].includes(key)) {
    const n = Number(raw || "0");
    if (!Number.isInteger(n) || n < 0 || n > 65535) { toast(t("invalidPort")); return; }
    setSetting(key, n);
  } else if (key === "psiphon_cdn_edge_ips") {
    const bad = raw.split(/[,\s]+/).filter(Boolean).some((e) => !/^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(e));
    if (bad) { toast(t("invalidIpv4")); return; }
    setSetting(key, raw);
  } else if (key === "psiphon_cdn_sni_hostnames") {
    const bad = raw.split(/[,\s]+/).filter(Boolean).some((e) => !/^[a-z0-9.*-]+\.[a-z]{2,}$/i.test(e));
    if (bad) { toast(t("invalidDomain")); return; }
    setSetting(key, raw);
  } else if (key === "tor_manual_bridges") {
    const bad = raw.split(/\n+/).map((l) => l.trim()).filter(Boolean)
      .some((l) => !/^(obfs4|meek_lite|webtunnel|snowflake)\s+\S+/.test(l) && !/^(\[[0-9a-fA-F:]+\]|[0-9a-zA-Z.-]+):\d{1,5}(\s|$)/.test(l));
    if (bad) { toast(t("invalidBridge")); return; }
    setSetting(key, raw);
  } else if (key === "dns_tunnel_domain") {
    if (raw && !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(raw)) { toast(t("invalidDomain")); return; }
    setSetting(key, raw);
  } else if (key === "dns_tunnel_record") {
    if (raw && !/^(TXT|NULL|CNAME|A|AAAA|MX|SRV)$/i.test(raw)) { toast(t("invalidValue")); return; }
    setSetting(key, raw.toUpperCase());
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
    if (isActive()) { toast(t("disconnectFirst")); return; }
    setSetting("default_protocol", toCoreProtocol(value as ProtocolId));
    logEvent(`Connection mode set to ${value}`);
    toast(t("protocolSaved"));
    back();
    return;
  }
  if (group === "active_profile") {
    if (isActive() && Number(value) !== activeProfile()) { toast(t("disconnectFirst")); state.openPicker = null; rerenderKeepScroll(); return; }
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
  } else if (group === "split_mode") {
    setSetting("split_mode", value);
    state.openPicker = null;
    if (value === "all") { render(); } else { nav("splitapps"); }
    return;
  } else if (group === "dns_tunnel_encryption") {
    setSetting(group, Number(value));
  } else if (group === "wireguard_verification") {
    setSetting("wireguard_data_check", value === "strict");
  } else {
    setSetting(group, value);
  }
  state.openPicker = null;
  rerenderKeepScroll();
}

function downloadText(filename: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: "application/octet-stream" }));
  const a = document.createElement("a");
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 4000);
}

async function fetchShardNodes(): Promise<[string, number][]> {
  const { invoke } = await import("@tauri-apps/api/core");
  state.shardNodes = await invoke<[string, number][]>("shard_delay_test");
  return state.shardNodes;
}

async function handleAction(action: string): Promise<void> {
  if (action.startsWith("nav:")) { nav(action.slice(4) as Screen); return; }
  switch (action) {
    case "foxysignin": {
      try {
        const { invoke } = await import("@tauri-apps/api/core");
        const reply = await invoke<string>("foxy_sign_in");
        toast(reply && reply !== "already-open" ? reply : t("foxySignInOpened"));
        state.foxy.checkedAt = 0; // pollStatus re-checks while on this screen
      } catch (e) { toast(String(e)); }
      return;
    }
    case "foxysignout": {
      try {
        const { invoke } = await import("@tauri-apps/api/core");
        const reply = await invoke<string>("foxy_sign_out");
        toast(reply || t("foxySignedOut"));
      } catch (e) { toast(String(e)); }
      void fetchFoxyStatus();
      return;
    }
    case "foxyrefresh": void fetchFoxyStatus(); return;
    case "shardimport":
      state.dialog = {
        title: t("importNodes"), body: shardSourceLabel(),
        confirm: t("importNodes"), action: "shardimport",
        textarea: t("importNodesHint"),
      };
      render();
      return;
    case "shardsub":
      state.dialog = {
        title: t("subscriptionUrl"), body: "",
        confirm: t("save"), action: "shardsub",
        textarea: t("subscriptionHint"),
        initial: state.shardUser.status?.subscriptionUrl ?? "",
      };
      render();
      return;
    case "shardclearimport":
      state.dialog = {
        title: t("clearImport"), body: t("clearImportConfirm"),
        confirm: t("clearImport"), action: "shardclearimport",
      };
      render();
      return;
    case "shardupdate": {
      try {
        const { invoke } = await import("@tauri-apps/api/core");
        state.shardUser.status = await invoke("shard_update_nodes");
        toast(t("nodesUpdated").replace("{n}", String(state.shardUser.status?.nodeCount ?? 0)));
      } catch (e) { toast(String(e)); }
      render();
      return;
    }
    case "checkupdates": void checkForUpdates(); return;
    case "nodelist": {
      try {
        const rows = state.shardNodes.length ? state.shardNodes : await fetchShardNodes();
        state.dialog = {
          title: t("nodeList"),
          body: rows.length
            ? rows.slice(0, 40).map((r) => `${r[0]} · ${r[1] >= 0 ? `${r[1]} ms` : "—"}`).join("\n")
            : t("noNodesYet"),
          confirm: t("done"), action: "dismiss",
        };
      } catch (e) {
        state.dialog = { title: t("nodeList"), body: String(e), confirm: t("done"), action: "dismiss" };
      }
      render();
      return;
    }
    case "servicecheck": {
      try {
        const { invoke } = await import("@tauri-apps/api/core");
        state.serviceMsg = await invoke<string>("service_version");
      } catch (e) { state.serviceMsg = String(e); }
      await pollStatus();
      render();
      return;
    }
    case "installservice": {
      try {
        const { invoke } = await import("@tauri-apps/api/core");
        toast(await invoke<string>("install_service_elevated"));
      } catch (e) { toast(String(e)); }
      await pollStatus();
      render();
      return;
    }
    case "removeservice":
      state.dialog = { title: t("removeService"), body: t("removeServiceConfirm"), confirm: t("removeService"), action: "removeservice" };
      render();
      return;
    case "sharddelay": {
      state.shardDelay = t("connecting");
      render();
      try {
        const rows = await fetchShardNodes();
        const best = rows.find((r) => r[1] >= 0);
        state.shardDelay = best
          ? `${best[0]} · ${best[1]} ms (${rows.filter((r) => r[1] >= 0).length}/${rows.length})`
          : t("autoScanNone");
      } catch (e) {
        state.shardDelay = String(e);
      }
      render();
      return;
    }
    case "telegram": toast(t("telegramNotSet")); return;
    case "github": void openExternal(GITHUB_URL); return;
    case "backup": {
      // exportSettings strips secrets + transient keys.
      const json = JSON.stringify({ format: "minab-fum-vpn-settings", version: 1, settings: exportSettings() }, null, 2);
      downloadText("minab-fum-vpn-settings-backup.json", json);
      const ok = await copyText(json);
      toast(ok ? t("backupCopied") : t("backupDownloaded"));
      return;
    }
    case "restore":
      if (isActive()) { toast(t("disconnectFirst")); return; }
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
      } catch (e) {
        toast(String(e));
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
      const obj = parsed as Record<string, unknown>;
      const wrapped = "format" in obj || "settings" in obj;
      if (wrapped && (obj.format !== "minab-fum-vpn-settings" || obj.version !== 1)) {
        throw new Error("format/version");
      }
      const clean = validateBackupSettings(wrapped ? obj.settings : obj);
      if (!clean) throw new Error("invalid backup");
      await replaceSettings(clean);
      if (wrapped) toast(t("backupVersion").replace("{v}", String(obj.version ?? 1)));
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
  if (d.action === "shardimport" || d.action === "shardsub") {
    const text = ((document.getElementById("dialog-text") as HTMLTextAreaElement | null)?.value ?? "").trim();
    state.dialog = null;
    render();
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      state.shardUser.status = d.action === "shardimport"
        ? await invoke("shard_import_nodes", { text })
        : await invoke("shard_set_subscription", { url: text || null });
      toast(state.shardUser.status?.message ?? t("saved"));
    } catch (e) { toast(String(e)); }
    render();
    return;
  }
  state.dialog = null;
  if (d.action === "shardclearimport") {
    render();
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      state.shardUser.status = await invoke("shard_clear_import");
      toast(t("saved"));
    } catch (e) { toast(String(e)); }
    render();
    return;
  } else if (d.action === "openupdate") {
    void openExternal(d.url ?? `${GITHUB_URL}/releases`);
    render();
  } else if (d.action === "dismiss") {
    render();
  } else if (d.action === "removeservice") {
    render();
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      toast(await invoke<string>("uninstall_service_elevated"));
    } catch (e) { toast(String(e)); }
    await pollStatus();
    render();
  } else if (d.action === "resetdefaults") {
    await resetSettings();
    applyAppearance();
    setLang("en");
    state.langPicker = true;
    toast(t("resetDone"));
    render();
  } else if (d.action === "resetidentity") {
    render();
    try {
      const status = await resetIdentity();
      state.vault.status = status;
      state.vault.checked = true;
      state.vault.message = status.message ?? "";
      syncIdentityStored(status);
      toast(t("identityResetDone"));
    } catch (error) {
      toast(error instanceof Error ? error.message : String(error));
    }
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
      const next = !getBool(key);
      void setSetting(key, next).then((ok) => {
        if (!ok) toast(t("settingsSaveFailed"));
        else if (key === "mtu_automatic_scan") toast(next ? t("autoScanOn") : t("autoScanOff"));
        rerenderKeepScroll();
      });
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
    const jmin = Math.max(0, Math.min(1024, Math.trunc(Number((document.getElementById("ed-obfuscation_jmin") as HTMLInputElement | null)?.value ?? 0)) || 0));
    const jmax = Math.max(0, Math.min(1024, Math.trunc(Number((document.getElementById("ed-obfuscation_jmax") as HTMLInputElement | null)?.value ?? 0)) || 0));
    if (jmax > 0 && jmin > jmax) { toast(t("jminJmax")); return; }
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
  const dialogFile = document.getElementById("dialog-file") as HTMLInputElement | null;
  dialogFile?.addEventListener("change", () => {
    const file = dialogFile.files?.[0];
    if (!file) return;
    void file.text().then((text) => {
      const area = document.getElementById("dialog-text") as HTMLTextAreaElement | null;
      if (area) area.value = text;
    });
  });
  const logSearch = document.getElementById("log-search") as HTMLInputElement | null;
  logSearch?.addEventListener("input", () => {
    state.logQuery = logSearch.value;
    const view = document.getElementById("log-view");
    if (view) view.innerHTML = logLinesHtml();
  });
  document.querySelector<HTMLElement>("[data-log-export]")?.addEventListener("click", () => {
    void encryptedLogExport()
      .then((text) => { downloadText("minab-fum-vpn.log", text); toast(t("logRedactedNote")); })
      .catch((e) => toast(String(e)));
  });
  document.querySelector<HTMLElement>("[data-log-key]")?.addEventListener("click", () => {
    void logKeyFile()
      .then((text) => downloadText("Log Key.txt", text))
      .catch((e) => toast(String(e)));
  });
  document.querySelectorAll<HTMLInputElement>('input.field[id^="ed-"]').forEach((el) =>
    el.addEventListener("keydown", (e) => {
      if (e.key === "Enter") saveEditor(el.id.slice(3));
    }));
  document.querySelector<HTMLElement>("[data-log-copy]")?.addEventListener("click", () => {
    const text = visibleLogText();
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
  state.langPicker = !getBool("language_chosen");
  render();
  // Mount the opening splash once on body so status polls never reset it.
  if (state.splash) {
    document.body.insertAdjacentHTML("beforeend", splashHtml());
  }
  window.setTimeout(() => {
    document.getElementById("splash")?.classList.add("splash-out");
    window.setTimeout(() => {
      state.splash = false;
      document.getElementById("splash")?.remove();
    }, 320);
  }, 1250);
  void pollStatus();
  void refreshExitIp();
  // Decision 2026-12-12: auto-connect is opt-in (default off).
  if (getBool("auto_connect") && getBool("language_chosen")) {
    window.setTimeout(() => { if (!isActive()) void toggleTunnel(); }, 1500);
  }
  window.setInterval(() => { void pollStatus(); }, 2000);
}


// One-time Auto Scan ladder (Android AUTO_SCAN_LADDER): first VPN
// connect walks WireGuard -> MASQUE -> WoW -> SHARD from the user's
// selection, keeps the first verified Connected, latches
// auto_scan_done either way, restores selection if all fail.
const AUTO_SCAN_LADDER: ProtocolId[] = ["wireguard", "masque", "wow", "shard"];
const AUTO_SCAN_BUDGET_MS: Record<string, number> = { wireguard: 32000, masque: 300000, wow: 55000, shard: 240000 };
let autoScanAbort = false;

// MTU Automatic Scan (Android MtuAutoScan): when the toggle is on,
// measure the path MTU right before every connect and apply it to
// this connect only — the manual per-method value is restored
// afterwards, never overwritten. A failed scan (ICMP blocked)
// falls back to the stored/default MTU, exactly like Android.
const MTU_KEY_BY_PROTOCOL: Record<ProtocolId, string> = {
  masque: "mtu_masque", wireguard: "mtu_wireguard", wow: "mtu_wow",
  psiphon: "mtu_psiphon", tor: "mtu_tor", foxy: "foxy_mtu", shard: "mtu_shard",
  lantern: "mtu_lantern",
};
async function connectWithMtuScan(
  invoke: (c: string, args?: Record<string, unknown>) => Promise<unknown>,
): Promise<void> {
  if (!getBool("mtu_automatic_scan")) {
    await invoke("connect_tunnel");
    return;
  }
  const key = MTU_KEY_BY_PROTOCOL[protocol()];
  const previous = getNumber(key);
  const previousMirror = key === "foxy_mtu" ? getNumber("mtu_foxy") : null;
  let scanned: number | null = null;
  try {
    scanned = await invoke("mtu_scan") as number;
  } catch (e) {
    logEvent(`MTU auto scan found nothing (${String(e)}) — using stored/default MTU`, "warn");
  }
  if (scanned === null || !Number.isInteger(scanned) || scanned < 68 || scanned > 1500) {
    await invoke("connect_tunnel");
    return;
  }
  logEvent(`MTU auto scan ${protocol()} → ${scanned} for this connect`);
  await setSetting(key, scanned);
  if (previousMirror !== null) await setSetting("mtu_foxy", scanned);
  try {
    await invoke("connect_tunnel");
  } finally {
    // Config was projected at connect start; restoring now keeps
    // the scanned value session-only (Android session record).
    await setSetting(key, previous);
    if (previousMirror !== null) await setSetting("mtu_foxy", previousMirror);
  }
}

async function runAutoScan(invoke: (c: string) => Promise<unknown>): Promise<void> {
  const before = protocol();
  const start = Math.max(0, AUTO_SCAN_LADDER.indexOf(before));
  autoScanAbort = false;
  autoScanRunning = true;
  try {
    for (let i = start; i < AUTO_SCAN_LADDER.length; i++) {
      const rung = AUTO_SCAN_LADDER[i];
      await setSetting("default_protocol", toCoreProtocol(rung));
      toast(t("autoScanTrying").replace("{p}", PROTOCOLS.find((p) => p.id === rung)?.label ?? rung));
      render();
      try { await connectWithMtuScan(invoke); } catch { /* failure surfaces via status */ }
      const deadline = Date.now() + AUTO_SCAN_BUDGET_MS[rung];
      let won = false;
      while (Date.now() < deadline && !autoScanAbort) {
        await new Promise((r) => setTimeout(r, 2000));
        await pollStatus();
        if (["connected", "degraded"].includes(state.status.state)) { won = true; break; }
        if (state.status.state === "failed" || (state.status.state === "disconnected" && state.status.message)) break;
      }
      if (autoScanAbort) { await setSetting("default_protocol", toCoreProtocol(before)); return; }
      if (won) { await setSetting("auto_scan_done", true); return; }
      try { await invoke("disconnect_tunnel"); } catch { /* already down */ }
      await new Promise((r) => setTimeout(r, 1500)); // handover gap
    }
    await setSetting("auto_scan_done", true);
    await setSetting("default_protocol", toCoreProtocol(before));
    toast(t("autoScanNone"));
    await pollStatus();
  } finally {
    autoScanRunning = false;
  }
}

let connectStarting = false;
let autoScanRunning = false;
let statusPollInFlight = false;
let lastStatusRenderKey = "";

async function toggleTunnel(): Promise<void> {
  try {
    const { invoke } = await import("@tauri-apps/api/core");
    const active = ["connected", "connecting", "degraded"].includes(state.status.state) || connectStarting || autoScanRunning;
    if (active) {
      autoScanAbort = true;
      connectStarting = false;
      await invoke("disconnect_tunnel");
      await pollStatus();
      return;
    }
    connectStarting = true;
    await lastProtocolWrite;
    state.status = {
      ...state.status,
      state: "connecting",
      protocol: toCoreProtocol(protocol()),
      message: null,
    };
    if (screen() === "home") render();
    if (!getBool("auto_scan_done") && getString("tunnel_mode") !== "socks" && AUTO_SCAN_LADDER.includes(protocol())) {
      connectStarting = false;
      await runAutoScan(invoke as (c: string) => Promise<unknown>);
    } else {
      await connectWithMtuScan(invoke as (c: string) => Promise<unknown>);
      connectStarting = false;
    }
    await pollStatus();
  } catch (e) {
    connectStarting = false;
    toast(String(e));
    await pollStatus();
  }
}

async function pollStatus(): Promise<void> {
  if (statusPollInFlight) return;
  statusPollInFlight = true;
  try {
    const { invoke } = await import("@tauri-apps/api/core");
    const prevState = state.status.state;
    const nextStatus = await invoke<Status>("tunnel_status");
    if (connectStarting && nextStatus.state === "disconnected" && nextStatus.serviceAvailable !== false) {
      // Preserve immediate connecting state while pre-connect MTU scan runs.
    } else {
      state.status = nextStatus;
    }
    if (prevState === "connecting" && nextStatus.state === "disconnected" && nextStatus.message) {
      toast(nextStatus.message);
    }
    if (state.status.latencyMs != null && isActive()) {
      state.latencyHistory.push(state.status.latencyMs);
      if (state.latencyHistory.length > 24) state.latencyHistory.shift();
    }
    if (prevState !== state.status.state
        && ["connected", "degraded", "disconnected"].includes(state.status.state)) {
      void refreshExitIp();
    }
    const renderKey = `${JSON.stringify(state.status)}|${state.exit.ip}|${state.exit.loading}|${state.exit.failed}`;
    if ((screen() === "home" || screen() === "traffic") && renderKey !== lastStatusRenderKey && !pointerIsDown) {
      lastStatusRenderKey = renderKey;
      render();
    }
    if (screen() === "foxy" && !state.foxy.status?.signedIn
        && Date.now() - state.foxy.checkedAt > 15000) {
      void fetchFoxyStatus();
    }
  } catch {
    /* not running in Tauri */
  } finally {
    statusPollInFlight = false;
  }
}

void init();
