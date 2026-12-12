import "./styles.css";
import { t, setLang, type Lang } from "./i18n";

// Phase 1: Home (connection console) in its disconnected state, matching
// the Android layout: header, exit-node card, Orbit dial, transport rail,
// slot card, metrics, footer wave. No fake connection claims — the dial
// only reflects state reported by the Rust core via `tunnel_status`.

type ProtocolId = "wireguard" | "masque" | "wow" | "psiphon" | "tor" | "foxy" | "shard";

const PROTOCOLS: { id: ProtocolId; label: string; icon: string }[] = [
  { id: "wireguard", label: "WireGuard", icon: "shield" },
  { id: "masque", label: "MASQUE", icon: "globe" },
  { id: "wow", label: "WoW", icon: "layers" },
  { id: "psiphon", label: "Psiphon", icon: "wind" },
  { id: "tor", label: "Tor", icon: "onion" },
  { id: "foxy", label: "Foxy", icon: "flame" },
  { id: "shard", label: "SHARD", icon: "gem" },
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
};

function icon(name: string): string {
  return `<svg viewBox="0 0 24 24" aria-hidden="true">${ICONS[name] ?? ""}</svg>`;
}

function dialSvg(): string {
  const ticks: string[] = [];
  for (let i = 0; i < 60; i++) {
    const major = i % 5 === 0;
    const a = (i / 60) * Math.PI * 2;
    const r1 = major ? 138 : 142;
    const r2 = 148;
    ticks.push(
      `<line class="tick${major ? " major" : ""}" x1="${150 + r1 * Math.cos(a)}" y1="${150 + r1 * Math.sin(a)}" x2="${150 + r2 * Math.cos(a)}" y2="${150 + r2 * Math.sin(a)}"/>`,
    );
  }
  const circumference = 2 * Math.PI * 128;
  return `<svg viewBox="0 0 300 300" aria-hidden="true">
    <circle class="halo" cx="150" cy="150" r="146"/>
    <circle class="dashed" cx="150" cy="150" r="136"/>
    ${ticks.join("")}
    <circle class="track" cx="150" cy="150" r="128"/>
    <circle class="progress" cx="150" cy="150" r="128"
      stroke-dasharray="${circumference}" stroke-dashoffset="${circumference}"/>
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
  state: string;
  protocol: string;
}

const state = {
  protocol: "wireguard" as ProtocolId,
  slotOn: false,
  status: { state: "disconnected", protocol: "wireguard" } as Status,
};

function slotCard(): { title: string; sub: string } {
  switch (state.protocol) {
    case "psiphon":
      return { title: "PSIPHON OVER WARP", sub: state.slotOn ? "CHAINED" : "OFF" };
    case "tor":
      return { title: "TOR OVER WARP", sub: state.slotOn ? "CHAINED" : "OFF" };
    case "masque":
      return { title: "MASQUE OVER MASQUE", sub: state.slotOn ? t("on") : t("off") };
    case "shard":
      return { title: t("smartSplit"), sub: state.slotOn ? t("on") : t("off") };
    default:
      return { title: t("connectionMode"), sub: PROTOCOLS.find((p) => p.id === state.protocol)?.label ?? "" };
  }
}

function render(): void {
  const app = document.getElementById("app");
  if (!app) return;
  const slot = slotCard();
  app.innerHTML = `
  <main class="console">
    <header class="header">
      <span class="led" data-state="${state.status.state}" aria-hidden="true"></span>
      <div class="app-name">${t("appName")}</div>
      <button class="icon-btn" id="settings-btn" aria-label="${t("settings")}">${icon("gear")}</button>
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

    <div class="rail-label">${t("connectionMode").toUpperCase()}</div>
    <nav class="rail" role="tablist" aria-label="${t("connectionMode")}">
      ${PROTOCOLS.map(
        (p) => `<button class="rail-cell" role="tab" data-protocol="${p.id}"
          aria-selected="${p.id === state.protocol}">${icon(p.icon)}<span>${p.label}</span></button>`,
      ).join("")}
    </nav>

    <section class="card slot-card">
      <div class="slot-title">${slot.title}<div class="slot-sub">${slot.sub}</div></div>
      <button class="slot-badge" id="slot-switch" aria-pressed="${state.slotOn}" aria-label="${slot.title}">${state.slotOn ? (state.protocol === "psiphon" || state.protocol === "tor" ? "CHAINED" : "ON") : "OFF"}</button>
    </section>

    <section class="metrics">
      <div class="card metric down"><div class="metric-label">DOWN</div><div class="metric-value">0<span class="metric-unit"> B</span></div></div>
      <div class="card metric up"><div class="metric-label">UP</div><div class="metric-value">0<span class="metric-unit"> B</span></div></div>
      <div class="card metric speed"><div class="metric-label">SPEED</div><div class="metric-value">—</div></div>
    </section>

    <nav class="action-bar">
      <button class="card action-cell" disabled>LOG</button>
      <button class="card action-cell" disabled>SPLIT</button>
      <button class="card action-cell" disabled>SCAN MODE</button>
    </nav>
    ${footerWave()}
  </main>`;

  app.querySelectorAll<HTMLButtonElement>(".rail-cell").forEach((cell) => {
    cell.addEventListener("click", () => {
      state.protocol = cell.dataset.protocol as ProtocolId;
      state.slotOn = false;
      render();
    });
  });
  document.getElementById("slot-switch")?.addEventListener("click", () => {
    state.slotOn = !state.slotOn;
    render();
  });
}

// First-run language: follow the OS locale until the picker is ported.
const osLang = (navigator.language || "en").slice(0, 2) as Lang;
setLang((["en", "fa", "zh", "ru"] as Lang[]).includes(osLang) ? osLang : "en");
render();

// Poll the Rust core for status when running inside Tauri. In a plain
// browser (vite dev) this is a no-op and the UI stays disconnected.
async function pollStatus(): Promise<void> {
  try {
    const { invoke } = await import("@tauri-apps/api/core");
    state.status = await invoke<Status>("tunnel_status");
  } catch {
    /* not running in Tauri */
  }
}
void pollStatus();
