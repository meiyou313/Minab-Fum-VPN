// Persisted settings store (phase 2).
//
// One flat object mirroring Android's SharedPreferences + Profiles.kt:
// global keys are stored bare; per-profile keys are namespaced
// `p{n}_<key>` for profiles B–D while profile A keeps the bare key
// (Android reads an unprefixed key as Profile A). In Tauri the object
// lives in settings.json via the Rust commands in src-tauri/src/lib.rs;
// in a plain browser (vite dev) it falls back to localStorage so the
// UI still works end to end.

export type SettingValue = string | number | boolean | Record<string, boolean>;
export type SettingsMap = Record<string, SettingValue>;

/** Keys that never get a profile prefix (Profiles.KEYS_NOT_PROFILED idea). */
export const GLOBAL_KEYS = new Set([
  "active_profile",
  "app_language",
  "language_chosen",
  "theme_mode",
  "sections_open",
  "log_wrap",
  "close_to_tray",
  "identity_stored",
  "auto_scan_done",
]);

/** Defaults for profile keys (checklist §8 / Android enums) + globals. */
export const DEFAULTS: SettingsMap = {
  active_profile: 0,
  app_language: "en",
  language_chosen: false,
  theme_mode: "dark",
  sections_open: { profile: true },
  log_wrap: true,
  close_to_tray: true,
  identity_stored: {},
  auto_scan_done: false,

  default_protocol: "wireguard",
  tunnel_mode: "vpn",
  proxy_listen_port: 10808,
  lan_sharing: false,
  start_with_windows: false,
  auto_connect: false, // decision 2026-12-12: opt-in only
  shard_public_pool_opt_in: false, // decision: user nodes default; public pool explicit opt-in
  kill_switch: false,
  auto_reconnect: true, // MsnGuardVpnService.AUTO_RECONNECT_DEFAULT
  local_network_access: false,
  iran_bypass: false,
  perf_profile: "auto",
  log_level: "info",
  tun_engine: "rust", // Windows ships one bridge (Rust/smoltcp); legacy/zeptun/hev are Android-only
  default_scan: "both",
  default_scan_mode: "balanced",
  endpoint_discovery: "cache",
  default_masque_transport: "h2",
  warp_scanner_mode: "ptech-ipv4",
  obfuscation_profile: "balanced",
  obfuscation_jc: 0,
  obfuscation_jmin: 0,
  obfuscation_jmax: 0,
  obfuscation_i1: "",
  obfuscation_i2: "",
  retry_obfuscation_profiles: true,
  manual_endpoint: "",
  manual_inner_endpoint: "",
  tls_curve_preset: "chrome",
  wireguard_data_check: true,
  h2_fragmentation: "on",
  mixed_case_sni: false,
  mtu_automatic_scan: true,
  dns_servers: "",
  chain_armed: false,
  chain_outer_mode: "auto",
  tor_chain_armed: true, // TorManager.CHAIN_ARMED_DEFAULT (per MainActivity comment)
  chain_outer_mode_tor: "auto",
  mim_armed: false,
  psiphon_connection_mode: "auto",
  psiphon_cdn_edge_ips: "",
  psiphon_cdn_sni_hostnames: "",
  psiphon_egress_region: "auto",
  tor_connection_mode: "auto",
  tor_manual_bridges: "",
  tor_exit_region: "auto",
  shard_custom_cf_ip: "",
  smart_split_enabled: false,
  split_mode: "all",
  split_apps: "[]",
  mtu_masque: 0,
  mtu_wireguard: 0,
  mtu_wow: 0,
  mtu_psiphon: 0,
  mtu_tor: 0,
  mtu_foxy: 0,
  mtu_shard: 0,
  mtu_lantern: 0,
  foxy_mtu: 0, // Android FoxySettings key (1280–1500); wins over mtu_foxy when set
  warp_exit_mode_masque: "freedom",
  warp_exit_mode_wireguard: "freedom",
  warp_exit_mode_wow: "freedom",
  warp_exit_custom_masque: "",
  warp_exit_custom_wireguard: "",
  warp_exit_custom_wow: "",
  warp_exit_chain_mode: "v2ray-over-warp", // legacy single key; per-transport below wins when set
  warp_exit_chain_mode_masque: "",
  warp_exit_chain_mode_wireguard: "",
  warp_exit_chain_mode_wow: "",
  identity_method: "masque",
  identity_strategy: "plain",
  foxy_selected_country: "auto",
  foxy_tls_split_mode: "OFF",
  foxy_multiplex_streams: 32,
  foxy_upstream_proxy_enabled: false,
  dns_tunnel_method: "stormdns",
  dns_tunnel_domain: "",
  dns_tunnel_key: "",
  dns_tunnel_resolvers: "",
  dns_tunnel_transport: "udp",
  dns_tunnel_encryption: 1,
  dns_tunnel_qname: 0,
  dns_tunnel_rate: 0,
  dns_tunnel_record: "",
  dns_tunnel_ssh_host: "",
  dns_tunnel_ssh_port: 22,
  dns_tunnel_ssh_user: "",
  lantern_country: "auto",
  lantern_pro: false,
  lantern_smart: true,
};

const LS_KEY = "minab-fum-vpn-settings";

let store: SettingsMap = { ...DEFAULTS };
let inTauri = false;

async function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const { invoke: tauriInvoke } = await import("@tauri-apps/api/core");
  return tauriInvoke<T>(cmd, args);
}

function loadLocal(): SettingsMap {
  try {
    const raw = localStorage.getItem(LS_KEY);
    if (raw) return { ...DEFAULTS, ...(JSON.parse(raw) as SettingsMap) };
  } catch {
    /* corrupted local copy: defaults */
  }
  return { ...DEFAULTS };
}

function saveLocal(): void {
  try {
    localStorage.setItem(LS_KEY, JSON.stringify(store));
  } catch {
    /* storage unavailable */
  }
}

/** Load settings (Tauri file, else localStorage). Call once at start. */
export async function loadSettings(): Promise<void> {
  try {
    const remote = await invoke<SettingsMap>("get_settings");
    store = { ...DEFAULTS, ...remote };
    inTauri = true;
  } catch {
    inTauri = false;
    store = loadLocal();
  }
}

export function isTauri(): boolean {
  return inTauri;
}

export function activeProfile(): number {
  const n = Number(store.active_profile ?? 0);
  return Number.isInteger(n) && n >= 0 && n <= 3 ? n : 0;
}

function physicalKey(key: string): string {
  if (GLOBAL_KEYS.has(key)) return key;
  const profile = activeProfile();
  return profile === 0 ? key : `p${profile}_${key}`;
}

export function getSetting<T extends SettingValue>(key: string): T {
  const value = store[physicalKey(key)];
  return (value === undefined ? DEFAULTS[key] : value) as T;
}

export function getString(key: string): string {
  return String(getSetting(key) ?? "");
}
export function getBool(key: string): boolean {
  return getSetting(key) === true;
}
export function getNumber(key: string): number {
  return Number(getSetting(key) ?? 0);
}

/** Set + persist immediately (Rust file in Tauri, localStorage in browser).
 * Resolves false when the backend rejected the write (e.g. the
 * start-with-Windows Run key could not be updated) so callers can
 * revert the control instead of showing a state that was not saved. */
export function setSetting(key: string, value: SettingValue): Promise<boolean> {
  const physical = physicalKey(key);
  const previous = store[physical];
  store[physical] = value;
  if (!inTauri) {
    saveLocal();
    return Promise.resolve(true);
  }
  return invoke("set_setting", { key: physical, value }).then(
    () => true,
    () => {
      if (store[physical] === value) {
        if (previous === undefined) delete store[physical];
        else store[physical] = previous;
      }
      return false;
    },
  );
}

/** Base key with any profile prefix (`p1_`…`p3_`) removed. */
function baseKey(key: string): string {
  return /^p[1-3]_/.test(key) ? key.slice(3) : key;
}

/** Secrets + transient/learned state never enter a backup (Android
 * §5: no passwords, transient keys excluded): the DNS-tunnel key,
 * custom-exit configs (embed credentials), manual bridges (can carry
 * passwords), and the monthly traffic total (owned by the service). */
export function isBackupExcludedKey(key: string): boolean {
  const base = baseKey(key);
  return (
    ["identity_stored", "sections_open", "auto_scan_done",
     "traffic_month_bytes", "traffic_month_key",
     "dns_tunnel_key", "tor_manual_bridges"].includes(base) ||
    base.startsWith("warp_exit_custom_") ||
    /(password|secret|token|credential|private_key)/.test(base)
  );
}

/** Stored object for backup export, secrets/transient stripped. */
export function exportSettings(): SettingsMap {
  const out: SettingsMap = {};
  for (const [k, v] of Object.entries(store)) {
    if (!isBackupExcludedKey(k)) out[k] = v;
  }
  return out;
}

/** Validate an untrusted backup object. Returns the clean settings
 * (secrets/transient dropped, never imported) or null when it is not
 * a settings backup: unknown keys, wrong value types, bad profile. */
export function validateBackupSettings(raw: unknown): SettingsMap | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const clean: SettingsMap = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (isBackupExcludedKey(k)) continue;
    const base = baseKey(k);
    if (!(base in DEFAULTS)) return null;
    if (k !== base && GLOBAL_KEYS.has(base)) return null;
    const expected = typeof DEFAULTS[base];
    if (expected === "object") {
      if (!v || typeof v !== "object" || Array.isArray(v) ||
          !Object.values(v as object).every((x) => typeof x === "boolean")) return null;
    } else if (typeof v !== expected) return null;
    else if (expected === "number" && !Number.isFinite(v as number)) return null;
    else if (expected === "string" && (v as string).length > 65536) return null;
    if (k === "active_profile" &&
        !(Number.isInteger(v) && (v as number) >= 0 && (v as number) <= 3)) return null;
    clean[k] = v as SettingValue;
  }
  return Object.keys(clean).length > 0 ? clean : null;
}

/** Replace everything (backup restore). Validates again here; the
 * user's existing secrets survive (backups never carry them). */
export async function replaceSettings(next: SettingsMap): Promise<void> {
  const clean = validateBackupSettings(next);
  if (!clean) throw new Error("not a settings backup");
  const keptSecrets: SettingsMap = {};
  for (const [k, v] of Object.entries(store)) {
    const base = baseKey(k);
    if (["dns_tunnel_key", "tor_manual_bridges"].includes(base) ||
        base.startsWith("warp_exit_custom_")) keptSecrets[k] = v;
  }
  store = { ...DEFAULTS, ...clean, ...keptSecrets };
  if (inTauri) {
    // Rust re-validates + strips incoming secrets and preserves the
    // secrets already stored on this machine.
    await invoke("save_settings", { settings: { ...clean } });
  } else {
    saveLocal();
  }
}

export async function resetSettings(): Promise<void> {
  // Monthly traffic lives in the service, so reset cannot lose it.
  store = { ...DEFAULTS };
  if (inTauri) {
    await invoke("reset_settings");
  } else {
    saveLocal();
  }
}

// ---------- log buffer (Rust in Tauri, in-memory in browser) ----------

export interface LogEntry {
  time: string;
  level: string;
  source: string;
  message: string;
}

const localLogs: LogEntry[] = [
  {
    time: new Date().toTimeString().slice(0, 8),
    level: "info",
    source: "app",
    message: "Minab Fum VPN started (browser dev mode; settings in localStorage)",
  },
  {
    time: new Date().toTimeString().slice(0, 8),
    level: "info",
    source: "app",
    message: "Tunnel engine runs in the Windows service (unavailable in browser dev mode)",
  },
];

export async function fetchLogs(): Promise<LogEntry[]> {
  if (!inTauri) return [...localLogs];
  try {
    return await invoke<LogEntry[]>("get_logs");
  } catch {
    return [...localLogs];
  }
}

export async function clearLogs(): Promise<void> {
  localLogs.length = 0;
  if (inTauri) {
    try {
      await invoke("clear_logs");
    } catch {
      /* buffer already cleared locally */
    }
  }
}

export function logEvent(message: string, level = "info", source = "app"): void {
  if (inTauri) {
    void invoke("log_event", { level, source, message }).catch(() => undefined);
  } else {
    localLogs.push({
      time: new Date().toTimeString().slice(0, 8),
      level,
      source,
      message,
    });
  }
}

/** Returns removed-file count, or -1 in browser dev (no cache exists). */
export async function clearGatewayCache(): Promise<number> {
  if (!inTauri) return -1;
  return invoke<number>("clear_gateway_cache");
}

// ---------- Identity Vault (service-custodied, via Tauri commands) ----------
//
// The app never reads identity files. These wrappers call the Rust
// commands in src-tauri/src/lib.rs, which forward one IPC request to
// the privileged service. In browser dev mode there is no service,
// so every call rejects and the UI reports that honestly instead of
// showing a remembered "stored" state.

export interface IdentityStatus {
  masque: boolean;
  mim: boolean;
  wireguard: boolean;
  gool: boolean;
  storeEncrypted: boolean;
  message: string | null;
}

async function identityInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!inTauri) {
    throw new Error("Identity service unavailable in browser dev mode");
  }
  return invoke<T>(cmd, args);
}

export function fetchIdentityStatus(): Promise<IdentityStatus> {
  return identityInvoke<IdentityStatus>("identity_status");
}

export function provisionIdentity(method: string, strategy: string): Promise<IdentityStatus> {
  return identityInvoke<IdentityStatus>("identity_provision", { method, strategy });
}

export function exportIdentity(passphrase: string): Promise<string> {
  return identityInvoke<string>("identity_export", { passphrase });
}

export function importIdentity(bundle: string, passphrase: string): Promise<IdentityStatus> {
  return identityInvoke<IdentityStatus>("identity_import", { bundle, passphrase });
}

export function resetIdentity(): Promise<IdentityStatus> {
  return identityInvoke<IdentityStatus>("identity_reset");
}
