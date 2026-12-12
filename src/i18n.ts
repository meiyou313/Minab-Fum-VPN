// i18n skeleton — mirrors the Android string table structure
// (Strings.kt, ~795 keys). Phase 1 carries the Home-screen keys in all
// four Android languages; the full table is ported screen by screen.

export type Lang = "en" | "fa" | "zh" | "ru";

export const LANGS: { code: Lang; label: string; dir: "ltr" | "rtl" }[] = [
  { code: "en", label: "English", dir: "ltr" },
  { code: "fa", label: "فارسی", dir: "rtl" },
  { code: "zh", label: "中文", dir: "ltr" },
  { code: "ru", label: "Русский", dir: "ltr" },
];

const en = {
  appName: "Minab Fum VPN",
  notConnected: "Not connected",
  connecting: "Connecting",
  connected: "Connected",
  connectionFailed: "Connection failed",
  tapToConnect: "TAP TO CONNECT",
  tapToDisconnect: "TAP TO DISCONNECT",
  yourIp: "YOUR IP",
  notTunnelled: "not tunnelled",
  tapToRefresh: "tap to refresh",
  latency: "Latency",
  download: "Download",
  upload: "Upload",
  session: "Session",
  settings: "Settings",
  connectionMode: "Connection mode",
  smartSplit: "SMART SPLIT",
  on: "ON",
  off: "OFF",
} as const;

export type StringKey = keyof typeof en;

const fa: Record<StringKey, string> = {
  appName: "Minab Fum VPN",
  notConnected: "متصل نیست",
  connecting: "در حال اتصال",
  connected: "متصل شد",
  connectionFailed: "اتصال ناموفق بود",
  tapToConnect: "برای اتصال بزنید",
  tapToDisconnect: "برای قطع بزنید",
  yourIp: "آی‌پی شما",
  notTunnelled: "بدون تونل",
  tapToRefresh: "برای تازه‌سازی بزنید",
  latency: "تأخیر",
  download: "دانلود",
  upload: "آپلود",
  session: "نشست",
  settings: "تنظیمات",
  connectionMode: "روش اتصال",
  smartSplit: "تفکیک هوشمند",
  on: "روشن",
  off: "خاموش",
};

const zh: Record<StringKey, string> = {
  appName: "Minab Fum VPN",
  notConnected: "未连接",
  connecting: "正在连接",
  connected: "已连接",
  connectionFailed: "连接失败",
  tapToConnect: "点击连接",
  tapToDisconnect: "点击断开",
  yourIp: "您的 IP",
  notTunnelled: "未走隧道",
  tapToRefresh: "点击刷新",
  latency: "延迟",
  download: "下载",
  upload: "上传",
  session: "会话",
  settings: "设置",
  connectionMode: "连接方式",
  smartSplit: "智能分流",
  on: "开",
  off: "关",
};

const ru: Record<StringKey, string> = {
  appName: "Minab Fum VPN",
  notConnected: "Не подключено",
  connecting: "Подключение",
  connected: "Подключено",
  connectionFailed: "Ошибка подключения",
  tapToConnect: "НАЖМИТЕ ДЛЯ ПОДКЛЮЧЕНИЯ",
  tapToDisconnect: "НАЖМИТЕ ДЛЯ ОТКЛЮЧЕНИЯ",
  yourIp: "ВАШ IP",
  notTunnelled: "без туннеля",
  tapToRefresh: "нажмите, чтобы обновить",
  latency: "Задержка",
  download: "Загрузка",
  upload: "Отдача",
  session: "Сессия",
  settings: "Настройки",
  connectionMode: "Способ подключения",
  smartSplit: "УМНОЕ РАЗДЕЛЕНИЕ",
  on: "ВКЛ",
  off: "ВЫКЛ",
};

const tables: Record<Lang, Record<StringKey, string>> = { en, fa, zh, ru };

let current: Lang = "en";

export function setLang(lang: Lang): void {
  current = lang;
  const meta = LANGS.find((l) => l.code === lang);
  document.documentElement.lang = lang;
  document.documentElement.dir = meta?.dir ?? "ltr";
}

export function t(key: StringKey): string {
  return tables[current][key] ?? en[key];
}
