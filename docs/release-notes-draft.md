# Release notes draft — Minab Fum VPN v0.1.0 (NOT released yet)

> Draft only. Publish only after the final parity audit passes, real
> Windows 10/11 testing is done, and the decision gates in
> [final-audit.md](final-audit.md) are resolved. Update the audit counts
> and installer sizes from the actual release build before publishing.

## English

**Minab Fum VPN for Windows — first release (v0.1.0)**

A device-wide Windows VPN for difficult networks, ported from
[MSN-GUARD](https://github.com/mbm110/MSN-GUARD) (AGPL-3.0) with the same
interface as the Android app. Built with Tauri + Rust; traffic runs
through a privileged Windows service and a Wintun adapter.

Connection methods: WireGuard, MASQUE, WoW (WARP family), Tor, Psiphon,
Foxy, SHARD, Lantern, and 11 DNS-tunnel methods (StormDNS, MasterDNS,
CottenDNS, Soar, DNSTT, VayDNS, NoizDNS, plus SSH variants), including
chains (Tor/Psiphon over WARP) and an Auto Scan ladder.

Also included: endpoint scanner, automatic MTU scan, Identity Vault,
profiles A–D, split tunneling, DNS control, kill switch, live traffic
monitor, logs, backup/restore, in-app update check, and 4 languages
(Persian, English, Simplified Chinese, Russian).

Install: run `Minab Fum VPN_0.1.0_x64-setup.exe` (or the MSI) and accept
the Administrator prompt — the VPN service needs it. Windows 10/11 x64.

Notes: DNS-tunnel methods need your own server (delegated domain + key);
nothing is bundled. Lantern is included in the installer; Lantern's
service terms apply to use of its network and access may be limited
by Lantern. The installer is unsigned, so SmartScreen may warn
("More info" → "Run anyway") — see docs/signing-options.md.

## فارسی

**میناب فام وی‌پی‌ان برای ویندوز — اولین انتشار (v0.1.0)**

وی‌پی‌ان سراسری ویندوز برای شبکه‌های سخت، برگرفته از
[MSN-GUARD](https://github.com/mbm110/MSN-GUARD) با مجوز AGPL-3.0 و با
رابط کاربری موبه‌مو مشابه نسخه اندروید. ساخته‌شده با Tauri و Rust؛
ترافیک از راه سرویس ویندوز و آداپتور Wintun عبور می‌کند.

روش‌های اتصال: WireGuard و MASQUE و WoW (خانواده WARP)، Tor، Psiphon،
Foxy، SHARD، Lantern و ۱۱ روش تونل DNS (StormDNS، MasterDNS،
CottenDNS، Soar، DNSTT، VayDNS، NoizDNS و گونه‌های SSH)، همراه با
زنجیره‌ها (Tor/Psiphon روی WARP) و نردبان Auto Scan.

همچنین: اسکنر اندپوینت، اسکن خودکار MTU، گاوصندوق هویت، پروفایل‌های
A تا D، تونل تفکیکی، کنترل DNS، Kill Switch، مانیتور ترافیک زنده،
لاگ، پشتیبان‌گیری و بازیابی، بررسی به‌روزرسانی درون برنامه و ۴ زبان
(فارسی، انگلیسی، چینی ساده، روسی).

نصب: فایل `Minab Fum VPN_0.1.0_x64-setup.exe` (یا MSI) را اجرا کنید و
درخواست Administrator را قبول کنید؛ سرویس VPN به آن نیاز دارد.
ویندوز ۱۰/۱۱ نسخه ۶۴ بیتی.

نکته‌ها: روش‌های تونل DNS به سرور اختصاصی خودتان نیاز دارند (دامنه
واگذارشده + کلید) و سرور آماده‌ای همراهشان نیست. Lantern داخل
نصب‌کننده هست؛ شرایط استفاده از شبکه Lantern برقرار است و ممکن است
دسترسی از طرف Lantern محدود شود. نصب‌کننده امضا نشده است، پس ممکن
است SmartScreen هشدار بدهد («More info» ← «Run anyway»).
