# TipsTopNetwork AnyTLS Panel

پنل مدیریت وب برای پروتکل AnyTLS، بر پایه [anytls/anytls-go](https://github.com/anytls/anytls-go).
فورک پنل: [armin7270/AnyTls-go-Manager](https://github.com/armin7270/AnyTls-go-Manager)

A web management panel for the AnyTLS protocol, based on
[anytls/anytls-go](https://github.com/anytls/anytls-go).
Panel fork: [armin7270/AnyTls-go-Manager](https://github.com/armin7270/AnyTls-go-Manager)

نقشه راه «تنه و شاخه‌ها»: [ROADMAP.md](ROADMAP.md) — Trunk & Branches roadmap: [ROADMAP.md](ROADMAP.md)

---

## نصب سریع (اوبونتو) — Quick Install (Ubuntu 22.04 / 24.04)

```bash
git clone https://github.com/armin7270/AnyTls-go-Manager.git /opt/anytls-panel
cd /opt/anytls-panel
chmod +x install.sh bin/anytls
sudo ./install.sh
```

نصب‌کننده این کارها را انجام می‌دهد:

- نصب Node.js 20، `nftables` (برای شمارش واقعی ترافیک) و وابستگی‌ها
- دانلود anytls-go **v0.0.13** (آخرین ریلیز رسمی) و بررسی **SHA-256** آن؛ در صورت عدم تطابق، نصب متوقف می‌شود. باینری قبلی قبل از جایگزینی بکاپ گرفته می‌شود (`/usr/local/bin/anytls-server.bak-<timestamp>`)
- ساخت رمز ادمین (حداقل ۱۰ کاراکتر یا تولید خودکار ۱۶ کاراکتری) با هش **scrypt** و تغییر اجباری در اولین ورود
- حفظ داده موجود هنگام نصب مجدد (داده هرگز بدون بکاپ پاک نمی‌شود)
- راه‌اندازی سرویس systemd و CLI با دستور `anytls`

The installer sets up Node.js 20, `nftables` (for real traffic accounting),
downloads anytls-go **v0.0.13** (latest official release) and verifies its
**SHA-256** — a mismatch aborts the install. The previous binary is backed up
before replacement. The admin password (min. 10 chars, or auto-generated) is
stored as a **scrypt** hash and must be changed on first login. Existing data
is preserved on reinstall. A systemd service and the `anytls` CLI are installed.

> اگر از ZIP نصب می‌کنید، آن را روی سرور باز کنید و `./install.sh` را اجرا کنید.
> ZIP را فقط از داخل پنل (با ورود ادمین) دانلود کنید.
>
> If installing from ZIP, extract it on the server and run `./install.sh`.
> The ZIP is only downloadable from inside the panel (admin login required).

## آپدیت و بازگشت — Update & Rollback

- از داخل پنل: بخش آپدیت، آخرین ریلیز anytls-go و آخرین وضعیت فورک را نشان می‌دهد و با تأیید شما آپدیت را با بکاپ خودکار داده و کد در `/opt/anytls-panel-backups/<timestamp>` اعمال می‌کند (فقط نصب standalone).
- از ترمینال: `anytls` ← گزینه **Update** (با بکاپ)، **Backup** و **Rollback** (بازگشت دستی به بکاپ قبلی؛ داده فقط با تأیید جداگانه برگردانده می‌شود).
- از نسخه قدیمی روی همان سرور: سرور را از نو نسازید و پنل قبلی را پاک نکنید. اول بکاپ بگیرید (`anytls` ← **Backup** یا کپی `/opt/anytls-panel/data`)، بعد روی همان سرور آپدیت/نصب کنید؛ نصب‌کننده داده موجود در `/opt/anytls-panel/data/config.json` را حفظ و پیش از جایگزینی در `/opt/anytls-panel-backups` بکاپ می‌گیرد.

- In the panel: the update section checks the latest anytls-go release and
  fork state, and applies updates (standalone only) with an automatic backup
  of data + code under `/opt/anytls-panel-backups/<timestamp>`.
- In the terminal: `anytls` → **Update** (with backup), **Backup**, and
  **Rollback** (manual restore; data is only restored with separate confirmation).

## ضدنشست و Hiddify — Anti-Leak & Hiddify

لینک `anytls://` به‌تنهایی DNS و مسیریابی را کنترل نمی‌کند؛ کلاینت تصمیم می‌گیرد
ترافیک و DNS از کجا رد شوند. برای تونل کامل، از صفحه اشتراک هر کاربر
**کانفیگ کامل sing-box** (پیشنهادی برای Hiddify) یا **Clash/Mihomo** را بگیرید:
DNS از راه دور داخل تونل، مسیریابی نهایی از پروکسی، بدون rule مستقیم ایران و
مدیریت صادقانه IPv6/UDP. در Hiddify هم Split Tunneling/Per-app را خاموش کنید،
منطقه را روی Other بگذارید و بعد از اتصال با تست نشت IP/DNS بررسی کنید؛
راهنمای قدم‌به‌قدم داخل خود صفحه اشتراک و مودال اشتراک پنل هست.

An `anytls://` link alone does not control DNS or routing — the client decides.
For a full tunnel, take the **full sing-box config** (recommended for Hiddify)
or **Clash/Mihomo** config from each user's subscription page: remote DNS
inside the tunnel, final route via proxy, no direct-Iran rules, honest
IPv6/UDP handling. In Hiddify, disable Split Tunneling/Per-app, set Region to
Other, and verify with an IP/DNS leak test after connecting. A step-by-step
guide lives on the subscription page and in the panel's share modal.

## لاگ زنده و گزارش تشخیصی — Live Logs & Diagnostics

بخش **لاگ زنده** پنل، لاگ پنل و پروسس‌های AnyTLS را با فیلتر سطح/منبع،
توقف/ادامه، کپی، اشتراک‌گذاری و دانلود فایل نشان می‌دهد. رمز کانفیگ، توکن
اشتراک/نشست و IP کاربر خودکار ماسک می‌شوند. دکمه **کپی گزارش تشخیصی** یک
بسته بدون رمز می‌سازد: نسخه‌ها، وضعیت پروسس‌ها، شمارش ترافیک، خروجی عمومی
سرور با منبعش، DNS و IPv4/IPv6 سرور، خطاهای اخیر و چک‌لیست ضدنشست.

The **Live logs** section shows panel and AnyTLS process logs with level/source
filters, pause/resume, copy, share and file download. Config passwords,
subscription/session tokens and client IPs are masked automatically. The
**Copy diagnostic report** button builds a secret-free bundle: versions,
process status, traffic accounting, server egress with its source, server DNS
and IPv4/IPv6, recent errors and the anti-leak checklist.

## امنیت — Security

- رمز ادمین با **scrypt** (N=16384, r=8, p=1) هش می‌شود؛ هش‌های قدیمی (PBKDF2/SHA-256/متن ساده) در اولین ورود موفق خودکار ارتقا می‌یابند. داده قدیمی بدون نوع هش (مثل نصب‌های قدیمی با رمز پیش‌فرض) در ورود بعدی مجبور به تغییر رمز می‌شود. رمز پیش‌فرض و کانفیگ دمو وجود ندارد.
- محدودیت ورود: ۵ تلاش ناموفق در ۱۵ دقیقه برای هر IP → خطای 429. نشست‌ها ۱۲ ساعته‌اند و با تغییر رمز، بقیه نشست‌ها باطل می‌شوند.
- فایل داده با مجوز **600** و پوشه داده **700**، نوشتن اتمیک و بکاپ چرخشی (حداکثر ۷ نسخه در `data/backups`). اگر فایل داده خراب شود، پنل از آخرین بکاپ سالم بازیابی می‌کند.
- پنل هرگز پروسس غریبه‌ای را که پورت کانفیگ را اشغال کرده نمی‌کشد؛ کانفیگ با دلیل روشن `failed` می‌شود.
- **محدودیت `ps`:** ‏anytls-go رمز کانفیگ را به‌صورت آرگومان خط فرمان (`-p`) می‌گیرد، پس رمز در خروجی `ps` برای کاربران محلی سرور دیده می‌شود. این محدودیت بالادستی است؛ رمزها در لاگ پنل ماسک می‌شوند. روی سرور چندکاربره این را در نظر بگیرید.
- دانلود ZIP و `install.sh` فقط با احراز هویت ادمین ممکن است.

- Admin passwords are hashed with **scrypt** (N=16384, r=8, p=1); legacy
  hashes (PBKDF2/SHA-256/plaintext) are upgraded automatically on first
  successful login. Legacy data without a hash-algorithm marker (e.g. old
  default-password installs) is forced to change password on next login.
  There is no default password and no demo config.
- Login rate limit: 5 failures per IP in 15 minutes → HTTP 429. Sessions last
  12 hours; changing the password invalidates all other sessions.
- Data file mode **600**, data directory **700**, atomic writes, rotating
  backups (max 7 in `data/backups`), recovery from the last valid backup if
  the data file is corrupted.
- The panel never kills a foreign process occupying a config port; the config
  is marked `failed` with a clear reason.
- **`ps` limitation:** anytls-go takes the config password as a CLI argument
  (`-p`), so it is visible in `ps` output to local users on the server. This
  is an upstream limitation; passwords are masked in panel logs. Keep it in
  mind on multi-user servers.
- ZIP and `install.sh` downloads require admin authentication.

## شمارش ترافیک — Traffic Accounting

مصرف واقعی هر کانفیگ با شمارنده‌های **nftables** شمرده می‌شود: جدول
`inet anytls_panel` با شمارنده ورودی و خروجی برای هر پورت
(`anytls_in_<port>` / `anytls_out_<port>`)، خواندن هر ۳۰ ثانیه و جمع اختلاف
(delta) روی مصرف کاربر. این کار نیازمند لینوکس، بسته `nftables` و مجوز
root/CAP_NET_ADMIN است (سرویس پنل با root اجرا می‌شود). اگر nft یا مجوز نباشد،
پنل صادقانه وضعیت «در دسترس نیست» نشان می‌دهد و عدد ساختگی نمی‌سازد؛ در این
حالت انقضای حجمی اعمال نمی‌شود. شمارش، مجموع ورودی+خروجی است. از تنظیمات
پنل می‌توان شمارش و بازکردن خودکار فایروال (ufw) را روشن/خاموش کرد
(پیش‌فرض: شمارش روشن، فایروال خودکار خاموش).

Real per-config usage is counted with **nftables** counters: table
`inet anytls_panel` with in/out counters per port
(`anytls_in_<port>` / `anytls_out_<port>`), read every 30 seconds, deltas added
to the user's usage. This requires Linux, the `nftables` package and
root/CAP_NET_ADMIN (the panel service runs as root). Without nft or permission
the panel honestly reports accounting as "unavailable" and never fabricates
numbers; volume expiry then does not apply. Usage is in+out combined.
Accounting and automatic ufw rules can be toggled in panel settings
(defaults: accounting on, firewall auto off).

## مدل کاربر و محدودیت‌ها — User Model & Limitations

هر کاربر = یک پورت = یک پروسس `anytls-server` با یک رمز. anytls-go مرجع، روی
هر listener فقط یک رمز دارد؛ چندرمز روی یک پورت (مثل sing-box) در این پنل
پشتیبانی نمی‌شود چون هسته پنل anytls-go است. برای هر کاربر یک کانفیگ جدا
بسازید (ساخت گروهی هم هست). لینک اشتراک هر کاربر قالب‌های JSON، AnyTLS،
Sing-Box و Clash/Mihomo دارد و توکنش قابل چرخش است.

Each user = one port = one `anytls-server` process with one password. The
reference anytls-go supports a single password per listener; multi-password
on one port (as in sing-box) is not supported because this panel is built on
anytls-go. Create one config per user (bulk creation is available). Each
user's subscription link supports JSON, AnyTLS, Sing-Box and Clash/Mihomo
formats, and its token can be rotated.

## دامنه و HTTPS — Domain & HTTPS

در تنظیمات پنل، **publicHost** را روی دامنه یا IP عمومی بگذارید تا لینک‌ها و
اشتراک‌ها با همان ساخته شوند (خالی = شناسایی خودکار IP). برای HTTPS، پنل را
پشت reverse proxy بگذارید؛ نمونه Caddy:

Set **publicHost** in panel settings to your domain or public IP so links and
subscriptions use it (empty = auto-detected IP). For HTTPS, put the panel
behind a reverse proxy; Caddy example:

```caddyfile
panel.example.com {
    reverse_proxy 127.0.0.1:3000
}
```

بعد از آن پنل روی `https://panel.example.com` در دسترس است و بهتر است پورت
مستقیم پنل را با فایروال ببندید. (پورت نمونه را با پورت واقعی پنل جایگزین کنید.)

The panel is then available at `https://panel.example.com`; close the direct
panel port in your firewall afterwards. (Replace the sample port with your
actual panel port.)

## قالب لینک — Connection Format

```text
anytls://PASSWORD@HOST:PORT?sni=DOMAIN&insecure=1#REMARK
```

SNI تمیز اجباری است (پیش‌فرض‌ها: `cloudflare.com`، `speedtest.net`،
`yahoo.com`، `zoom.us`) و `insecure=1` همیشه در خروجی هست، چون گواهی
anytls خودامضاست و بدون این دو، Hiddify/sing-box وصل نمی‌شود. اشتراک
Hiddify مسیرمحور است: `/api/sub/<token>/hiddify`؛ اگر افزودن اشتراک
timeout داد، لینک مستقیم AnyTLS را در Hiddify پیست کنید (fetch اشتراک
نیازمند رسیدن گوشی به پورت پنل است).

A clean SNI is required (presets: `cloudflare.com`, `speedtest.net`,
`yahoo.com`, `zoom.us`) and `insecure=1` is always emitted, because the
anytls certificate is self-signed and Hiddify/sing-box cannot connect
without both. The Hiddify subscription is path-based:
`/api/sub/<token>/hiddify`; if subscription import times out, paste the
direct AnyTLS link into Hiddify (subscription fetch needs the phone to
reach the panel port).

## دستورهای سرویس — Service Commands

| Command | Description |
|---------|-------------|
| `anytls` | Interactive management menu (status/update/backup/rollback) |
| `systemctl status anytls-panel` | Check panel service status |
| `systemctl restart anytls-panel` | Restart panel service |
| `systemctl stop anytls-panel` | Stop panel service |
| `journalctl -u anytls-panel -f` | View live service logs |
| `ufw allow 3000/tcp` | Open firewall port |

## توسعه محلی — Local Development

```bash
npm install
npm test        # unit tests for server/core.ts
npm run lint    # typecheck
DATA_DIR=/tmp/anytls-data PORT=3210 ADMIN_PASSWORD='change-me-please' npm run dev
```

متغیرهای محیطی: `DATA_DIR` (پوشه داده)، `PORT`، `ADMIN_USERNAME` و
`ADMIN_PASSWORD` (فقط اولین اجرا؛ تغییر رمز در اولین ورود اجباری است).

Environment: `DATA_DIR`, `PORT`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`
(first run only; password change is forced on first login).

تغییرات هر نسخه در [CHANGELOG.md](CHANGELOG.md) آمده است.
See [CHANGELOG.md](CHANGELOG.md) for release notes.
