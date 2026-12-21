# TipsTopNetwork TipUI

پنل مدیریت وب چندپروتکلی TipsTopNetwork: ‏AnyTLS و VLESS Reality/WebSocket/gRPC و VMess و Trojan و Shadowsocks 2022 و TUIC و ShadowTLS و SSH و Hysteria2 و AmneziaWG زیر یک پروفایل کاربر و یک اشتراک واحد. هسته AnyTLS بر پایه [anytls/anytls-go](https://github.com/anytls/anytls-go) است.
فورک پنل: [armin7270/AnyTls-go-Manager](https://github.com/armin7270/AnyTls-go-Manager)

The TipsTopNetwork multi-protocol web panel: AnyTLS, VLESS
Reality/WebSocket/gRPC, VMess, Trojan, Shadowsocks 2022, TUIC, ShadowTLS, SSH,
Hysteria2 and AmneziaWG under one user profile and one subscription. The AnyTLS core
is based on [anytls/anytls-go](https://github.com/anytls/anytls-go).
Panel fork: [armin7270/AnyTls-go-Manager](https://github.com/armin7270/AnyTls-go-Manager)

نقشه راه «تنه و شاخه‌ها»: [ROADMAP.md](ROADMAP.md) — Trunk & Branches roadmap: [ROADMAP.md](ROADMAP.md)

---

## برابری با سنایی + PWA (1.2.36) — Sanaei parity + PWA

طبق قانون ابرمجموعه‌بودن، TipUI از 1.2.36 امکانات باقی‌مانده سنایی (3x-ui) را هم دارد، با طراحی پریمیوم تأییدشده (روشن/تیره، نور و هایلایت نورانی) و ریسپانسیو برای گوشی، تبلت، اندروید TV و دسکتاپ:

- اینباندهای تازه: **MTProto**، **HTTP/SOCKS**، **Dokodemo-door** و **TUN** (کنار همه پروتکل‌های قبلی و بخش «اینباندها»ی 1.2.35)
- ترنسپورت‌های تازه: **mKCP**، **HTTPUpgrade** و **XHTTP**
- **فالبک تک‌پورت**، **لودبالانسر**، **قالب سفارشی اشتراک** و **ربات مدیریت پنل**
- **PWA قابل‌نصب**: از منوی مرورگر گوشی «افزودن به صفحه اصلی»/Install app را بزنید (معمولاً HTTPS لازم است). سرویس‌ورکر فقط پوسته ثابت برنامه را کش می‌کند؛ `/api` و `/sub` هرگز کش نمی‌شوند.
- چندسرور/نود طبق تصمیم آرمین آرشیو است؛ نام و لینک برند نسخه اصلی در پنل نیست.
- راهنمای کامل فارسی: [docs/SANAEI-1236-FA.md](docs/SANAEI-1236-FA.md)

Under the superset rule, TipUI 1.2.36 also carries the remaining Sanaei (3x-ui) features, in the approved premium design (light/dark, luminous highlights), responsive across phone, tablet, Android TV and desktop:

- New inbounds: **MTProto**, **HTTP/SOCKS**, **Dokodemo-door** and **TUN** (beside every earlier protocol and the 1.2.35 Inbounds section)
- New transports: **mKCP**, **HTTPUpgrade** and **XHTTP**
- **One-port fallback**, **load balancer**, **custom subscription template** and **panel management bot**
- **Installable PWA**: use "Add to Home screen" / Install app in the phone browser (HTTPS normally required). The service worker caches only the static app shell; `/api` and `/sub` are never cached.
- Multi-server/nodes stay archived per Armin's decision; no upstream brand name or link ships in the panel.
- Full Persian guide: [docs/SANAEI-1236-FA.md](docs/SANAEI-1236-FA.md)

> وضعیت صادقانه: 1.2.36 محلی ساخته و تست شده؛ نصب روی سرور و تست واقعی گوشی/شبکه ایران مانده است. / Honest status: 1.2.36 is built and locally tested; server install and real phone/Iran-network testing are still pending.

## Location rotation + All protocols (1.2.22)

Create a user with **All** to build every protocol at once, and keep **location rotation** on so each location-capable protocol also gets a Tor/Psiphon twin beside its direct entry (e.g. `Trojan · Direct` + `Trojan · Tor DE`) in the same subscription.

## نصب سریع (اوبونتو) — Quick Install (Ubuntu 22.04 / 24.04)

**دستور نصب تک‌خطی — روی هر دیتاسنتر، هر IP و هر دامنه‌ای:**
**One-line install — any datacenter, any IP, any domain:**

```bash
curl -fsSL https://raw.githubusercontent.com/armin7270/AnyTls-go-Manager/main/install.sh | bash
```

پنل به هیچ دیتاسنتر، کشور، IP یا دامنه خاصی وابسته نیست: نصب تازه روی
سرور مقصد (اوبونتو 22.04/24.04، ‏x64 یا arm64) خودش IP عمومی همان سرور
را پیدا می‌کند، بدون دامنه و SSL شروع می‌شود و بعداً از تنظیمات یا منوی
`tip-ui` برای هر دامنه‌ای که DNS آن روی همین سرور باشد SSL می‌گیرد.
اگر سرور را عوض کردید، بکاپ را روی سرور تازه ری‌استور کنید، DNS دامنه
را روی IP تازه بگذارید و در تنظیمات «بررسی وضعیت» یا صدور دوباره SSL را
بزنید؛ گواهی داخل بکاپ سفر نمی‌کند و پنل این را صادقانه «در انتظار»
نشان می‌دهد.

The panel is not tied to any datacenter, country, IP or domain: a fresh
install on the target server (Ubuntu 22.04/24.04, x64 or arm64) detects
that server's own public IP, starts with no domain/SSL, and later takes
SSL for any domain whose DNS points at it (Settings or the `tip-ui`
menu). Moving servers: restore the backup on the new box, point the
domain DNS at the new IP, then Check status or re-issue SSL — the
certificate does not travel inside the backup and the panel honestly
shows SSL as pending until then.

یا با کلون تازه (همان دستور آپدیت): / Or with a fresh clone (same as update):

```bash
rm -rf /tmp/anytls-update && git clone --depth 1 https://github.com/armin7270/AnyTls-go-Manager.git /tmp/anytls-update && bash /tmp/anytls-update/install.sh
```

نصب‌کننده این کارها را انجام می‌دهد:

- نصب Node.js 20، `nftables` (برای شمارش واقعی ترافیک) و وابستگی‌ها
- دانلود anytls-go **v0.0.13** (آخرین ریلیز رسمی) و بررسی **SHA-256** آن؛ در صورت عدم تطابق، نصب متوقف می‌شود. باینری قبلی قبل از جایگزینی بکاپ گرفته می‌شود (`/usr/local/bin/anytls-server.bak-<timestamp>`)
- ساخت رمز ادمین (حداقل ۱۰ کاراکتر یا تولید خودکار ۱۶ کاراکتری) با هش **scrypt** و تغییر اجباری در اولین ورود
- حفظ داده موجود هنگام نصب مجدد (داده هرگز بدون بکاپ پاک نمی‌شود)
- راه‌اندازی سرویس systemd و منوی ترمینال با دستور **`tip-ui`** (انگلیسی پیش‌فرض، فارسی با گزینه ۳۰؛ `anytls` فقط alias فرعی است)

The installer sets up Node.js 20, `nftables` (for real traffic accounting),
downloads anytls-go **v0.0.13** (latest official release) and verifies its
**SHA-256** — a mismatch aborts the install. The previous binary is backed up
before replacement. The admin password (min. 10 chars, or auto-generated) is
stored as a **scrypt** hash and must be changed on first login. Existing data
is preserved on reinstall. A systemd service and the **`tip-ui`** terminal menu are installed (`anytls` remains a secondary alias).

> اگر از ZIP نصب می‌کنید، آن را روی سرور باز کنید و `./install.sh` را اجرا کنید.
> ZIP را فقط از داخل پنل (با ورود ادمین) دانلود کنید.
>
> If installing from ZIP, extract it on the server and run `./install.sh`.
> The ZIP is only downloadable from inside the panel (admin login required).

## آپدیت و بازگشت — Update & Rollback

- **دستور آپدیت یک‌خطی (در همه‌جا همین است):**

```bash
rm -rf /tmp/anytls-update && git clone --depth 1 https://github.com/armin7270/AnyTls-go-Manager.git /tmp/anytls-update && bash /tmp/anytls-update/install.sh
```

- ضدخطا: اگر `install.sh` داخل `/opt/anytls-panel` اجرا شود یا با `curl | bash` بیاید، خودش کلون تازه فورک را می‌گیرد و از آن نصب می‌کند؛ هرگز کد قدیمی داخل `/opt` را به‌عنوان آپدیت نصب نمی‌کند و اگر کلون ناموفق شود با دستور درست متوقف می‌شود و پنل فعلی دست نخورده می‌ماند. نصب نسخه قدیمی‌تر از نسخه نصب‌شده هم رد می‌شود. آخر نصب، نسخه نصب‌شده چاپ و با نسخه سورس راستی‌آزمایی می‌شود و اگر عوض نشده باشد هشدار روشن می‌آید.
- از داخل پنل: هنگام بازشدن پنل آپدیت خودکار بررسی می‌شود و اگر نسخه تازه باشد بنر می‌آید؛ تنظیمات ← به‌روزرسانی نسخه فعلی/آخرین و وضعیت را نشان می‌دهد و «نصب آپدیت» با تأیید شما، بکاپ خودکار و کلون تازه روی همان نصب اعمال می‌شود و بعد از ری‌استارت خودکار به پنل برمی‌گردید (فقط نصب standalone).
- از ترمینال: `tip-ui` ← گزینه ۲ یا `tip-ui update` (بررسی آخرین نسخه، چاپ نسخه فعلی ← تازه، آپدیت با بکاپ و راستی‌آزمایی نسخه نصب‌شده؛ اگر به‌روز باشید دوباره نصب نمی‌شود)، ۲۵ (بکاپ) و ۵ (بازگشت به بکاپ قبلی؛ داده فقط با تأیید جداگانه برگردانده می‌شود).
- از نسخه قدیمی روی همان سرور: سرور را از نو نسازید و پنل قبلی را پاک نکنید؛ داده موجود حفظ و پیش از جایگزینی در `/opt/anytls-panel-backups` بکاپ می‌شود.

- **The one update one-liner (same everywhere):** see the bash block above.
- Anti-error: running `install.sh` inside `/opt/anytls-panel` or via
  `curl | bash` clones the fork fresh and installs from the clone; it never
  reinstalls the old code as an update, aborts with the correct command if
  the clone fails (current panel untouched), refuses downgrades, and prints
  + verifies the installed version at the end (clear warning if unchanged).
- In the panel: Settings → Updates shows latest panel/core versions and
  applies updates (standalone only) with automatic backup + fresh clone.
- In the terminal: `tip-ui` → option 2 (update), 25 (backup), 5 (rollback).

## ضدنشست و TipPro — Anti-Leak & TipPro

لینک `anytls://` به‌تنهایی DNS و مسیریابی را کنترل نمی‌کند؛ کلاینت تصمیم می‌گیرد
ترافیک و DNS از کجا رد شوند. برای تونل کامل، از صفحه اشتراک هر کاربر
**کانفیگ کامل sing-box** (پیشنهادی برای TipPro) یا **Clash/Mihomo** را بگیرید:
DNS از راه دور داخل تونل، مسیریابی نهایی از پروکسی، بدون rule مستقیم ایران و
مدیریت صادقانه IPv6/UDP. در TipPro هم Split Tunneling/Per-app را خاموش کنید،
منطقه را روی Other بگذارید و بعد از اتصال با تست نشت IP/DNS بررسی کنید؛
راهنمای قدم‌به‌قدم داخل خود صفحه اشتراک و مودال اشتراک پنل هست.

An `anytls://` link alone does not control DNS or routing — the client decides.
For a full tunnel, take the **full sing-box config** (recommended for TipPro)
or **Clash/Mihomo** config from each user's subscription page: remote DNS
inside the tunnel, final route via proxy, no direct-Iran rules, honest
IPv6/UDP handling. In TipPro, disable Split Tunneling/Per-app, set Region to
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

از داخل پنل (تنظیمات ← دامنه و HTTPS) یا منوی `tip-ui` (گزینه ۲۰) دامنه را
وارد کنید تا پنل مثل x-ui روی `https://دامنه:پورت‌پنل/مسیر-مخفی` باز شود؛
دامنه خالی پنل را باز نمی‌کند (روی 443 فقط اشتراک جواب می‌دهد) و صفحه
اشتراک روی `https://دامنه/sub/...` می‌ماند. `publicHost` خودکار همان دامنه
می‌شود تا لینک‌های اشتراک HTTPS شوند. اگر مسیر مخفی نداشته باشید خودکار
ساخته و نشان داده می‌شود و در تنظیمات یا `tip-ui` گزینه ۸ اسم دلخواهتان را
می‌گذارید؛ بعد از تغییر مسیر، پنل خودکار با صفحه انتقال به آدرس تازه
می‌رود. دکمه «ری‌استارت پنل» در تنظیمات و گزینه ۱۴ منوی `tip-ui` مثل
x-ui فقط سرویس پنل را ری‌استارت می‌کند و به همان آدرس برمی‌گردد (تونل‌ها
چند ثانیه قطع و خودکار وصل می‌شوند).

- روش پیش‌فرض: **Caddy** (اگر نباشد خودکار نصب می‌شود) با گواهی
  Let’s Encrypt و تمدید خودکار؛ فایل مدیریت‌شده جدا:
  `/etc/caddy/conf.d/anytls-panel.caddy`.
- روش Cloudflare: توکن API با دسترسی Zone:DNS:Edit؛ گواهی با
  certbot DNS-01 گرفته می‌شود و توکن فقط روی سرور با مجوز 600 می‌ماند.
- روش‌های ACME صریح‌اند: Caddy خودکار **HTTP-01 (پورت 80) +
  TLS-ALPN-01 (پورت 443)** را امتحان می‌کند (پیشنهادی و مطمئن‌ترین)،
  Cloudflare **DNS-01** بدون نیاز به پورت ورودی برای صدور ولی با توکن،
  و **certbot + nginx ‏HTTP-01** به‌عنوان جایگزین در پنل و گزینه ۷
  زیرمنوی SSL منوی `tip-ui` وقتی Caddy گیر کرده است.
- پیش‌نیاز: رکورد **A** دامنه به IP همین سرور اشاره کند و پورت‌های
  **80 و 443 و پورت پنل** در فایروال سرور و پنل ارائه‌دهنده باز باشند. وضعیت و
  انقضای گواهی در تنظیمات پنل و `tip-ui` ← SSL دیده می‌شود.
- **پورت 443 رزرو اشتراک HTTPS است:** کانفیگ AnyTLS نمی‌تواند هم‌زمان روی
  443 باشد. اگر کانفیگی روی 443 دارید، قبل از فعال‌کردن SSL در پنل پورتش را
  به پورت آزادی مثل **8443** عوض کنید و اشتراک را در TipPro به‌روز کنید؛
  از 1.0.7 فعال‌سازی SSL با چنین تداخلی قبل از هر تغییری با پیام روشن رد
  می‌شود و هیچ پروسسی کشته نمی‌شود.
- گواهی IP (گزینه ۶ زیرمنوی SSL در `tip-ui`) کوتاه‌عمر است و با
  acme.sh تمدید می‌شود؛ دامنه همیشه انتخاب پایدارتر است.
- **مرکز TLS (از 1.2.0):** بخش جدا در پنل که گواهی پنل (دامنه،
  صادرکننده، صدور/انقضا و روزهای مانده، روش ACME و دامنه‌های گواهی)،
  فهرست مرکزی مقصدها و SNIهای Reality و فهرست مرکزی SNIهای AnyTLS و
  انتخاب فعلی هر کانفیگ را یک جا نشان می‌دهد. فهرست‌ها قابل ویرایش‌اند
  و حذف یک گزینه کانفیگ‌های موجود را خراب نمی‌کند. در فرم ساخت/ویرایش/
  گروهی، Hysteria2 و Trojan و TUIC منبع TLS را از مرکز انتخاب می‌کنند:
  **خودکار** (همان رفتار قبلی: گواهی پنل اگر SSL فعال باشد، وگرنه
  خودامضا با pin)، **گواهی پنل** (فقط گواهی دامنه؛ بدون SSL فعال صادقانه
  خطا می‌دهد) یا **خودامضا با pin** (همیشه خودامضا، با نام قابل انتخاب
  از فهرست مرکزی). مقصد Reality و SNI AnyTLS هم از همان فهرست‌های
  مرکزی انتخاب می‌شوند. انتخاب‌ها در داده کانفیگ ذخیره و در کانفیگ
  سرور و همه خروجی‌های اشتراک اعمال می‌شوند؛ مهاجرت امن است و SSL و
  کانفیگ‌های موجود دست نمی‌خورند.

**TLS Center (since 1.2.0):** a dedicated panel section showing the
panel certificate (domain, issuer, issued/expiry with days left, ACME
method, certificate domains), the central editable Reality
destination/SNI catalog and AnyTLS SNI catalog, and every config's
current TLS/SNI selection in one place. Removing a catalog entry never
breaks existing configs. In the create/edit/bulk forms, Hysteria2 and
Trojan and TUIC choose their TLS source from the center — **Auto** (the previous
behaviour), **Panel certificate** only (honest failure without active
SSL), or **Self-signed with pin** (name pickable from the central
catalog) — and Reality destinations / AnyTLS SNIs come from the central
catalogs. Choices are stored in the config data and applied to the
server config and every subscription output; migration is safe and
leaves existing SSL and configs untouched.

- **خروجی‌ها و مسیریابی (از 1.2.5):** بخش جدا در پنل (ناوبری کناری و
  موبایل، فارسی/انگلیسی، تیره/روشن) برای خروج سرور بدون دست‌کاری
  پروفایل و اشتراک فعلی کاربرها: خروجی مستقیم، زنجیره‌ای SOCKS5/HTTP
  و WARP روی WireGuard با کلید خصوصی/عمومی مقصد، آدرس و پورت Endpoint
  (پیش‌فرض `engage.cloudflareclient.com:2408`)، آدرس محلی IPv4/IPv6،
  Reserved و MTU قابل تنظیم؛ کلیدها از حساب WARP خودت می‌آید و کلید
  خصوصی و رمز پروکسی هیچ‌وقت به مرورگر برنمی‌گردد (خالی‌گذاشتن یعنی
  همان قبلی بماند). قوانین مسیریابی با هرکدام از دامنه‌های پسوندی،
  IP/CIDRها یا پروتکل‌های شناسایی‌شده
  (http/tls/quic/dns/bittorrent/ssh/rdp/ntp/stun) می‌خورند، می‌توانند
  به TCP یا UDP محدود شوند، به ترتیب بررسی می‌شوند و خروجی پیش‌فرض
  قابل انتخاب است. مقصد خصوصی بدون قانون صریح بسته می‌ماند و ذخیره
  فقط موتورهای پشتیبان را دوباره راه می‌اندازد. صادقانه در پنل:
  sing-box (Trojan/SS2022/TUIC/ShadowTLS/AnyTLS مشترک) و Xray
  (VLESS/WS/gRPC/VMess) همه‌چیز را اعمال می‌کنند؛ Hysteria2 زنجیره
  SOCKS/HTTP و قانون دامنه/IP/شبکه را اعمال می‌کند ولی WireGuard و
  شناسایی پروتکل ندارد (WARP روی آن مستقیم می‌شود)؛ AnyTLS تکی و SSH
  همیشه مستقیم می‌مانند و زنجیره HTTP ترافیک UDP را رد می‌کند. با
  تنظیم کارخانه (پیش‌فرض مستقیم، بدون قانون) کانفیگ هسته‌ها دقیقاً
  مثل 1.2.4 است.

**Outbounds & routing (since 1.2.5):** a dedicated FA/EN panel section
(sidebar + mobile nav, dark/light) for server egress without touching
existing profiles or subscriptions: direct, chained SOCKS5/HTTP, and
WARP over WireGuard with editable private/peer keys, endpoint host and
port (default `engage.cloudflareclient.com:2408`), local IPv4/IPv6
address, reserved bytes and MTU; keys come from your own WARP account
and secrets are write-only (empty keeps the stored value). Rules match
ANY of their domain suffixes, IPs/CIDRs or sniffed protocols
(http/tls/quic/dns/bittorrent/ssh/rdp/ntp/stun), can be restricted to
TCP or UDP, are tried in order, and fall through to a selectable
default outbound. Private destinations stay blocked unless a rule
explicitly routes them; saving restarts only supporting engines.
Honestly shown in the panel: sing-box (Trojan/SS2022/TUIC/ShadowTLS/
shared AnyTLS) and Xray (VLESS/WS/gRPC/VMess) apply everything;
Hysteria2 applies SOCKS/HTTP and domain/IP/network rules but has no
WireGuard or protocol sniffing (WARP falls back to direct there);
single AnyTLS and SSH always stay direct; HTTP chains reject UDP.
With factory settings the generated core configs are identical to 1.2.4.

In the panel (Settings → Domain & HTTPS) or the `tip-ui` menu (option 20),
enter your domain to serve the panel x-ui style at
`https://your-domain:panel-port/secret-path`; the bare domain never opens
the panel (443 serves subscriptions only) and the subscription page stays
at `https://your-domain/sub/...`. `publicHost` becomes that domain
automatically so subscription links are HTTPS too. A secret path is
generated and shown when none exists; set your own name in Settings or
`tip-ui` option 8; after changing it, the panel moves you to the new
address automatically. A "Restart panel" button in Settings and `tip-ui`
option 14 restarts only the panel service x-ui style and returns to the
same address (tunnels drop for a few seconds and reconnect). Default: **Caddy** (auto-installed) with
Let's Encrypt + auto-renewal, managed site file
`/etc/caddy/conf.d/anytls-panel.caddy`. Cloudflare DNS-01 via certbot is
available with an API token (stored on-server only, mode 600). ACME methods are explicit: Caddy automatically tries HTTP-01 (port 80) + TLS-ALPN-01 (port 443) and is the recommended, most reliable choice; Cloudflare DNS-01 needs no inbound port for issuance; certbot+nginx HTTP-01 is the fallback in the panel and tip-ui SSL submenu option 7 when Caddy is stuck. Requirements:
the domain **A** record points to this server and ports **80/443 plus the panel port** are open
in the server and provider firewalls. Certificate status/expiry is shown in
Settings and in `tip-ui` → SSL. **Port 443 is reserved for the HTTPS
subscription surface:** an AnyTLS config cannot also use 443. If a config is
on 443, edit it to a free port such as **8443** and update the TipPro
subscription before enabling SSL; since 1.0.7 SSL setup rejects such a
conflict before changing anything and never kills a process. IP certificates (SSL submenu option 6) are
short-lived via acme.sh; a domain is always the stable choice.

## Tailscale (از 1.2.7)

- **Tailscale (اختیاری):** در بخش خروجی‌ها یک outbound از نوع
  Tailscale بسازید: auth key فقط نوشتنی است (هرگز به مرورگر
  برنمی‌گردد و در لاگ/گزارش ماسک است)، hostname نود، آدرس Headscale
  (خالی = خود Tailscale)، exit node یا تبلیغ به‌عنوان exit node،
  accept-routes و مسیرهای تبلیغی. فقط روی موتورهای sing-box اعمال
  می‌شود و هر inbound به‌عنوان دستگاه جدا وارد tailnet می‌شود؛
  بازه `100.64.0.0/10` خودکار به همین endpoint مسیریابی می‌شود.

**Tailscale (since 1.2.7):** an optional outbound type: write-only
auth key (masked everywhere), node hostname, Headscale control URL
(empty = Tailscale SaaS), exit node or advertise-as-exit,
accept-routes and advertised routes; sing-box engines only, each
inbound joins the tailnet as its own device, and `100.64.0.0/10` is
routed to the endpoint automatically. (Plain WireGuard was removed
in 1.2.29 — blocked on Iranian paths; AmneziaWG is the kernel
protocol.)

## AmneziaWG (از 1.2.12)

- **AmneziaWG کرنلی:** نسخه مبهم‌سازی‌شده WireGuard روی اینترفیس مشترک
  جدا `tipawg0` با ابزار `awg`؛ هر کاربر peer جدا با کلید و IP داخلی
  اختصاصی خودش (پیش‌فرض پورت UDP ‏51821 و زیرشبکه `10.67.0.0/24`،
  قابل تنظیم در بخش AmneziaWG پنل همراه DNS و MTU و چرخش کلید سرور و
  پارامترها با رمز فعلی). پارامترهای مبهم‌سازی `Jc/Jmin/Jmax/S1/S2/
  H1-H4` هنگام ساخت کلید سرور تصادفی و معتبر تولید می‌شوند. زیر همان
  پروفایل و اشتراک واحد کاربر است: در اشتراک TipPro به‌صورت
  endpoint نوع `awg` می‌نشیند و فایل `.conf` و QR همان متن `.conf` را
  دارد؛ لینک مستقیم استانداردی برای AmneziaWG نیست و Clash هم آن را
  پشتیبانی نمی‌کند (در خروجی Clash حذف می‌شود، پروکسی جعلی ساخته
  نمی‌شود). شمارش ترافیک دقیق per-peer از کرنل است، پس سقف حجم و
  انقضا و غیرفعال‌کردن شخصی اعمال می‌شود. صادقانه: این موتور روی UDP
  است و ممکن است روی اینترنت ایران محدود باشد؛ **پورت UDP باید در
  فایروال ارائه‌دهنده باز باشد.** نصب‌کننده روی اوبونتو به‌صورت
  غیرکشنده `amneziawg-tools` و ماژول کرنلی را از PPA رسمی
  `ppa:amnezia/ppa` نصب می‌کند؛ اگر نشد پنل بالا می‌آید و گزارش
  تشخیصی نبود ابزار/ماژول را صادقانه نشان می‌دهد. تا ساخت اولین کاربر
  AmneziaWG هیچ کلید/پارامتر/اینترفیسی ساخته نمی‌شود. تست واقعی
  سرور/گوشی هنوز انجام نشده است.

**AmneziaWG (since 1.2.12):** obfuscated WireGuard on its own shared
kernel interface `tipawg0` (managed with `awg`); each user is a
separate peer with their own keys and tunnel IP (default UDP 51821,
`10.67.0.0/24`; port/subnet/DNS/MTU and key+parameter rotation live in
the panel's AmneziaWG section). Obfuscation parameters
`Jc/Jmin/Jmax/S1/S2/H1-H4` are generated randomly and validly with the
server key. It sits in the same unified profile/subscription as an
`awg` endpoint in the TipPro subscription, plus a `.conf` download
and QR of the same `.conf` text; there is no standard AmneziaWG share
link and Clash does not support it (omitted there, never faked).
Traffic counting is exact per peer from the kernel, so personal
cap/expiry/disable apply. Honestly: this engine is UDP and may be
restricted on Iranian networks — **open the UDP port in the provider
firewall**. The installer best-effort installs `amneziawg-tools` + the
kernel module from the official `ppa:amnezia/ppa` on Ubuntu; on failure
the panel still starts and diagnostics report the missing tool/module
honestly. No key/parameters/interface exist until the first AmneziaWG
user. Real server/phone testing is still pending.

## خروجی لوکیشن‌دار Tor/Psiphon (از 1.2.13)

- **Tor و Psiphon به‌عنوان outbound:** در بخش «خروجی‌ها و مسیریابی» خروجی
  Tor یا Psiphon با کشور خروجی (ISO) بسازید؛ حداکثر ۸ نمونه فعال از
  هرکدام. پنل برای هر نمونه استفاده‌شده یک sidecar محلی SOCKS5 فقط روی
  `127.0.0.1` (پورت تخصیصی سرور 19000 تا 19999) اجرا و مدیریت می‌کند؛
  نمونه استفاده‌نشده اجرا نمی‌شود. در فرم هر کانفیگ هم می‌شود خروجی/
  لوکیشن همان کانفیگ را انتخاب کرد (پیش‌فرض سراسری اگر انتخاب نشود)؛
  قوانین مسیریابی اول بررسی می‌شوند. روی sing-box/Xray/Hysteria2 اعمال
  می‌شود؛ AnyTLS تکی، SSH و AmneziaWG کرنلی همیشه مستقیم‌اند.
- **صادقانه:** این خروجی‌ها فقط TCP هستند و سرعتشان کمتر است؛ UDP رد
  نمی‌شود و هرگز پنهانی مستقیم نمی‌رود (قانون UDP به آن‌ها هشدار
  می‌گیرد). کشور Tor تضمینی نیست؛ وضعیت زنده، IP و کشور واقعی خروجی و
  دکمه تست در همان بخش نشان داده می‌شود. کانفیگ پایه Psiphon از 1.2.18 خودکار توسط پنل تأمین می‌شود و کاربر چیزی نمی‌چسباند (ربطی به VLESS ندارد)؛ چسباندن کانفیگ مخصوص فقط اختیاری و پیشرفته است. نصب‌کننده Tor را از ریپوی رسمی Tor Project و Psiphon
  رسمی پین‌شده با SHA256 را غیرکشنده نصب می‌کند؛ اگر نشد پنل بالا
  می‌آید و وضعیت «باینری نصب نیست» را صادقانه نشان می‌دهد.

**Tor/Psiphon location outbounds (since 1.2.13):** create a Tor or
Psiphon outbound with an exit country (max 8 active each); the panel
runs one local-only SOCKS5 sidecar per used instance (server-allocated
port 19000-19999) and each config can pick its own outbound/location
in its form (global default otherwise; routing rules still win first).
Applies on sing-box/Xray/Hysteria2; single AnyTLS, SSH and kernel
AmneziaWG stays direct. Honestly TCP-only and slower; UDP
never passes and is never silently sent direct, and the Tor country is
not guaranteed — live status, real exit IP/country and a test button
are shown in the Outbounds section. Since 1.2.18 the Psiphon base config is supplied automatically by the panel (nothing to paste, unrelated to VLESS); a custom base config is optional/advanced. The installer
best-effort installs Tor from the official Tor Project repo and the
official pinned Psiphon core (SHA-256 verified); failures warn loudly
and never block the panel.

## امنیت ورود، سقف دستگاه، پلن و CSV (از 1.2.14)

- **احراز هویت دومرحله‌ای ادمین (TOTP):** در **تنظیمات ← امنیت ورود**
  با رمز فعلی فعال می‌شود؛ راز فقط یک بار با QR و ورود دستی نشان داده
  می‌شود و بعد از تأیید کد شش‌رقمی ذخیره می‌شود. بعدش ورود اول رمز
  می‌خواهد و بعد کد شش‌رقمی برنامه احراز هویت (Google Authenticator و
  مانند آن). غیرفعال‌سازی رمز + کد تازه می‌خواهد. اگر گوشی/برنامه را
  گم کردید، روی سرور با root بزنید: `tip-ui totp-remove` (یا گزینه ۳۱
  منوی `tip-ui`) تا دومرحله‌ای حذف و مسدودی‌های ورود پاک شود. راز در
  هیچ API تنظیمات/لاگ/گزارشی نمی‌آید (فقط بکاپ کامل پنل برای ری‌استور
  نگهش می‌دارد).
- **نگهبان ورود:** ۵ ورود ناموفق از یک IP در ۱۵ دقیقه، آن IP را موقت
  مسدود می‌کند (۱۵ دقیقه و هر بار دوبرابر تا سقف ۲۴ ساعت؛ حتی رمز درست
  هم در مدت مسدودی جواب نمی‌گیرد). فهرست مسدودها و رفع مسدودی (با رمز
  فعلی) در همان بخش تنظیمات است.
- **سقف دستگاه هر کاربر:** در فرم کاربر/پروفایل (۰ = نامحدود). صادقانه:
  پنل برای بیشتر موتورها هویت دقیق هر اتصال را ندارد، پس IPهای متمایز
  دیده‌شده در ۲۴ ساعت اخیر (از دریافت اشتراک و endpointهای
  AmneziaWG) شمرده و روی کارت کاربر نشان داده می‌شود؛ عبور
  از سقف فقط هشدار است و هیچ مشتری‌ای قطع یا قفل نمی‌شود. NAT و IP
  مشترک و عوض‌شدن IP اینترنت موبایل می‌تواند عدد را بالا نشان دهد.
- **پلن ذخیره‌شده و CSV کاربران:** بخش «پلن‌ها و CSV» پلن (نام، حجم،
  مدت، سقف دستگاه، گروه) ذخیره می‌کند و با پیش‌نمایش قبل/بعد روی
  کاربرهای انتخابی یا یک گروه اعمال می‌کند (انقضا از لحظه اعمال شروع
  می‌شود؛ گروه خالی پلن یعنی پاک‌شدن گروه کاربر). خروجی CSV بدون هیچ
  رازی است (رمز و توکن اشتراک صادر نمی‌شود) و ورودی CSV هر ردیف را
  اعتبارسنجی و خطاها را ردیفی گزارش می‌کند؛ ستون‌های راز مثل
  `password` کل ورودی را رد می‌کنند و کاربر واردشده رمز تازه خودکار
  می‌گیرد.

**Login security, device limit, plans & CSV (since 1.2.14):** admin
TOTP two-factor (RFC 6238) is enabled in Settings → Login security
with the current password; the secret is shown once (QR + manual
entry) and stored only after a confirming code, sign-in then asks
for the six-digit code after the password, and disabling needs
password + a fresh code. Lost authenticator: run `tip-ui
totp-remove` as root on the server (menu option 31) to remove 2FA
and clear login blocks. The login guard blocks an IP after 5 failed
sign-ins in 15 minutes (15 min, doubling to a 24 h cap; even correct
credentials get 429 while blocked) with the block list and unblock
(password required) in Settings. The per-user device limit
(0 = unlimited) honestly counts distinct client IPs seen in the
last 24 h (subscription fetches, AmneziaWG endpoints)
across the profile and is warning-only — nobody is cut off; NAT,
shared IPs and mobile IP churn can inflate the count. The Plans &
CSV section stores named plans (traffic, duration, device limit,
group) and applies them to selected users or a group with a
before→after preview (expiry restarts at apply time; an empty plan
group clears the user's group). CSV export carries no secrets and
CSV import validates each row with per-row errors, rejects secret
columns outright, and always generates fresh credentials.

## API توکنی — Token API (از 1.2.6)

برای ربات تلگرام یا پنل فروش: در **تنظیمات ← API و توکن دسترسی** توکن
بسازید (ساخت و ابطال رمز فعلی پنل می‌خواهد). توکن خام (`tipui_…`) فقط
**یک بار** نشان داده می‌شود و روی سرور فقط هش SHA-256 آن ذخیره می‌شود؛
گم شد، باطلش کنید و تازه بسازید. دسترسی‌ها: `read` (وضعیت و فهرست‌ها،
بدون هیچ رازی) و `write` (ساخت/حذف/فعال/غیرفعال/تمدید کاربر و لینک
اشتراک؛ لینک اشتراک چون توکن اشتراک کاربر را دارد فقط با `write`
داده می‌شود). انقضای اختیاری به روز، حداکثر ۲۰ توکن، سقف پیش‌فرض
۱۲۰ درخواست در دقیقه برای هر توکن (با `TIP_API_RATE_LIMIT_PER_MIN`
قابل تنظیم) و ثبت همه عملیات در لاگ عملیات. API زیر همان مسیر مخفی
پنل است: نشانی پایه = آدرس پنل + `/api/v1` (در تنظیمات نشان داده
می‌شود) و روی سطح عمومی اشتراک (۴۴۳) باز نمی‌شود. تا وقتی توکنی
ساخته نشده API بسته است.

| متد و مسیر | دسترسی | کار |
|---|---|---|
| `GET /status` | read | نسخه، آپ‌تایم، آمار کلی و پروتکل‌ها |
| `GET /profiles` | read | فهرست پروفایل‌های کاربر (بدون توکن اشتراک) |
| `GET /configs?protocol=&status=&userGroup=&q=` | read | فهرست کانفیگ‌ها (بدون رمز/راز) |
| `GET /configs/:id` | read | یک کانفیگ |
| `POST /configs` | write | ساخت کاربر (همان بدنه فرم پنل؛ `sharedInboundId` هم پشتیبانی می‌شود) + لینک اشتراک در پاسخ |
| `DELETE /configs/:id` | write | حذف کاربر |
| `POST /configs/:id/enable` / `/disable` | write | فعال/غیرفعال (تکرارش بی‌اثر و امن است) |
| `POST /configs/:id/renew` | write | تمدید: `{addDays, addTrafficGB, resetTraffic}` |
| `GET /configs/:id/subscription` | write | لینک‌های اشتراک (صفحه/TipPro/sing-box/Clash/مستقیم) |

```bash
BASE="https://your-domain:2053/your-secret-path/api/v1"
TOKEN="tipui_…"   # توکنی که یک بار در تنظیمات دیدید
curl -s "$BASE/status" -H "Authorization: Bearer $TOKEN"
curl -s -X POST "$BASE/configs" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"remark":"ali","protocol":"anytls","port":8443,"sni":"cloudflare.com","trafficLimitGB":50,"expireDays":30}'
```

**Token API (since 1.2.6):** for a Telegram bot or reseller panel,
create a token in **Settings → API & access tokens** (creating/revoking
requires the current panel password). The raw token (`tipui_…`) is
shown **once**; only its SHA-256 hash is stored. Scopes: `read`
(status/lists, no secrets) and `write` (create/delete/enable/disable/
renew users and subscription links — links carry the user's sub token,
so they need `write`). Optional expiry in days, max 20 tokens, default
120 requests/minute per token (`TIP_API_RATE_LIMIT_PER_MIN` overrides),
every mutation audited. The API lives under the panel's secret base
path (base URL = panel address + `/api/v1`, shown in Settings) and
never on the public 443 subscription surface. With no token created,
the API is closed. Endpoints are the table above; errors are JSON
`{error, field?}` with 401 (bad/expired token), 403 (missing scope),
404, 409 (port conflict) and 429 (rate limit, `Retry-After` set).

## منوی ترمینال tip-ui — Terminal Menu (tip-ui)

با تایپ **`tip-ui`** در SSH سرور، منوی شماره‌دار انگلیسی (پیش‌فرض، چون
فارسی در ترمینال به‌هم‌ریخته دیده می‌شود) / فارسی با گزینه ۳۰ باز می‌شود؛
معادل منوی `x-ui` سنایی (MHSanaei/3x-ui) برای AnyTLS.
زیرفرمان‌های غیرتعاملی هم هست: `tip-ui status|update|backup|ssl [domain]|port|password|basepath|firewall|bbr|speedtest|ping|version|help`.

Typing **`tip-ui`** in server SSH opens the numbered English (default;
Persian renders garbled in many terminals) / Persian (option 30) menu —
the AnyTLS equivalent of the Sanaei `x-ui` menu
(MHSanaei/3x-ui). Non-interactive subcommands exist too (see above).

| x-ui (3x-ui) | tip-ui | توضیح / Note |
|---|---|---|
| 0 Exit | 0 خروج | |
| 1 Install | 1 نصب/تعمیر | کلون تازه + نصب‌کننده، حفظ داده |
| 2 Update | 2 آپدیت پنل | همان دستور یک‌خطی |
| 3 Update to Dev Channel | 3 آپدیت هسته AnyTLS | کانال dev نداریم؛ آپدیت پنل همیشه از آخرین main است، پس این گزینه هسته anytls-go را با چک‌سام به‌روز می‌کند |
| 4 Update Menu | 4 آپدیت منوی tip-ui | |
| 5 Legacy Version | 5 بازگشت به بکاپ قبلی | ریلیز نسخه‌بندی‌شده برای دانگرید نداریم؛ بازگشت از بکاپ واقعی است |
| 6 Uninstall | 6 حذف کامل | تأیید تایپی؛ بکاپ‌ها می‌مانند |
| 7 Reset Username & Password | 7 ریست نام کاربری و رمز | هش scrypt، بدون چاپ رمز (مگر ساخته‌شده) |
| 8 Reset Web Base Path | 8 مسیر مخفی پنل | API ادمین هم زیر مسیر می‌رود؛ اشتراک در ریشه می‌ماند |
| 9 Reset Settings | 9 ریست تنظیمات | کانفیگ/رمز/پورت دست نمی‌خورد |
| 10 Change Port | 10 تغییر پورت | |
| 11 View Current Settings | 11 تنظیمات و لینک فعلی | |
| 12 Start / 13 Stop / 14 Restart | 12 / 13 / 14 | |
| 15 Restart Xray | 15 ری‌استارت پروسس‌های AnyTLS | فقط فرزندهای پنل؛ پروسس غریبه کشته نمی‌شود |
| 16 Check Status | 16 وضعیت | |
| 17 Logs Management | 17 مدیریت لاگ | زنده/آخرین خطوط/پاک‌سازی journal |
| 18 Enable / 19 Disable Autostart | 18 / 19 | |
| 20 SSL Certificate Management | 20 مدیریت SSL و دامنه | زیرمنو: دامنه Caddy، حذف، تمدید، وضعیت/انقضا، دامنه‌ها، گواهی IP |
| 21 Cloudflare SSL | 21 گواهی Cloudflare DNS | |
| 22 IP Limit Management | 22 محدودیت IP و Fail2ban | جیل روی ورود ناموفق پنل |
| 23 Firewall Management | 23 فایروال ufw | نصب/فهرست/باز/حذف/فعال/غیرفعال/وضعیت |
| 24 SSH Port Forwarding | 24 فقط localhost / فوروارد SSH | bind پنل روی 127.0.0.1 |
| 25 PostgreSQL Management | 25 بکاپ و بازیابی داده | دیتابیس نداریم؛ داده JSON است و بکاپ/بازیابی معادل واقعی آن است |
| 26 Enable BBR | 26 BBR | فعال/غیرفعال + وضعیت واقعی کرنل |
| 27 Update Geo Files | 27 دامنه عمومی (publicHost) | AnyTLS مسیریابی geo ندارد؛ فایل geo بی‌معناست |
| 28 Speedtest by Ookla | 28 تست سرعت | با Cloudflare، بدون نصب اسکریپت شخص ثالث |
| 29 Librespeed | 29 تست پینگ و DNS | |
| — | 30 تغییر زبان منو | فارسی/English، ذخیره می‌شود |

## قالب لینک — Connection Format

```text
anytls://PASSWORD@HOST:PORT?sni=DOMAIN&insecure=1#REMARK
```

SNI تمیز اجباری است (پیش‌فرض‌ها: `cloudflare.com`، `speedtest.net`،
`yahoo.com`، `zoom.us`) و `insecure=1` همیشه در خروجی هست، چون گواهی
anytls خودامضاست و بدون این دو، TipPro/sing-box وصل نمی‌شود. اشتراک
TipPro مسیرمحور است: `/api/sub/<token>/hiddify`؛ اگر افزودن اشتراک
timeout داد، لینک مستقیم AnyTLS را در TipPro پیست کنید (fetch اشتراک
نیازمند رسیدن گوشی به پورت پنل است).

A clean SNI is required (presets: `cloudflare.com`, `speedtest.net`,
`yahoo.com`, `zoom.us`) and `insecure=1` is always emitted, because the
anytls certificate is self-signed and TipPro/sing-box cannot connect
without both. The TipPro subscription is path-based:
`/api/sub/<token>/hiddify`; if subscription import times out, paste the
direct AnyTLS link into TipPro (subscription fetch needs the phone to
reach the panel port).

## دستورهای سرویس — Service Commands

| Command | Description |
|---------|-------------|
| `tip-ui` | Interactive management menu (English default/Persian, options 0-30) |
| `tip-ui status` / `tip-ui update` / `tip-ui ssl` | Non-interactive subcommands |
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

## نسخه 1.2.14

امنیت ورود و مدیریت کاربر: احراز دومرحله‌ای TOTP ادمین (QR و راز دستی، تأیید هنگام فعال‌سازی، ورود با کد شش‌رقمی بعد از رمز، غیرفعال‌سازی با رمز+کد، بازیابی با `tip-ui totp-remove` گزینه ۳۱، راز ماسک در API/لاگ/گزارش)، نگهبان ورود (۵ شکست در ۱۵ دقیقه = مسدودی موقت IP با backoff دوبرابری تا ۲۴ ساعت، فهرست و رفع مسدودی در تنظیمات)، سقف دستگاه هر کاربر بر اساس IPهای دیده‌شده ۲۴ ساعت اخیر (فقط نمایش و هشدار، بدون قطع مشتری؛ محدودیت NAT/IP مشترک در UI نوشته شده) و پلن ذخیره‌شده با اعمال پیش‌نمایش‌دار روی کاربر/گروه + خروجی/ورودی CSV کاربران بدون راز با گزارش خطای ردیفی. محلی تست شده (۲۰۸ تست واحد، smoke ایزوله ۵۰ چک، اسکرین‌شات موبایل فارسی تیره/روشن سرریز صفر)؛ تست واقعی سرور/گوشی/شبکه ایران مانده است و چیزی روی سرور نصب یا پوش نشده است.

## نسخه 1.2.13

خروجی لوکیشن‌دار Tor/Psiphon (کشور خروجی، sidecar محلی SOCKS5 فقط روی 127.0.0.1 با پورت تخصیصی 19000-19999 و سقف ۸ نمونه فعال از هرکدام، فقط نمونه استفاده‌شده اجرا می‌شود؛ انتساب خروجی به هر کانفیگ، وضعیت زنده و IP/کشور واقعی و تست، هشدار صادقانه فقط TCP و کشور Tor تضمینی نیست؛ کانفیگ پایه Psiphon فقط نوشتنی؛ نصب غیرکشنده Tor از ریپوی رسمی و Psiphon رسمی پین‌شده با SHA256). محلی تست شده؛ تست واقعی سرور/گوشی مانده است.

## نسخه 1.2.12

موتور AmneziaWG روی اینترفیس کرنلی مشترک `tipawg0` (peer و IP داخلی جدا هر کاربر، شمارش دقیق per-peer، سقف/انقضای شخصی، پارامترهای مبهم‌سازی تصادفی معتبر، endpoint نوع `awg` در اشتراک واحد TipPro و `.conf`/QR؛ UDP و ممکن است روی اینترنت ایران محدود باشد و پورت UDP باید در فایروال ارائه‌دهنده باز باشد؛ نصب غیرکشنده ابزار و ماژول از PPA رسمی amnezia روی اوبونتو). محلی تست شده؛ تست واقعی سرور/گوشی مانده است.

## نسخه 1.2.7

WireGuard کرنلی روی اینترفیس مشترک `tipwg0` (peer و IP داخلی جدا هر کاربر، شمارش دقیق per-peer، سقف/انقضای شخصی، لینک/فایل/QR و endpoint در اشتراک واحد TipPro) و outbound اختیاری Tailscale روی sing-box با auth key ماسک‌شده، hostname/Headscale/exit node. با این نسخه نقشه s-ui تمام شد.

## نسخه 1.2.6

API توکنی برای ربات/پنل فروش: توکن فقط با هش ذخیره، اسکوپ خواندن/نوشتن، انقضا و ابطال، rate-limit و audit، زیر مسیر مخفی پنل.

## نسخه 1.2.5

خروجی‌های زنجیره‌ای SOCKS/HTTP و WARP و قوانین مسیریابی دامنه/IP/پروتکل با ماتریس صادقانه موتورها.

## نسخه 1.2.4

inbound مشترک چندکاربره، اشتراک خارجی و چند آدرس، اصلاح کش بررسی آپدیت و اصلاح ShadowTLS/TUIC روی سرور واقعی.

## نسخه 1.2.3

شروع انقضا از اولین استفاده، ریست خودکار حجم، گروه کاربر، کاربر آنلاین و آمار تفکیکی و بکاپ/ری‌استور داخل پنل.

## نسخه 1.2.2

موتور **ShadowTLS v3** روی هسته sing-box آمد: دست‌دهی TLS سایت واقعی (مقصد از کاتالوگ/اسکن SNI، پیش‌فرض www.microsoft.com) بازپخش می‌شود و داخلش Shadowsocks 2022 با کلید جدا و خودکار روی inbound فقط-لوکال است؛ زیر همان پروفایل واحد کاربر، با شمارش و سقف و انقضا و خروجی اشتراک واحد TipPro و sing-box و Mihomo.

## نسخه 1.2.1

موتور **TUIC** روی همان هسته sing-box آمد: در فرم ساخت/ویرایش/ساخت گروهی و «افزودن پروتکل به همین کاربر» انتخاب می‌شود؛ هر کاربر پروسس sing-box و پورت UDP جدا با UUID و رمز خودش دارد، TLS از مرکز TLS (خودکار/گواهی پنل/خودامضا با pin مثل Hysteria2 و Trojan)، ALPN ثابت `h3` و congestion control قابل انتخاب با پیش‌فرض `bbr` (گزینه‌های `cubic` و `new_reno`). شمارش nftables روی UDP، سقف حجم و قطع هنگام سقف و انقضا مثل بقیه؛ خروجی‌ها لینک `tuic://`، اشتراک گروهی یک پروفایل واحد TipPro کنار بقیه (AnyTLS پیش‌فرض selector می‌ماند)، sing-box و Mihomo/Clash و صفحه اشتراک کاربر. صادقانه در UI: TUIC روی UDP/QUIC است و اگر UDP اپراتور یا فایروال ارائه‌دهنده بسته باشد کار نمی‌کند؛ پورت UDP باید در فایروال سرور و ارائه‌دهنده باز باشد (`tip-ui` وضعیت و فایروال پورت UDP را نشان می‌دهد) و گزارش تشخیصی بدون راز می‌ماند.

## نسخه 1.2.0

**مرکز TLS و گواهی** آمد: بخش جدا در پنل (ناوبری کناری و موبایل) با گواهی پنل (دامنه SSL، صادرکننده، صدور/انقضا و روزهای مانده، روش ACME، دامنه‌های گواهی)، فهرست مرکزی قابل ویرایش مقصدها و SNIهای Reality و SNIهای AnyTLS با شمارش استفاده هر گزینه، و انتخاب فعلی TLS/SNI هر کانفیگ یک جا. Hysteria2 و Trojan در فرم ساخت/ویرایش/گروهی منبع TLS را انتخاب می‌کنند: خودکار (همان رفتار قبلی)، فقط گواهی پنل (بدون SSL فعال صادقانه خطا، بدون pin کهنه در خروجی) یا خودامضا با pin (حتی با SSL فعال، با نام از فهرست مرکزی و بازسازی گواهی هنگام تغییر نام). مقصد Reality و SNI AnyTLS از فهرست‌های مرکزی انتخاب می‌شوند؛ انتخاب‌ها در داده کانفیگ ذخیره و در کانفیگ سرور و همه خروجی‌های اشتراک (لینک مستقیم، sing-box/TipPro، Mihomo) اعمال می‌شوند. مهاجرت امن: SSL و کانفیگ و توکن اشتراک موجود دست نمی‌خورد و پیش‌فرض همان رفتار قبلی است.

## نسخه 1.1.9

اسم پنل **TipUI** شد (هدر، لاگین، صفحه اشتراک، گزارش تشخیصی، `tip-ui`، عنوان مرورگر و مستندات)؛ نام پروتکل AnyTLS سر جایش ماند و هویت TipsTopNetwork و لوگوی رسمی دست نخورد. هسته sing-box رسمی (SagerNet نسخه v1.14.9 با SHA-256 در نصب‌کننده) به‌عنوان موتور سرور اضافه شد: **Trojan** روی TCP/TLS (گواهی دامنه پنل اگر فعال باشد، وگرنه خودامضا با pin) و **Shadowsocks 2022** با روش 2022-blake3-aes-128-gcm روی TCP+UDP (کلید خودکار، شمارش nftables هر دو روی یک شمارنده). هر دو زیر همان کارت پروفایل و همان اشتراک واحد TipPro با لینک مستقیم و خروجی sing-box و Mihomo، شمارش و سقف و انقضا مثل بقیه. پورت SS2022 باید در فایروال ارائه‌دهنده برای TCP و UDP باز باشد.

## نسخه 1.1.8

خانواده Xray روی همان هسته کامل شد: VLESS WebSocket و VLESS gRPC و VMess، هرکدام پروسس و پورت TCP و UUID جدا با مسیر/نام سرویس مخفی، شمارش nftables و قطع هنگام سقف و انقضا مثل بقیه، زیر همان کارت پروفایل و همان اشتراک واحد TipPro با لینک مستقیم و خروجی sing-box و Mihomo. صادقانه در UI گفته شده این سه استتار TLS ندارند و Reality برای ایران انتخاب بهتر است. اسکن SNI مخصوص Reality دوطرفه شد (سرور TLS 1.3 و HTTP/2 را بررسی می‌کند، مرورگر مسیر ایران را) با رنگ‌بندی سبز/زرد/قرمز و انتخاب بهترین مقصد؛ چرخش حداقل سه مقصد با سه زیرکانفیگ Reality زیر همان پروفایل و گروه urltest در اشتراک کار می‌کند، چون هر inbound فقط یک dest دارد.

## نسخه 1.1.7

گروه‌بندی پروفایل در فهرست پنل: هر کاربر فقط یک کارت پروفایل دارد (مثل khodam.mobile) و همه پروتکل‌هایش (AnyTLS و VLESS Reality و SSH و Hysteria2 و موتورهای بعدی) ردیف‌های جمع‌وجور زیرمجموعه همان کارت‌اند، نه کارت جدا برای هر پروتکل تا پنل شلوغ نشود. اشتراک واحد، QR، مصرف کل، نزدیک‌ترین انقضا و وضعیت کلی روی کارت پروفایل است؛ افزودن پروتکل تازه، تمدید کل پروفایل و حذف کل پروفایل با تأیید روشن از داخل کارت انجام می‌شود و ویرایش/حذف/فعال‌غیرفعال هر پروتکل از ردیف خودش. جستجو و فیلتر و مرتب‌سازی و عملیات گروهی با مدل پروفایل کار می‌کنند و داده و اشتراک و پروسس‌های موجود دست نخورده‌اند.

## نسخه 1.1.6

هسته Xray رسمی (XTLS/Xray-core نسخه v26.11.9 با SHA-256 در نصب‌کننده) با VLESS Reality روی TCP اضافه شد: هر کاربر پروسس و پورت TCP جدا با UUID خودش، کلیدهای Reality و shortId امن خودکار، مقصد SNI تمیز با پیش‌فرض www.microsoft.com و اسکن صادقانه، flow از نوع xtls-rprx-vision، شمارش nftables و قطع هنگام سقف مثل بقیه و حضور کنار AnyTLS و Hysteria2 و SSH در همان یک پروفایل واحد TipPro با خروجی sing-box و Mihomo و لینک vless. قدم بعدی WebSocket و gRPC و VMess روی همان هسته Xray است، قدم‌به‌قدم.

## نسخه 1.1.5

موتور SSH (TCP) اضافه شد: برای هر کانفیگ یک sshd جدا روی پورت TCP خودش (جدا از SSH مدیریتی سرور)، حساب تونل بدون شل با قفل‌های امن (فقط فوروارد SOCKS، بدون TTY و فوروارد معکوس)، شمارش nftables و قطع هنگام سقف مثل بقیه و حضور کنار AnyTLS و Hysteria2 در همان یک پروفایل واحد TipPro با خروجی sing-box و Mihomo و لینک ssh. نصب‌کننده openssh-server را نصب می‌کند و پورت TCP کانفیگ باید در فایروال سرور و ارائه‌دهنده باز باشد. صادقانه: SSH روی TCP است و گیر UDP ایران را ندارد، ولی UDP را رد نمی‌کند. قدم بعدی خانواده Xray قدم‌به‌قدم است: اول VLESS Reality، بعد WebSocket و gRPC و VMess.

## نسخه 1.1.4

Hysteria2 مبهم‌سازی Salamander گرفت (پیش‌فرض روشن، رمز جدا خودکار، برای کانفیگ‌های موجود یک‌بار با مهاجرت فعال می‌شود) و پرش پورت UDP (بازه پورت + فاصله پرش، redirect در nftables تا شمارش و سقف حجم روی کل بازه کار کند، بازکردن بازه در ufw). همه خروجی‌ها (لینک hysteria2، اشتراک گروهی TipPro/sing-box، Mihomo/Clash) هر دو را حمل می‌کنند و هر دو پروتکل همچنان در یک پروفایل واحدند. بازه UDP باید در فایروال ارائه‌دهنده سرور هم باز شود؛ این‌ها شانس اتصال روی مسیرهای UDP محدودشده را بیشتر می‌کنند ولی تضمین اتصال در ایران نیست.

## نسخه 1.1.3

برای Hysteria2 دیگر فیلد SNI اختیاری نیست؛ بخش «گواهی پنل» دامنه SSL فعال را نشان می‌دهد و اس‌ان‌آی همان دامنه گواهی است. نسخه هسته anytls-go در گزارش تشخیصی درست خوانده می‌شود و دکمه «افزودن پروتکل دوم» روی کارت تک‌پروتکلی برجسته است. گزارش تشخیصی وضعیت محلی ss/ufw پورت UDP را نشان می‌دهد و صریح هشدار می‌دهد که این باز بودن فایروال ارائه‌دهنده/VPS را ثابت نمی‌کند؛ UDP باید آنجا هم جداگانه باز باشد.

## نسخه 1.1.1

گروه چندپروتکلی: AnyTLS و Hysteria2 یک کاربر در یک اشتراک کنار هم‌اند؛ دکمه «افزودن پروتکل دوم» روی کارت کانفیگ، هشدار و تأیید هنگام تبدیل پروتکل در ویرایش، اصلاح سطح لاگ Hysteria2 و نمایش صادقانه گواهی دامنه/pin.

## نسخه 1.1.0

- شاخه چندپروتکلی، قدم ۱: **Hysteria2** کنار AnyTLS. در فرم ساخت/ویرایش/گروهی پروتکل انتخاب می‌شود؛ کانفیگ‌های قبلی AnyTLS می‌مانند.
- باینری رسمی HyNetworks/hysteria نسخه v2.14.1 با SHA-256 در نصب‌کننده pin شده؛ هر کاربر پروسس و پورت UDP جدا، شمارش واقعی nftables روی UDP، سقف حجم و قطع هنگام سقف.
- خروجی‌ها: لینک `hysteria2://`، sing-box کامل ضدنشست، Mihomo/Clash، اشتراک TipPro و صفحه اشتراک کاربر. اسکن SNI مخصوص AnyTLS است.
- پورت UDP کانفیگ Hysteria2 باید در فایروال سرور و ارائه‌دهنده باز باشد (گزینه فایروال در `tip-ui`).

## نسخه 1.0.9

- اشتراک TipPro دیگر به `dns-bootstrap` ارجاع نمی‌دهد؛ TipPro بخش DNS را هنگام وارد کردن دور می‌اندازد و قبلاً با خطای «domain resolver not found: dns-bootstrap» رد می‌شد. فرمت sing-box کامل برای پیست دستی سر جایش است.
- قدم‌های زنده صدور SSL مثل x-ui در پنل و `tip-ui`: بررسی DNS، سایت پروکسی، درخواست ACME و چالش، انتظار صدور با تایمر واقعی، نصب روی پنل و اشتراک و بررسی نهایی، همراه لاگ قابل کپی و صادرکننده/تاریخ صدور/انقضا/دامنه‌های گواهی.
