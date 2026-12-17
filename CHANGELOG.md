# Changelog — تغییرات

## 1.0.1 — 2026-12-17

### فارسی

- خروجی ضدنشست برای Hiddify/sing-box و Clash/Mihomo: کانفیگ کامل با DNS از راه دور داخل تونل، مسیریابی نهایی از پروکسی، بدون rule مستقیم ایران، مدیریت صادقانه IPv6 و UDP. لینک AnyTLS به‌تنهایی DNS و مسیریابی را کنترل نمی‌کند؛ راهنمای قدم‌به‌قدم Hiddify در صفحه اشتراک و مودال اشتراک اضافه شد.
- لاگ زنده داخل پنل: لاگ پنل و پروسس‌های AnyTLS با فیلتر سطح/منبع، توقف/ادامه، پاک‌کردن نما، کپی، اشتراک‌گذاری و دانلود فایل. رمز کانفیگ، توکن اشتراک/نشست و IP کاربر خودکار ماسک می‌شوند.
- گزارش تشخیصی یک‌کلیکه: نسخه پنل/هسته، وضعیت پروسس‌ها، شمارش ترافیک، خروجی عمومی سرور با منبع، DNS و IPv4/IPv6 سرور، خطاهای اخیر پاک‌سازی‌شده و چک‌لیست ضدنشست؛ بدون رمز و توکن.
- آپدیت روی همان سرور: نصب‌کننده داده موجود را حفظ و پیش از جایگزینی بکاپ می‌گیرد؛ ساخت دوباره سرور لازم نیست.

### English

- Anti-leak exports for Hiddify/sing-box and Clash/Mihomo: full configs with remote DNS inside the tunnel, final route via proxy, no direct-Iran rules, and honest IPv6/UDP handling. An AnyTLS link alone does not control DNS or routing; a step-by-step Hiddify guide was added to the subscription page and share modal.
- Live logs inside the panel: panel and AnyTLS process logs with level/source filters, pause/resume, clear view, copy, share and file download. Config passwords, subscription/session tokens and client IPs are masked automatically.
- One-click diagnostic report: panel/core versions, process status, traffic accounting, server egress with its source, server DNS and IPv4/IPv6, redacted recent errors and an anti-leak checklist; no passwords or tokens.
- Update on the same server: the installer preserves existing data and backs it up before replacing code; rebuilding the server is not required.

## 1.0.0 — 2026-12-17

### فارسی

- امنیت: هش رمز ادمین با scrypt و مهاجرت خودکار هش‌های قدیمی (PBKDF2/SHA-256/متن ساده) هنگام ورود موفق؛ حذف رمز پیش‌فرض و کانفیگ‌های دمو؛ تغییر اجباری رمز در اولین ورود؛ محدودیت تلاش ورود (۵ تلاش ناموفق در ۱۵ دقیقه)؛ نشست ۱۲ ساعته؛ حداقل رمز ادمین ۱۰ کاراکتر.
- ذخیره‌سازی: نوشتن اتمیک، مجوز ۶۰۰ روی فایل داده و ۷۰۰ روی پوشه، بکاپ چرخشی خودکار (حداکثر ۷ نسخه) و بازیابی از بکاپ هنگام خرابی فایل داده.
- پروسس‌ها: پنل دیگر پروسس غریبه‌ای را که پورت کانفیگ را اشغال کرده نمی‌کشد؛ وضعیت `failed` با دلیل روشن و تلاش مجدد با فاصله ۵ دقیقه.
- شمارش واقعی ترافیک با شمارنده‌های nftables (ورودی + خروجی هر پورت)، تاریخچه مصرف و انقضای خودکار حجمی/زمانی. بدون nft یا مجوز کافی، وضعیت صادقانه «در دسترس نیست» نمایش داده می‌شود و عدد ساختگی ساخته نمی‌شود.
- امکانات جدید: ساخت گروهی کانفیگ، عملیات گروهی (فعال/غیرفعال/حذف/تمدید)، برچسب و یادداشت، لینک اشتراک عمومی با قالب‌های JSON/AnyTLS/Sing-Box/Clash و چرخش توکن اشتراک، دامنه عمومی (publicHost)، لاگ حسابرسی، خروجی/ورودی بکاپ، بررسی و اعمال آپدیت با بکاپ و بازگشت دستی، هشدار انقضا و مصرف بالا.
- آمار واقعی سرور: CPU و شبکه بر اساس اختلاف نمونه‌برداری، دیسک با statfs، نسخه واقعی anytls-go از خود باینری.
- دانلود ZIP و install.sh فقط با احراز هویت؛ اطلاعات عمومی سیستم بدون IP.
- نصب: بررسی SHA-256 بسته anytls-go v0.0.13، بکاپ باینری قبلی، نصب nftables، حفظ داده موجود هنگام نصب مجدد، CLI با گزینه‌های update/backup/rollback و ماسک رمز در خروجی وضعیت.

### English

- Security: scrypt admin password hashing with automatic migration of legacy hashes (PBKDF2/SHA-256/plaintext) on successful login; no default password or demo configs; forced password change on first login; login rate limiting (5 failures / 15 min); 12-hour sessions; minimum 10-character admin password.
- Storage: atomic writes, 600 data file / 700 data directory permissions, rotating backups (max 7) and recovery from backup on data corruption.
- Processes: the panel never kills a foreign process occupying a config port; it reports `failed` with a clear reason and retries with 5-minute backoff.
- Real traffic accounting with nftables counters (in + out per port), usage history, and automatic time/volume expiry. Without nft or sufficient permission the status honestly reports "unavailable" instead of inventing numbers.
- New features: bulk config creation, bulk actions (enable/disable/delete/renew), tags and notes, public subscription links (JSON/AnyTLS/Sing-Box/Clash) with token rotation, publicHost setting, audit log, backup export/import, update check/apply with backup and manual rollback, expiry and high-usage warnings.
- Real server stats: CPU and network from sampling deltas, disk via statfs, actual anytls-go version read from the binary.
- ZIP and install.sh downloads require authentication; public system info exposes no IP.
- Installer: SHA-256 verification of the anytls-go v0.0.13 package, previous-binary backup, nftables package, existing data preserved on reinstall, CLI update/backup/rollback options, passwords masked in status output.
