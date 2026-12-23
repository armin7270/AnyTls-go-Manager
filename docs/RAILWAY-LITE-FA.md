# TipUI سبک روی Railway

نسخه شخصی (آرمین + مادر)، نه فروش. با `TIPUI_LITE=railway` فقط یک
اینباند مشترک ثابت **VLESS Reality** روی هسته **Xray** می‌ماند؛ هر کاربر
credential جدا دارد. UDP و پروتکل‌های sing-box (AnyTLS، ShadowTLS،
SS2022، TUIC، Hysteria2، AmneziaWG، SSH، Tor/Psiphon) و شمارش nft در
این حالت غیرفعال‌اند. بدون این متغیر، پنل کامل بدون تغییر است.

## دیپلوی
1. پلن Hobby در Railway (Free می‌خوابد).
2. سرویس از این ریپو با `Dockerfile` ریشه.
3. Volume با mount path ‏`/data`.
4. متغیرها: `TIPUI_LITE=railway`، `DATA_DIR=/data`، `PANEL_BIND=0.0.0.0`
   (در Dockerfile پیش‌فرض‌اند). `PORT` را Railway می‌دهد؛ دستی ست نکن.
5. Generate Domain برای پنل HTTPS.
6. فقط یک TCP Proxy روی پورت داخلی `8443` (`TIPUI_LITE_PORT`). اشتراک
   خودکار از `RAILWAY_TCP_PROXY_DOMAIN` و `RAILWAY_TCP_PROXY_PORT` استفاده می‌کند.
7. رمز اولیه در لاگ Railway چاپ می‌شود؛ ورود اول و تغییر فوری رمز.
8. دو کاربر جدا بساز و اشتراک را در TipPro با سایت واقعی تست کن.

محدودیت: Railway فقط یک پورت TCP عمومی و بدون UDP ورودی است؛ شمارش
دقیق ترافیک/آنلاین مثل سرور اصلی نیست. هم‌زیستی دامنه HTTPS و TCP Proxy
روی یک سرویس باید در اکانت واقعی تست شود.
