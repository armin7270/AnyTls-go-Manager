# TipUI سبک روی Railway

نسخه شخصی (آرمین + مادر)، نه فروش. با `TIPUI_LITE=railway` فقط یک
اینباند مشترک ثابت **VLESS Reality** روی هسته **Xray** می‌ماند؛ هر کاربر
credential جدا دارد. UDP و پروتکل‌های sing-box (AnyTLS، ShadowTLS،
SS2022، TUIC، Hysteria2، AmneziaWG، SSH، Tor/Psiphon) و شمارش nft در
این حالت غیرفعال‌اند. بدون این متغیر، پنل کامل بدون تغییر است.

## دیپلوی
1. پلن Hobby در Railway (Free می‌خوابد).
2. لینک نصب خودکار (متغیرها پیش‌فرض پر می‌شوند، چیزی وارد نکن):
   https://railway.com/new/template?template=https%3A%2F%2Fgithub.com%2Farmin7270%2FAnyTls-go-Manager&envs=TIPUI_LITE,DATA_DIR,PANEL_BIND&TIPUI_LITEDefault=railway&DATA_DIRDefault=/data&PANEL_BINDDefault=0.0.0.0
   یا سرویس از این ریپو با `Dockerfile` ریشه.
3. Volume با mount path ‏`/data`.
4. هیچ متغیری وارد نکن؛ `TIPUI_LITE=railway`، `DATA_DIR=/data`، `PANEL_BIND=0.0.0.0`
   در Dockerfile و لینک نصب پیش‌فرض‌اند. `PORT` را Railway می‌دهد؛ دستی ست نکن.
5. Generate Domain برای پنل HTTPS.
6. فقط یک TCP Proxy روی پورت داخلی `8443` (`TIPUI_LITE_PORT`). اشتراک
   خودکار از `RAILWAY_TCP_PROXY_DOMAIN` و `RAILWAY_TCP_PROXY_PORT` استفاده می‌کند.
7. نام کاربری ادمین `armin` است؛ رمز امن اولیه فقط یک بار در لاگ Railway چاپ می‌شود؛ ورود اول و تغییر فوری رمز.
8. کاربرهای `armin` و `maman` خودکار روی اینباند مشترک ساخته می‌شوند (حذفشان برنمی‌گرداند)؛ اشتراک را در TipPro با سایت واقعی تست کن.

محدودیت: Railway فقط یک پورت TCP عمومی و بدون UDP ورودی است؛ شمارش
دقیق ترافیک/آنلاین مثل سرور اصلی نیست. هم‌زیستی دامنه HTTPS و TCP Proxy
روی یک سرویس باید در اکانت واقعی تست شود.
