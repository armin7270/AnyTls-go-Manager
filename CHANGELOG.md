## 1.2.60 — 2026-12-26
- **Railway lite سبک‌تر برای پلن رایگان:** Psiphon پیش‌فرض خاموش و اختیاری شد (`TIPUI_LITE_PSIPHON=1`) تا رم نیم‌گیگ رایگان هدر نرود؛ قوانین ضدسوءاستفاده (تورنت، پورت‌های ایمیل/اسکن، آی‌پی‌های خصوصی) در هسته فعال شد تا اکانت Railway بن نشود.
- **ورودی دوم WS روی دامنه پنل:** VLESS-WS با مسیر مخفی تصادفی ذخیره‌شده روی Volume از همان دامنه HTTPS پنل رد می‌شود و در اشتراک هر کاربر کنار Reality می‌آید؛ بدون TCP Proxy هم کار می‌کند و Reality گزینه دوم می‌ماند.
- **سقوط پلکانی کانفیگ Xray:** کانفیگ با باینری واقعی تست می‌شود و اگر بخشی شناخته نشد همان حذف می‌شود (WS، بعد Psiphon، بعد فقط Reality)؛ برگشت خودکار به آخرین کانفیگ سالم و نگهبان ۳۰ ثانیه‌ای هسته اضافه شد. قوانین block در کانفیگ یکپارچه دیگر حذف نمی‌شوند.
- **پنل مخفی و صفحه فریب در lite:** مسیر مخفی پنل خودکار ساخته و روی Volume ذخیره می‌شود و ریشه دامنه صفحه «Site under maintenance» نشان می‌دهد؛ ریجن واقعی Railway در پنل و لاگ دیده می‌شود و نبود Volume هشدار روشن دارد. سند `docs/RAILWAY-LITE-FA.md` برای پلن رایگان (خواب سرویس، انتخاب‌نشدن ریجن ویرجینیا) به‌روز شد. پنل کامل بدون تغییر است.

## 1.2.59 — 2026-12-23
- Railway lite: block UDP/QUIC to AI+Meta domains before direct, forcing TCP via Psiphon US (Muse app Connection error fix); other UDP stays direct.

## 1.2.58 — 2026-12-23

- **دامنه‌های زیرساخت Meta در مسیر Psiphon نسخه سبک Railway:** اپ Muse فقط روی `meta.ai` نیست و ترافیک اصلی‌اش از دامنه‌های Meta/Facebook/Instagram/WhatsApp رد می‌شود؛ این دامنه‌ها (و `googleapis.com` برای Gemini) به مسیر Psiphon US اضافه شدند تا دیگر از IP دیتاسنتری Railway نروند. بقیه ترافیک مستقیم و سریع می‌ماند و پنل کامل بدون تغییر است.

## 1.2.57 — 2026-12-23

- **Psiphon آمریکا داخل نسخه سبک Railway:** دامنه‌های هوش مصنوعی (ChatGPT/Claude/Gemini/Meta AI/Perplexity و بقیه) از Psiphon US رد می‌شوند چون IP دیتاسنتری Railway را رد می‌کنند؛ بقیه ترافیک مستقیم و سریع از Railway می‌رود. اگر Psiphon پایین باشد ترافیک هوش مصنوعی به IP ردشده نشت نمی‌کند. پنل کامل بدون تغییر است.

## 1.2.56 — 2026-12-23

- **پاک‌سازی نهایی رابط سبک Railway:** راهنمای ساخت کاربر، دکمه و بخش AmneziaWG، بخش به‌روزرسانی خودکار تنظیمات و بخش‌های پیشرفته در حالت lite مخفی شدند؛ فقط VLESS Reality دیده می‌شود. عدد RAM داشبورد در کانتینر از سقف cgroup خوانده می‌شود. پنل کامل بدون تغییر است.

## 1.2.55 — 2026-12-23

- **پاک‌سازی متن رابط سبک Railway:** اشاره‌های باقی‌مانده AnyTLS/sing-box/AmneziaWG/WireGuard از متن راهنما، بخش TipPro اشتراک، صفحه عمومی اشتراک و داشبورد در حالت lite حذف و با متن VLESS Reality جایگزین شدند. پنل کامل بدون تغییر است.

- **رابط سبک Railway:** در حالت lite فقط VLESS Reality در فرم ساخت کاربر/اینباند، ویرایش پروفایل و کارت کاربر دیده می‌شود؛ All و پروتکل‌های UDP/sing-box و تب sing-box اشتراک مخفی‌اند و داشبورد به‌جای لوکیشن آماده‌نیست Direct نشان می‌دهد. برچسب دکمه فعال/غیرفعال اینباند هم روشن شد. پنل کامل بدون تغییر است.
- **Railway صفر-ورودی:** لینک Deploy با `VARDefault` اصلاح شد (قبلاً `VARDesc` بود و مقدارها پر نمی‌شدند)؛ کاربرهای `armin` و `maman` در اولین بوت lite خودکار روی اینباند مشترک VLESS Reality ساخته می‌شوند و حذفشان آن‌ها را برنمی‌گرداند؛ نام کاربری ادمین lite پیش‌فرض `armin` و رمز امن اولیه فقط یک بار در لاگ Railway چاپ می‌شود. هیچ متغیر یا کاربری لازم نیست دستی وارد شود.

## 1.2.52 — 2026-12-23

- **نسخه سبک Railway:** با `TIPUI_LITE=railway` پنل فقط Xray و یک اینباند مشترک ثابت VLESS Reality دارد (پورت داخلی 8443، شناسه جدا برای هر کاربر) و اشتراک از `RAILWAY_TCP_PROXY_DOMAIN/PORT` ساخته می‌شود؛ UDP و sing-box و پروتکل‌های وابسته به آن، SSH، AmneziaWG، لوکیشن Tor/Psiphon و شمارش nft در حالت سبک غیرفعال‌اند. بدون این متغیر، پنل کامل مثل قبل است.
- **Dockerfile و صفحه نصب Railway:** `Dockerfile` (Node 22، dist پیش‌ساخته، فقط Xray با SHA256 پین‌شده، `DATA_DIR=/data`)، `railway.json`، راهنمای `docs/RAILWAY-LITE-FA.md` و صفحه نصب `docs/railway-install.html` اضافه شد.

## 1.2.51 — 2026-12-23

- **نویز پروب SSH از «آخرین خطا» و خطاهای اخیر گزارش تشخیصی حذف شد:** خط `kex_exchange_identification: read: Connection reset by peer` آدرس همتا ندارد و فیلتر 1.2.50 آن را نمی‌گرفت؛ حالا این فرم و banner/preauth داخلی حذف می‌شوند، ولی خطای واقعی بیرونی (دست‌دادن TLS تروجان از IP عمومی، خطای احراز ShadowTLS، رمز اشتباه SSH) همچنان دیده می‌شود.
- **شمارش آنلاین دیگر با ترافیک پروب باد نمی‌کند:** پروب سلامت پنل روی همه کانفیگ‌ها چندصد بایت می‌شمرد و همه کاربرها آنلاین دیده می‌شدند. قانون‌های شمارش nftables حالا loopback را کنار می‌گذارند (قانون‌های قدیمی هم هنگام استارت اصلاح می‌شوند و شمارنده حفظ می‌شود) و دلتای کوچک پروب/اسکن در همگام‌سازی نه مصرف و نه traffic1h و نه آنلاین/اولین‌استفاده حساب نمی‌شود؛ ترافیک واقعی همچنان دقیق شمرده می‌شود.

## 1.2.50 — 2026-12-23

- **لاگ‌ها در گوشی دسترس‌پذیر شد:** نوار پایینی موبایل شش‌تایی شد و «لاگ‌ها» به آن اضافه شد (قبلاً پنج‌تایی بود و دکمه منوی کشویی هم در گوشی مخفی بود، پس بخش لاگ زنده و «گزارش تشخیصی برای آنا» اصلاً از گوشی قابل رسیدن نبود). از بخش تنظیمات هم هر دو ورودی مستقیم دارند.
- **کپی و ذخیره در گوشی و HTTP:** کپی لاگ و گزارش تشخیصی روی HTTP ساده هم کار می‌کند (جایگزین textarea وقتی `navigator.clipboard` نیست و نتیجه واقعی کپی بررسی می‌شود)؛ ذخیره گزارش با دانلود blob مطمئن شد (قبلاً لغو فوری URL می‌توانست دانلود موبایل را قطع کند).
- **گزارش تشخیصی دیگر نویز پروب داخلی را «آخرین خطا» نشان نمی‌دهد:** خطاهای EOF/ریست TLS و SSH از 127.0.0.1 که از پروب سلامت خود پنل می‌آیند از آخرین خطا و خطاهای اخیر حذف شدند؛ خطای واقعی (مثل bind) همچنان دیده می‌شود.
- **سبک‌سازی RAM:** نیم‌فضای V8 کوچک‌تر در سرویس (`--max-semi-space-size=2`)، برش دسته‌ای بافر لاگ و حذف ساخت تکراری نمای AmneziaWG در گزارش تشخیصی؛ بدون حذف هیچ امکاناتی.

## 1.2.49 — 2026-12-23

- **صفحه سفید «افزودن کاربر جدید» در پنل تازه بدون SSL اصلاح شد:** فرم ساخت کاربر هنگام بازشدن `crypto.randomUUID` صدا می‌زد که روی HTTP ساده (پنل با IP، قبل از فعال‌شدن SSL) وجود ندارد و کل پنل سفید می‌شد. حالا UUID با روش سازگار با HTTP ساخته می‌شود.
- **برچسب دکمه:** «کانفیگ جدید» شد «افزودن کاربر جدید» (Add new user).

## 1.2.48 — 2026-12-23

- **گزارش تشخیصی پورت واقعی گوش‌دادن پنل را نشان می‌دهد:** با HTTPS دامنه، پنل روی بک‌اند داخلی 127.0.0.1 است و Caddy پورت عمومی را دارد؛ خودآزمایی دیگر پورت تنظیمات (مثلاً 3000) را چک نمی‌کند و FAIL الکی نمی‌دهد. پورت گوش‌دادن، پورت تنظیمات و HTTPS عمومی جدا گزارش می‌شوند.
- **خط مسیر مخفی با آدرس ورود یکی شد:** دیگر هم‌زمان «تنظیم شده /n***» و «تنظیم نشده (ریشه)» دیده نمی‌شود.

## 1.2.47 — 2026-12-23

- **ریست نام کاربری/رمز از SSH (tip-ui) واقعاً اعمال می‌شود:** پنل در حال اجرا تغییر خارجی فایل داده را جذب می‌کند و دیگر روی ذخیره بعدی (حتی ذخیره ورود ناموفق) برنمی‌گرداند؛ tip-ui هم قبل از تغییر رمز سرویس را متوقف و بعدش روشن می‌کند و سشن‌های قدیمی باطل می‌شوند.
- **پنل صفر دیگر خالی نیست:** نصب تازه و پنل خالی موجود، ۱۲ اینباند پیش‌فرض Direct (همه پروتکل‌های All) می‌گیرند تا از اولین ورود بتوان کاربر/کانفیگ ساخت؛ پنل‌های دارای کانفیگ دست نمی‌خورند و حذف بعدی اینباندها آن‌ها را برنمی‌گرداند.

## 1.2.46 — 2026-12-21

- **عین خروجی Google Stitch:** سایدبار چسبیده تمام‌قد، هدر چسبان بلوردار با دو اورب FA/تم، برچسب «ورودی‌ها»، برند TipsTopNetwork / TipUI Panel، ناوبری پایینی پنج‌تایی گوشی، سطوح تخت نیمه‌شفاف و فونت Vazirmatn؛ بدون تغییر رنگ/چیدمان/متن/عنصر و بدون حذف امکانات.

## 1.2.45 — 2026-12-21

- **چیدمان واقعی Google Stitch:** داشبورد عین پیش‌نمایش تأییدشده شد
  (بنر و گوی قدیمی حذف، چهار کارت آمار کاربر/آنلاین/کانفیگ/ورودی،
  دونات CPU/RAM، نمودار ترافیک ۲۴ ساعت، چیپ لوکیشن‌ها و فعالیت‌های
  اخیر با داده واقعی)، منو شش‌تایی شد و بخش‌های پیشرفته زیر تنظیمات
  گروه‌بندی شدند بدون حذف هیچ امکاناتی. کش سرویس‌ورکر نسخه‌دار شد تا
  آپدیت بلافاصله دیده شود.

## 1.2.44 — 2026-12-21

- **طراحی Google Stitch اعمال شد:** هر ۲۱ صفحه تأییدشده (روشن/تیره،
  فارسی/انگلیسی، گوشی/تبلت/دسکتاپ/Android TV) با توکن‌های خود استیچ:
  روشن آبی‌خاکستری ملایم `#ECF2FA` و کارت `#F2F6FC` (نه سفید اغراق‌شده)،
  تیره سرمه‌ای عمیق `#071124`، کارت شیشه‌ای برآمده شعاع ۲۲، دکمه قرصی
  براق آبی `#0057C0→#1D6FE8`، نارنجی `#F97316` برای چرخش SNI و فوکوس
  ریموت TV، سایدبار ۲۵۶ و ناوبری قرصی، تبلت سایدبار آیکونی ۷۶، گوشی
  ناوبری شناور پایینی و فرم تک‌ستونه. لوگوی دو قله روی دیسک سرمه‌ای و
  وردمارک کامل TipsTopNetwork حفظ شد. قانون کارایی ماند: بدون
  backdrop-blur روی کارت‌ها (فقط ناوبری گوشی ۸px و مودال ۳px) تا
  اسکرول روان بماند. همه امکانات، شمارش جدا کاربر/کانفیگ، اسکن و
  چرخش SNI با تیک و پینگ و «گزارش تشخیصی برای آنا» دست نخوردند.

## 1.2.43 — 2026-12-21

- **شمارش کاربر درست شد:** «کاربران فعال» دیگر کانفیگ‌ها را نمی‌شمارد؛
  کاربر = پروفایل یکتا (180 کانفیگِ 5 پروفایل = 5 کاربر فعال، آنلاین هم
  یکتا). داشبورد، API آمار و گزارش تشخیصی هم‌معنا شدند؛ شمارش کانفیگ جدا ماند.
- **پنل سبک‌تر (رم/CPU):** هسته‌های sing-box و Xray به‌جای یک پروسس برای هر
  پروفایل، یک پروسس سراسری برای همه پروفایل‌ها شدند (5 پروفایل: از 9 هسته
  به 2 هسته). همگام‌سازی ترافیک 60 ثانیه و فقط تعمیر شمارنده گمشده،
  watchdog هر 45 ثانیه، ذخیره شمارنده‌ها تجمیعی هر 5 دقیقه، JSON فشرده،
  سقف heap نود 160MB و پولینگ داشبورد سبک‌تر. پورت/اعتبار/اشتراک دست نخورد.

## 1.2.42 — 2026-12-21

- Installer never runs npm/build on the server (OOM `Killed` on 956MB): panel ships prebuilt in `dist/` (server fully bundled, no node_modules needed), installer verifies `dist/SHA256SUMS` before stopping the panel and aborts untouched if missing/corrupt. Staging/rollback/trap kept.

# Changelog — تغییرات

## 1.2.41 — 2026-12-21

- **نصب‌کننده دیگر پنل را خوابیده رها نمی‌کند:** قبلاً آپدیت اول سرویس
  پنل را می‌خواباند و بعد npm و build می‌گرفت؛ روی سرور ۱ گیگی هر
  خطایی وسط کار (کمبود حافظه، شبکه، بسته‌شدن ترمینال) اسکریپت را
  می‌کشت و پنل خوابیده می‌ماند و Caddy خطای 502 می‌داد. حالا build
  اول در staging و در حالی انجام می‌شود که پنل قبلی هنوز بالاست؛
  فقط بعد از build موفق پنل لحظه‌ای خوابانده و فایل‌ها جابه‌جا
  می‌شوند و اگر باز هم خطایی بعد از خواباندن رخ دهد، نصب‌کننده
  خودش پنل را دوباره روشن می‌کند و لاگ را نشان می‌دهد.

## 1.2.40 — 2026-12-21

- **فرمت‌های استاندارد اشتراک برای روتر:** خروجی‌های تازه `raw`
  (لینک هر کانفیگ در یک خط)، `base64` و `router` (همان base64،
  آماده دادن به پنل روتر به‌عنوان لینک اشتراک)، `singbox-router`
  (JSON مینیمال فقط outbounds، بدون DNS/TUN/route/selector و بدون
  endpoint سفارشی AmneziaWG که پارسرهای سخت‌گیر روتر ردش می‌کردند)
  و `clash-router` (YAML قابل‌حمل فقط proxies/groups/rules، بدون
  TUN/DNS/sniffer). انتخاب فرمت و کپی لینک اشتراک روتر به پنجره
  QR و صفحه عمومی اشتراک اضافه شد. خروجی TipPro دست نخورده ماند.
  لینک Hysteria2 با پورت پرشی دیگر authority نامعتبر
  `host:port-range` ندارد و بازه در `mport` می‌آید؛ نام‌های تکراری
  Clash یکتا شدند.

## 1.2.39 — 2026-12-21

- **دکمه «گزارش تشخیصی برای آنا»:** در صفحه لاگ زنده، گزارش با یک لمس
  کپی، ذخیره (فایل متنی)، اشتراک یا پیش‌نمایش می‌شود. گزارش شامل
  نسخه پنل و هسته‌ها، سرور و سیستم‌عامل، آخرین اقدام‌ها و نقطه گیر،
  آخرین خطا با کد و ساعت دقیق، شبکه و IP خروجی و پینگ، تنظیمات با
  راز پوشیده، نتیجه خودآزمایی و تعداد اینباند/کانفیگ به تفکیک
  پروتکل است؛ بدون رمز، توکن، UUID، کلید و مسیر مخفی.

## 1.2.38 — 2026-12-21

- **اصلاح فرم گوشی + اسکن و چرخش SNI در Reality:** فرم ویرایش اینباند
  روی گوشی دیگر به‌هم نمی‌ریزد (فیلدها تک‌ستونه تمام‌عرض، سلکت‌ها
  هم‌عرض اینپوت، برچسب‌ها بدون هم‌پوشانی، دکمه ذخیره چسبان بالای
  ناوبری پایینی)؛ فارسی و انگلیسی، روشن و تیره. در ساخت/ویرایش
  اینباند Reality اسکن SNI برگشت: کنار هر SNI پینگ دقیق سرور و
  مرورگر (ms) نوشته می‌شود و هرکدام تیک انتخاب دارد (انتخاب همه/لغو
  همه). اعمال چرخشی و اعمال خودکار SNI چرخشی با بازه دقیقه‌ای فقط
  روی SNIهای تیک‌خورده می‌چرخد و مقصد Reality هسته و اشتراک همه
  کاربرهای اینباند را با همان پورت و اعتبارنامه به‌روز می‌کند؛ بعد
  از چرخش اشتراک را در TipPro به‌روز کنید.

## 1.2.37 — 2026-12-21

- **حالت روشن ملایم‌تر و اسکرول روون‌تر:** سفیدی اغراق‌شده حالت روشن
  به آبی-خاکستری/یخی طبیعی تبدیل شد (پس‌زمینه و کارت شیشه‌ای رنگ‌دار
  به‌جای سفید خالص). کندی اسکرول و جابه‌جایی پنل اصلاح شد: بلور
  شیشه‌ای از همه کارت‌ها حذف شد، پس‌زمینه گرادیانی دیگر ثابت نیست تا
  هنگام اسکرول دوباره رنگ نشود، سایه‌ها سبک‌تر شدند و انیمیشن‌های
  سنگین حذف/ارزان شدند؛ ظاهر پریمیوم و حالت تیره حفظ شد.

## 1.2.36 — 2026-12-21

- **برابری با سنایی (3x-ui) + طراحی پریمیوم ریسپانسیو + PWA:** طبق
  قانون ابرمجموعه‌بودن، امکانات باقی‌مانده سنایی به TipUI آمد و
  طراحی تأییدشده پریمیوم (روشن/تیره، نور و هایلایت نورانی،
  رنگ‌های زنده) برای هر چهار صفحه گوشی، تبلت، اندروید TV و
  دسکتاپ ریسپانسیو شد: اینباندهای MTProto و HTTP/SOCKS و
  Dokodemo-door و TUN، ترنسپورت‌های mKCP و HTTPUpgrade و XHTTP،
  فالبک تک‌پورت، لودبالانسر، قالب سفارشی اشتراک و ربات مدیریت
  پنل. چندسرور/نود طبق تصمیم قبلی آرمین همچنان آرشیو است و نام و
  لینک برند نسخه اصلی برنگشته است. راهنمای کامل:
  [docs/SANAEI-1236-FA.md](docs/SANAEI-1236-FA.md).
- **PWA قابل‌نصب:** مانیفست (`TipUI TipsTopNetwork`، تم
  `#0A1F44`، حالت standalone، آیکون‌های ۱۹۲/۵۱۲ و maskable) و
  سرویس‌ورکر کش‌اول فقط برای پوسته ثابت برنامه (HTML/JS/CSS/
  فونت/آیکون). مسیرهای `/api` و `/sub` هرگز کش نمی‌شوند تا داده
  پنل، اعتبارنامه و لینک اشتراک همیشه تازه از شبکه بیاید. نصب
  روی گوشی از منوی مرورگر («افزودن به صفحه اصلی»/Install app)؛
  برای نصب PWA معمولاً HTTPS لازم است.
- **صداقت تست:** این نسخه محلی ساخته و تست شده است؛ نصب روی
  سرور و تست واقعی گوشی/شبکه ایران هنوز انجام نشده و تا تأیید
  آرمین «حل‌شده قطعی» نیست. اتصال واقعی هر پروتکل/ترنسپورت تازه
  فقط با ترافیک واقعی ثابت می‌شود، نه با سبز بودن بیلد.

- **Sanaei (3x-ui) parity + premium responsive design + PWA**:
  under the superset rule the remaining Sanaei features landed in
  TipUI, and the approved premium design (light/dark, luminous
  highlights, vivid colours) is responsive across phone, tablet,
  Android TV and desktop: MTProto, HTTP/SOCKS, Dokodemo-door and
  TUN inbounds, mKCP / HTTPUpgrade / XHTTP transports, one-port
  fallback, load balancer, custom subscription template and the
  panel management bot. Multi-server/nodes stay archived per
  Armin's earlier decision, and no upstream brand name or link
  returned. Full guide: [docs/SANAEI-1236-FA.md](docs/SANAEI-1236-FA.md).
- **Installable PWA**: web manifest (`TipUI TipsTopNetwork`,
  theme `#0A1F44`, standalone display, 192/512 + maskable icons)
  and a cache-first service worker for the static app shell only
  (HTML/JS/CSS/fonts/icons). `/api` and `/sub` are never cached,
  so panel data, credentials and subscription links always come
  fresh from the network. Install from the browser menu ("Add to
  Home screen" / Install app); PWA install normally needs HTTPS.
- **Honest test status**: built and tested locally; server
  install and real phone/Iran-network testing are still pending
  and nothing here is "definitely fixed" until Armin confirms.
  Real connectivity of every new protocol/transport is proven by
  real traffic only, never by a green build.

## 1.2.35 — 2026-12-21

- **Inbounds section (Sanaei-style)**: all inbounds are now created
  and edited in their own «اینباندها / Inbounds» section — list with
  protocol, transport, port(s), egress location, status, user/online
  counts and traffic; create (protocol, auto or fixed shared port,
  Direct/Tor/Psiphon egress, SNI/host, WS path, gRPC service, obfs,
  port hopping, TLS source), edit (fields propagate to every client,
  credentials/tokens/counters preserved), enable/disable (stops the
  cores and leaves subscriptions), clone, delete (blocked with the
  client list until detach is confirmed), per-inbound client list
  and traffic reset, per-client traffic reset and IP limit.
- **Migration**: historical per-user twins are grouped into template
  inbounds by protocol + egress location + SNI. Only a membership
  stamp is added — ports, credentials, subscription tokens and
  traffic counters are untouched, so live subscriptions keep working
  without a refresh. A fixed port on an inbound makes future members
  share one listening port with per-client credentials; existing
  clients are never moved silently.
- **User inbound dropdown**: creating a user (All) and editing a
  user now carry a dropdown multi-select of all inbounds with
  «انتخاب همه / لغو همه» (Select all / Deselect all), default all
  enabled. The subscription contains exactly the selected inbounds;
  adding/removing a selection creates/removes only that membership.
  Sales users receive the enabled default inbound set (location
  inbounds follow the sales-settings locations), falling back to
  the historical All flow when no templates exist.

## 1.2.34 — 2026-12-21

- **Edit users/profiles after creation**: until now only one member
  config could be edited at a time and the profile card had no edit,
  so renaming a user or changing expiry/volume/device cap meant
  editing every protocol twin by hand. The profile card and table
  now have «ویرایش کاربر / Edit user»: rename, traffic limit, expiry
  days/date, device cap, user group, notes, tags, externalRef,
  enable/disable, the protocol set and the Tor/Psiphon location set
  in one save. `PATCH /configs/:id/profile` (PUT alias) applies the
  shared fields to every member, creates only missing protocol/
  location twins on unique ports and deletes only removed ones, in
  one core batch; subscription token, credentials, ports and
  traffic counters of staying members are preserved. Refresh the
  subscription in TipPro after changing protocols or locations.
- `PATCH /configs/:id` now aliases the existing single-config PUT
  edit (remark, port with unique-port validation, SNI/host fields,
  expiry/volume, enable/disable via toggle); credentials are never
  silently rotated.

## 1.2.33 — 2026-12-20

- **Port numbers are unique panel-wide (TCP/UDP)**: the allocator only
  avoided same-transport clashes, so a profile could hold AnyTLS
  20000-20400/tcp while Hysteria2 hopped 20000-20099/udp, TUIC sat on
  20100/udp and another profile's Hysteria2 on 20400/udp — ambiguous
  counting/firewall/diagnostic and a bind accident waiting to happen.
  `portConflict` is now transport-blind (hop ranges and ShadowTLS
  inner ports included), and migration `1.2.33-unique-ports` moves
  only later colliders to free ports, keeping Hysteria2/TUIC and
  every credential/subscription token; refresh subscriptions once
  after updating so clients learn the moved ports.
- **Honest process status**: diagnostic uptime no longer resets on
  every core reconcile, a running process no longer shows its stale
  exit error, and a no-reason start of an already-running
  Hysteria2/sshd/AmneziaWG instance no longer stop+respawns it (and
  bumps its restart counter) when another profile is created or
  activated.

## 1.2.32 — 2026-12-19

- **Fast profile delete/disable/enable**: deleting an All profile with
  locations (44 configs) took ~1–2 minutes, especially while the phone
  was connected, and looked like it never finished. Root cause: the
  bulk action deleted members sequentially and every member delete
  re-synced all traffic counters (nft setup + counter list per config,
  ~14k nft execs) and fully reconciled its consolidated core
  (sing-box reload wait / Xray restart per member). Now bulk actions
  batch consolidated cores (one reconcile per profile family, in
  parallel), sync traffic once, and run nft/ufw rule removal as a
  parallel cleanup batch; nft setup/counter keys and `ufw status` are
  cached for 30s with invalidation on teardown/read failure. Sales
  enable/disable/renew, outbound-settings restarts, expiry rebuilds
  and add-all-protocols use the same batching. Local smoke (44-config
  profile, active client streams): delete 37.7s → 2.6s, no
  orphan ports/processes, the other profile keeps running, deleted
  subscription token returns 404.

## 1.2.31 — 2026-12-19

- **Subscription URL compatibility with the hidden panel path**: a
  subscription link copied from the panel address bar carries the
  secret path (`<secret>/api/sub/:token/...`) and used to 404 on the
  admin router, so the phone kept a stale profile (still showing
  removed WireGuard). The subscription handler is now registered on
  the admin router too, so hidden-path and root subscription URLs
  behave identically (same token auth, rate limit and formats; wrong
  token still a uniform 404). No other admin route becomes public.

## 1.2.30 — 2026-12-19

- **Sales API for the Telegram bot / sales site** (external-sales
  branch): a dedicated `sales` token scope (separate from read/write;
  shown once, stored hashed, revocable/rotatable in Settings) and
  versioned endpoints under `/api/sales/v1`: list plans, create a sold
  profile from a saved plan (or explicit days/volume/device cap),
  status, renew (remaining days preserved, volume added),
  disable/enable. Lookup by external reference (bot order / telegram
  id); idempotency keys on create/renew so bot retries never
  double-create or double-extend; rate limiting and audit entries
  (no secrets). Sold profiles get the standard All multi-protocol
  subscription; Tor/Psiphon location twins are an admin setting in
  Settings → Sales API (default direct-only, cap 4, for 1GB RAM).
- Ready 1/3/6/12-month plans are seeded only when the admin has none
  (migration `1.2.30-sales-api`); prices stay in bot/site.
- Backup export no longer carries API tokens (even hashed) or the
  idempotency ledger. Integration guide: `docs/SALES-API-FA.md`.

## 1.2.29 — 2026-12-19

- **Plain WireGuard removed completely** (Armin's order: it is blocked
  on Iranian paths and was never wanted; AmneziaWG is the only kernel
  protocol). Gone everywhere: create/edit/All protocol option, panel
  menu section, `/api/wireguard` settings/rotate routes, subscription
  endpoint/link/`.conf`/QR/Clash entries, diagnostic section,
  nftables counting for `tipwg0`, installer `wireguard-tools` setup,
  and UI strings. AmneziaWG is untouched (same interface, port,
  peers, obfuscation, subscription endpoint).
  - Migration `1.2.29-remove-wireguard`: stored plain-WireGuard
    configs and settings are deleted on upgrade; the `tipwg0`
    interface, its nftables table and config files are cleaned up
    best-effort at startup. Old backups containing plain-WireGuard
    rows import with those rows skipped, never resurrected.
  - Refresh subscriptions in TipPro after updating: the plain
    WireGuard entry disappears, the AmneziaWG entry is unchanged.
  - Chained WARP egress (sing-box `wireguard` outbound) and Tailscale
    are separate features and stay.

## 1.2.28 — 2026-12-19

- **Dead location/UDP entries fixed**: on the live server every
  ShadowTLS/Shadowsocks location entry, TUIC entry and WireGuard
  showed health X and opened nothing when selected, while direct
  AnyTLS/VLESS/Hysteria2 carried traffic.
  - TUIC/Hysteria2 no longer get Tor/Psiphon location twins: the
    exits are TCP-only SOCKS and can never carry their UDP payload.
    Existing TUIC/Hysteria2 twins are removed by migration; direct
    entries, ports and credentials are untouched.
  - WireGuard/AmneziaWG peer endpoints and the TUIC server are now
    emitted as the server's public IPv4 literal instead of the panel
    domain. TipPro resolves peer/server domains through plain direct
    DNS before any tunnel exists; on filtered paths that lookup fails
    and the handshake never leaves the phone. TUIC keeps its TLS
    server_name, so certificate validation is unchanged.
  - Location inbounds route TCP via Tor/Psiphon and fall back to
    direct server egress for UDP (client DNS/QUIC relay), instead of
    dying with `UDP is not supported by outbound`; the UI states this
    honestly. SS2022/ShadowTLS entries no longer pin `network: tcp`,
    and the ShadowTLS inner inbound accepts UDP relay too.
  - ShadowTLS handshake dial to the SNI host now always goes direct,
    never via the location exit (that reset the handshake live).
    User traffic to that one SNI domain on a location inbound also
    goes direct — stated tradeoff.
  - SS2022/ShadowTLS/Trojan subscription entries use plain streams
    instead of client multiplex; server inbounds accept both.
  - Diagnostic report now shows per-peer WireGuard/AmneziaWG last
    handshake and rx/tx with a verdict (no-handshake = UDP blocked
    by provider firewall or filtered on the path, with alternate
    port guidance; handshake-no-traffic = NAT/DNS/MTU).

## 1.2.27 — 2026-12-19

- **Consolidated cores for 1GB servers**: one sing-box + one Xray
  process per user profile (sharded at 48 inbounds) instead of one
  Go process per config instance. Two All profiles with Tor/Psiphon
  locations previously spawned ~76 tunnel processes on a 956MB
  server; RAM filled, cores died with `spawn EAGAIN`, and several
  inbounds never started. The same layout now runs 14 tunnel
  processes (2 sing-box + 2 Xray + 8 Hysteria2 + 2 sshd; Hysteria2
  stays per-instance for port hopping/QUIC tuning, WireGuard/
  AmneziaWG are kernel interfaces). Ports, credentials, location
  detours and nftables per-port counting are unchanged; sing-box
  reloads on SIGHUP without dropping live connections, Xray
  restarts only its own profile group. AnyTLS now always runs on
  the consolidated sing-box core, so location egress applies to it
  too. Spawn concurrency is bounded, EAGAIN/ENOMEM retries with
  backoff, and Go cores get a soft heap cap.
- **WireGuard/AmneziaWG sync false positive fixed**: interface
  existence is read from sysfs (no spawn), so resource exhaustion
  can no longer make the panel's own live `tipwg0`/`tipawg0` look
  absent and report a bogus "UDP port already in use" sync failure.
- **Honest status + resources**: the core badge counts distinct
  inbounds (shared/consolidated members no longer force a permanent
  "partially running"), RAM usage uses MemAvailable instead of
  counting page cache as used, and the diagnostic report now carries
  RAM available/swap/panel RSS, tunnel process count by core, failed
  config count and EAGAIN count with a low-memory warning.

## 1.2.26 — 2026-12-19

- **TipPro subscription Invalid entries fixed (TUIC + AmneziaWG)**:
  reproduced against TipPro Android 1.0.4's actual core (Hiddify
  sing-box fork, sing-box 1.13 base) including its config-builder
  round-trip. TUIC carried `network: ["tcp","udp"]`; the builder
  re-marshals that as the string `"tcp\nudp"`, which fails re-parse
  (`unknown network`) and showed as Invalid — the field is now
  omitted (tcp+udp is the default). AmneziaWG emitted obfuscation
  `jc/jmin/jmax/s1/s2` as strings (core schema: integers; h1–h4 stay
  strings) and the peer key as `pre_shared_key` (awg schema spells
  it `preshared_key`, unlike WireGuard) — both fixed, so the awg
  endpoint now imports as a real AmneziaWG endpoint in TipPro
  instead of Invalid. WireGuard's endpoint schema was already valid
  in that core; no change. Refresh the subscription once after
  updating; the Invalid entries should disappear (a ping X on a
  UDP/location entry is a network/health-check result, not Invalid).

## 1.2.25 — 2026-12-18

- **WireGuard peer sync fixed on Ubuntu (AppArmor)**: Ubuntu's
  AppArmor profile for `/usr/bin/wg` only allows reading config files
  under `/etc/wireguard`, so `wg syncconf` on the panel data-dir copy
  failed with `fopen: Permission denied` even as root (live 1.2.24
  diagnostic: interface existed, peers never synced, AmneziaWG fine
  through the same code path). Production now writes
  `/etc/wireguard/tipwg0.conf` atomically (dir 0700, file 0600 —
  secrets not weakened), removes the stale data-dir copy after a
  clean sync, and status/diagnostic report the real link state plus
  `sync=ok/FAILED` with the sync error instead of interface
  existence alone.
- **ShadowTLS inner multiplex**: the loopback Shadowsocks inbound
  now enables multiplex (like Trojan/SS2022) and the subscription
  pair requests h2mux, so clients that inject mux into Shadowsocks
  outbounds (TipPro/Hiddify) no longer break inside ShadowTLS;
  plain clients still work. Verified with real sing-box traffic
  (direct + Tor/Psiphon location detour, mux and plain). The inner
  loopback port is now allocated collision-free against public and
  other inner ports, and public configs can no longer take it.
  Refresh the subscription once after updating.
- **Tor exit probe fallback**: an HTTP 429 (or IP-less answer) from
  the first exit-check host now falls through to the fallback host
  and is reported as provider rate-limiting, not exit failure. Tor
  control-port queries (bootstrap/NEWNYM) now use the real +500
  control port instead of the stale +1000.

## 1.2.24 — 2026-12-18

- **TipPro branding**: the panel client is now TipPro, so every
  customer-facing text, button and guide in the panel, subscription
  page, diagnostic report and `tip-ui` menu says **TipPro**
  («افزودن به TipPro» / "Add to TipPro"). Technical compatibility is
  preserved: the deep-link scheme and the legacy `tipclient`/`hiddify`
  subscription paths keep working, and a `tippro` format alias (plus
  `tipPro` link field) was added alongside.

## 1.2.23 — 2026-12-18

- **Collapsible profile configs**: configs/engines under each user
  profile are collapsed by default behind a show/hide button, so the
  page stays short; one click expands them.
- **All locations at once, no count limit**: location rotation now
  takes every Tor/Psiphon location the admin added (checkboxes, all
  selected by default) and twins every supported protocol per
  location beside Direct — e.g. 4 Tor + 4 Psiphon = 8 location
  entries per protocol. `locationRotation: true` / add-protocol All
  use all locations; legacy single-id field still works.

## 1.2.22 — 2026-12-18

- **All protocols in one create**: the create form gains an
  "All — every protocol" option that builds all 13 protocols for one
  user at once (own free port + generated credential each, one
  profile/subscription), and profile cards gain "All — missing
  protocols + location" to complete an existing user in one tap.
- **Location rotation (Direct + Tor/Psiphon)**: beside the direct
  entry of every location-capable protocol (VLESS family, VMess,
  Trojan, SS2022, TUIC, ShadowTLS, Hysteria2) a twin inbound egresses
  via one chosen Tor/Psiphon location, so the subscription carries
  e.g. "Trojan · Direct" and "Trojan · Tor DE" side by side for the
  user to pick/rotate. Single AnyTLS, SSH and kernel WireGuard/
  AmneziaWG cannot egress via a location and honestly stay direct.
  Default on in the create form when a location outbound exists;
  can be switched off per create.

## 1.2.21 — 2026-12-18

- **Tor control port no longer steals config ports**: SOCKS 19000-19499,
  control +500 (19500-19999), all inside the reserved sidecar range;
  the old +1000 landed Tor's control port on 20000 (the AnyTLS port,
  live diagnostic 1.2.20). Config ports 19000-19999 are now rejected,
  and the panel's own tor/psiphon sidecars are recognised as ours.
- **Psiphon region always servable**: only regions Psiphon really has
  servers in are selectable; stored/entered regions without servers
  (e.g. FI) migrate automatically to the nearest available region
  (FI -> SE, unknown -> NL) instead of hanging in "starting" forever.

## 1.2.20 — 2026-12-18

- **Psiphon no longer exits every ~5 minutes**: the core's default
  EstablishTunnelTimeout halted it (code 0) whenever no tunnel was up
  yet, and the restart loop reset server-list progress each cycle
  (live diagnostic: exits at 5-minute intervals, never connected).
  Now `EstablishTunnelTimeoutSeconds: 0` (panel supervises, core
  keeps trying), one tunnel pool, no extra HTTP proxy, and the real
  diagnostic notice (candidate count for the region, warning text)
  is surfaced in status/logs instead of a bare "notice Info".
- **Tor exit check hysteresis**: a single slow probe (15s timeout)
  marked a live US exit degraded. Probes now get 45s + a fallback
  host, a measured-good exit stays ready through 2 failures, and
  after 3 the panel requests fresh circuits (NEWNYM). Torrc tuning:
  faster circuit builds, IPv4-only, no disk churn; exit country
  stays strictly pinned.
- **AnyTLS port occupant identified**: the panel now finds who
  actually listens on a busy port (/proc inode → owner). Its own
  core binary pointing at this panel/port is reclaimed even when the
  cmdline shape differs from the old exact marker; a foreign holder
  is named (process + PID) in the error and never killed.
- **anytls-go version no longer "unknown"**: the binary has no
  -version flag, so install.sh records the pinned version next to
  it and diagnostics read it when the process is not running.
- **Every engine tuned**: install.sh enables BBR+fq, big UDP socket
  buffers, TCP Fast Open and larger queues by default; Xray gets
  sockopt (Fast Open/keepalive) + policy buffer; sing-box inbounds
  get tcp_fast_open, Trojan/SS2022 get h2mux multiplex (client
  matches), TUIC gets 0-RTT both ends; Hysteria2 gets bigger QUIC
  flow-control windows + ignoreClientBandwidth; SSH gets fast AEAD
  ciphers, UseDNS no, MaxStartups headroom; client profile gets
  xudp packet encoding (Reality), gRPC ping/idle timeouts, warn log
  level, cache file and independent DNS cache.

## 1.2.19 — 2026-12-18

- **Not tied to any datacenter, IP, domain or country**: audited the
  panel source for hardcoded server identity. The only leftovers were
  guide texts saying "Netherlands server" — now "your own server"
  (FA/EN, diagnostic checklist included). A fresh install detects the
  target server's public IP itself, starts with an empty publicHost
  and no SSL, and works on any Ubuntu 22.04/24.04 x64/arm64 box with
  the one-line installer:
  `curl -fsSL https://raw.githubusercontent.com/armin7270/AnyTls-go-Manager/main/install.sh | bash`
- **Backup restore on a new server**: the certificate does not travel
  inside a backup, so an imported "active" SSL state is downgraded to
  "pending" with a clear next step (point the domain DNS to this
  server, then Check status or re-issue SSL), an old-IP publicHost is
  cleared so links use the new server IP, and serverIp is replaced
  with the freshly detected one. Keeping the same domain and moving
  its DNS remains the normal migration path.

## 1.2.18 — 2026-12-18

- **Psiphon base config is now automatic**: the panel supplies a
  built-in base config (public placeholder channel/sponsor IDs +
  Psiphon's public signed remote server list) and the core fetches
  current server entries itself. The admin pastes nothing; the old
  mandatory field confused users (a VLESS config was pasted into
  it). Pasting a custom base config remains optional/advanced and
  the UI now says so in FA/EN.
- **Psiphon ListenInterface fix**: it is an interface name, not an
  IP; `127.0.0.1` made the official core die with "no such network
  interface" (verified locally against the pinned binary). Now
  `lo`, loopback only.

## 1.2.17 — 2026-12-18

- **Panel version alignment fix**: `PANEL_VERSION` in
  `server/core.ts` was left at 1.2.15 while `package.json` moved
  to 1.2.16, so a correctly updated panel kept reporting itself
  as 1.2.15 in the UI, API and diagnostic report. Both are now
  1.2.17 and a regression test fails if they ever diverge again.

## 1.2.16 — 2026-12-18

- **Location exits always run (real-server report 1.2.15)**: an
  enabled Tor/Psiphon outbound now starts immediately, used or not.
  The old used-only rule left a freshly created exit down with
  "Not used yet" and overwrote the test result on the next
  reconcile, so the measured exit IP/country never stayed visible.
  Test wait raised to 90s for a cold Tor bootstrap.
- **Orphaned core recovery**: when a config port is occupied, the
  panel now reclaims it from its OWN orphaned core left by a
  previous panel run (pid file + cmdline marker, with a /proc
  cmdline scan fallback for pre-1.2.16 orphans) and retries.
  Foreign occupants are still never killed. Fixed stop SIGKILL
  escalation (`child.killed` is true right after `kill()`).

## 1.2.15 — 2026-12-18

- **Tor location outbound crash fix (real-server report 1.2.14)**:
  root cause was permissions — the panel data dir is root-owned mode
  700, so Tor dropped to the `debian-tor` user could not even
  traverse it and exited instantly with code 1 in a restart loop.
  Tor instances now live in a dedicated tree
  (`/var/lib/anytls-panel/tor/<id>`, parents 711, instance owned by
  debian-tor, existing files re-owned) when dropping privileges.
- Sidecar restart backoff is now honoured by reconcile (repeated
  reconciles no longer bypass it and respawn in a tight loop), and
  the exit reason + panel log + diagnostic report carry the last
  real stderr line (e.g. the permission error) instead of a bare
  "exited (code 1)". Diagnostic location-outbound lines now include
  state reason and measured exit IP/country, so a down Psiphon says
  why (missing base config / binary / connecting).
- AmneziaWG/TUIC/WireGuard unchanged: AWG interface stays down until
  the first peer is created; TUIC/WireGuard remain (UDP may be
  restricted on Iranian networks).

## 1.2.14 — 2026-12-18

- **Admin two-factor (TOTP, RFC 6238)**: enable in Settings → Login
  security with the current password; the secret is shown exactly
  once (QR + manual entry) and only stored after a confirming
  six-digit code. Sign-in then asks for the code after the password
  (missing code is not counted as a failure; wrong/replayed codes
  are; ±1 step window, replay protection via last used step).
  Disabling needs password + a fresh code and closes other sessions.
  Recovery with server access: `tip-ui totp-remove` (menu option 31)
  removes TOTP and clears login blocks, never printing the secret.
  The secret never appears in settings/status APIs, logs (redacted,
  including `otpauth://` URLs), audit or the diagnostic report; the
  full panel backup keeps it so a restore keeps 2FA. Verified against
  the RFC 6238 Appendix B vectors in unit tests.
- **Login guard**: 5 failed sign-ins from one IP within 15 minutes
  block it temporarily (15 min, doubling per repeat block, 24 h cap;
  persisted across restarts; even correct credentials get 429 with
  `retryAfterSec` while blocked). A successful sign-in clears the
  IP. Settings lists recent failures/blocks and unblocks with the
  current password; audit records masked IPs only.
- **Per-user device limit** (`deviceLimit`, 0 = unlimited, max 100)
  in the user/profile form, bulk create, user card badge and the
  token API view. Honest mechanism: the panel has no exact
  per-connection device identity for most engines, so it counts
  distinct client IPs seen in the last 24 h from real signals it
  already has — subscription fetches and WireGuard/AmneziaWG peer
  endpoints — across the whole profile. Over-limit is warning-only
  (red badge, masked IPs, one audit warning per profile per day);
  nothing is cut off or hard-locked, and the UI states the NAT /
  shared-IP / mobile-IP-churn limitation in FA/EN.
- **Saved plans + user CSV**: a new Plans & CSV section stores named
  plans (traffic cap, duration, device limit, user group; max 50,
  unique names) and applies them to selected users or a whole group
  with a before→after preview first (expiry restarts at apply time,
  unless a first-use clock has not started; an empty plan group
  clears the user's group). CSV export is secret-free (no passwords,
  subscription tokens or keys; UTF-8 BOM for Excel) and CSV import
  validates every row with per-row errors, a preview step, duplicate
  and existing-remark rejection, port checks, a 200-row/256 KB cap,
  and outright rejection of secret columns — imported users always
  get fresh generated credentials.
- Migration `1.2.14-security-plans` is inert: TOTP off, no blocks,
  no plans, device limits unlimited; existing configs, sessions and
  processes are untouched. Also fixed a pre-existing quoting bug in
  `bin/tip-ui`'s `cfg_node` (`':'` inside the single-quoted node
  script broke every menu config operation) and bumped the menu
  version to 1.2.14.
- Locally verified: 208 unit tests (13 new), isolated end-to-end
  smoke (50 checks: TOTP enable/login/replay/disable, login-guard
  block/unblock, device counting, plan preview/apply, CSV
  export/import, audit/diagnostics secret-free), `tip-ui totp-remove`
  on isolated data, mobile FA dark/light screenshots with zero
  horizontal overflow. Real server/phone/Iran-network testing is
  still pending; nothing was pushed or installed on Armin's server.

## 1.2.13 — 2026-12-18

- **Tor/Psiphon location outbounds**: new `tor` and `psiphon` outbound
  types beside direct/SOCKS/HTTP/WARP/Tailscale, each with an ISO
  alpha-2 exit country and a server-allocated unique local SOCKS5 port
  (19000-19999); at most 8 active instances of each. The panel spawns
  and supervises one local-only (127.0.0.1) sidecar per used instance
  (reconcile on boot, outbound save and config start; backoff restart;
  masked ring-buffer logs; orphan cleanup via pid file; unused
  instances do not run). Tor gets its own torrc/DataDirectory under
  `DATA_DIR/tor/<id>` (`ExitNodes {cc}`, `StrictNodes 1`,
  `GeoIPExcludeUnknown 1`, `ClientOnly 1`, local SocksPolicy, cookie
  control port, runs as `debian-tor` when present). Psiphon gets its
  own config/DataRootDirectory under `DATA_DIR/psiphon/<id>` built from
  a write-only global base config the admin pastes (only
  EgressRegion/LocalSocksProxyPort/ListenInterface/DataRootDirectory
  are overwritten; without it the status honestly says a base config
  is required). sing-box/Xray/Hysteria2 see them as local SOCKS
  (sing-box `network: tcp`); single AnyTLS/SSH/kernel
  WireGuard/AmneziaWG honestly stay direct. Routing rules work as
  before, with an explicit warning for UDP rules aimed at these
  TCP-only exits. Per-config egress: `StoredConfig.outboundId` on the
  primary inbound (config form picker, global default otherwise), so
  each config can carry its own country. Health is real:
  `GET /api/outbounds` carries runtime state
  (starting/ready/degraded/down), exit IP/country, latency, last check,
  binary presence and Tor bootstrap/Psiphon regions, probed through
  the sidecar SOCKS (Tor bootstrap also via control port, Psiphon via
  JSON notices); `POST /api/outbounds/:id/test` probes on demand.
  There is never a silent fallback to direct. UI (FA/EN) adds
  Tor/Psiphon creation, country picker (`Intl.DisplayNames`), live
  status chip, real exit IP/country, test button and honest TCP-only /
  slower / Tor-country-not-guaranteed warnings. `install.sh`
  best-effort installs Tor from the official Tor Project apt repo
  (disabling `tor@default`) and the official pinned Psiphon tunnel
  core with SHA-256 (amd64 prebuilt at a pinned commit; arm64 built
  from the official pinned v2.0.44 source since no official arm64
  ConsoleClient exists); either failure warns loudly and never blocks
  the panel. Local unit tests (195), isolated stub-sidecar smoke and
  mobile FA dark/light screenshots (overflow 0) pass; real
  server/phone/Iran-network testing is still pending.

## 1.2.12 — 2026-12-18

- **AmneziaWG engine**: obfuscated WireGuard on its own shared kernel
  interface `tipawg0` (type `amneziawg`, managed with `awg`), mirroring
  the 1.2.7 WireGuard pattern — separate settings (`AppData.amneziawg`,
  default UDP 51821, subnet `10.67.0.0/24`, DNS/MTU), per-user peer with
  its own keys and tunnel IP, exact per-peer kernel counting so personal
  cap/expiry/disable/delete apply, peer isolation + direct NAT egress,
  and an inert migration (no key, parameters or interface until the
  first AmneziaWG user). Obfuscation parameters `jc/jmin/jmax/s1/s2/
  h1-h4` are generated randomly and validly with the server key (unique
  large H values, `148+s1 != 92+s2`) and ride the server `[Interface]`,
  the client `.conf`/QR and the unified TipClient subscription as an
  `awg` endpoint with string parameter values. There is no standard
  AmneziaWG share link, so the direct format honestly serves the
  `.conf`; Clash does not support AmneziaWG and omits it instead of
  faking a WireGuard proxy. Honestly: AmneziaWG is UDP and may be
  restricted on Iranian networks, and the UDP port must be open in the
  provider firewall. `install.sh` best-effort installs
  `amneziawg-tools` + the kernel module from the official Amnezia PPA
  (`ppa:amnezia/ppa`) on Ubuntu and never blocks the panel when that
  fails; diagnostics report `tipawg0` status and missing tool/module
  without secrets. Local unit tests, isolated stub smoke and mobile
  screenshots pass; real server/phone/Iran-network testing is still
  pending.

## 1.2.11 — 2026-12-18

- **Compact profile cards**: the configs page no longer shows a big
  card per protocol. Each user is one compact profile card and every
  engine is a slim divided row inside it (badge, port/detail, used
  traffic, status dot, expiry and icon actions); per-row password
  and traffic bars were removed since the profile header already
  shows total traffic and nearest expiry.
- **Opaque sticky topbar**: the header background is now solid, so
  page content no longer shows through or overlaps it while
  scrolling on mobile.

## 1.2.11 — 2026-12-18

- **TipClient branding**: every customer-facing text, button and guide
  in the panel, subscription page, diagnostic report and `tip-ui`
  menu now says **TipClient** («اشتراک برای TipClient» /
  "Subscription for TipClient", «افزودن به TipClient»), and the
  subscription-page app card downloads TipClient from
  `armin7270/TipClient` releases. Technical compatibility is
  unchanged: the subscription format, deep-link scheme and legacy
  format path keep working exactly as before, and a `tipclient`
  format alias (plus `tipClient` link field) was added alongside.

## 1.2.9 — 2026-12-18

- **SSL 443 warning root fix**: after an update, Caddy reloads and a
  single loopback probe could briefly see a fallback certificate;
  that transient result stuck a "Certificate on port 443 is not
  valid" `lastError` onto an otherwise active SSL state and it
  stayed in every diagnostic. The probe now uses a fresh socket
  (no pooled connection negotiated for another SNI), reads the
  detailed peer certificate, retries a reachable-but-invalid
  result before settling, and its error names the SAN/expiry
  actually presented. A reachable certificate whose SAN covers
  the domain and which is not expired settles active and clears
  the stale error; startup also re-verifies an active state that
  still carries a probe error, without reopening Settings.
- ShadowTLS/TUIC/WireGuard unchanged in this release: fresh
  ShadowTLS and TUIC subscription pairs pass real end-to-end
  sing-box traffic locally; remaining single auth errors match a
  stale pre-1.2.8 profile (xchacha inner cipher) still auto-testing
  in the client, and UDP engines stay as-is per admin decision.

## 1.2.8 — 2026-12-18

- **TUIC real-server fix**: the generated sing-box TUIC *inbound*
  carried a `network` field, which only exists on the outbound;
  sing-box 1.14.9 died on the real server with
  `inbounds[0].network: json: unknown field "network"` and TUIC
  never listened. The field is gone from the inbound (the client
  outbound keeps it); a unit test now asserts its absence — the old
  test had encoded the bug by asserting the field was present.
- **ShadowTLS inner cipher**: `xchacha20-ietf-poly1305` →
  `chacha20-ietf-poly1305` everywhere (server inbound, Hiddify/
  sing-box pair, Mihomo plugin, direct link, panel formatters).
  Hiddify still produced `chacha20poly1305: message authentication
  failed` on the real server on both operators while the identical
  xchacha pair passed locally on sing-box, so the client does not
  carry xchacha through faithfully; chacha20 is the inner cipher
  every ShadowTLS client implements identically. Inner key values
  are unchanged; refresh the subscription once after updating.
- **Mobile drawer navigation**: the 8-item bottom pill nav overlapped
  its labels on phones and is removed. Below 1100px the sidebar is
  now a slide-in drawer from the inline-start edge (right in
  Persian RTL, left in English LTR), opened from a topbar hamburger,
  closed by backdrop, close button, Escape or choosing an item;
  dark/light, zero horizontal overflow at 390px.
- Verified locally before release: unit suite 168/168, lint, build,
  `bash -n install.sh` + `bin/tip-ui`, `sing-box check` on all four
  generated TUIC/ShadowTLS configs, and real end-to-end HTTP traffic
  through both engines with the real sing-box 1.14.9 binary.

## 1.2.7 — 2026-12-18

- **WireGuard kernel interface (roadmap step 4, final s-ui step)**:
  one shared kernel interface `tipwg0` for every WireGuard user,
  clean-room TipUI design. Each user is a separate peer with their
  own X25519 keypair, preshared key and dedicated tunnel /32
  (auto-allocated lowest-free or chosen in the form), under the same
  unified profile/subscription as every other protocol: the Hiddify
  sing-box profile carries it as an endpoint beside AnyTLS (selector
  default unchanged), plus `wireguard://` link, standard `.conf`
  download and QR (the official WireGuard apps import that text),
  Clash/Mihomo and direct outputs. Traffic is counted **exactly per
  peer** from the kernel (`wg show tipwg0 transfer` rx+tx deltas,
  reset-safe), so the personal traffic cap, first-use expiry, online
  indicator, disable and delete apply per user — deleting/disabling
  one peer syncs the interface with `wg syncconf` and never cuts the
  others. Panel section (FA/EN, dark/light) manages UDP port
  (default 51820), tunnel subnet (default 10.66.0.0/24), DNS and MTU,
  and server-key rotation (current password required; clients must
  refresh). The server private key never leaves the server; peer
  private/preshared keys are masked in API views, logs and the
  diagnostic report. Egress is kernel NAT masquerade + forwarding in
  the panel's own nftables table (`inet tipui_wg`: no peer-to-peer,
  no private/LAN destinations, peers cannot reach the panel/SSH
  through the tunnel); chained/WARP/Tailscale outbound routing does
  not apply to kernel WireGuard and the UI says so. IPv4 tunnel only
  (`AllowedIPs 0.0.0.0/0`). The installer adds `wireguard-tools` +
  `iproute2` and persists IPv4 forwarding; no interface, NAT rule or
  server key is created until the first WireGuard user, so upgrading
  alone changes nothing. The UDP port must also be opened in the
  provider firewall. Missing tools/root/kernel module or a foreign
  UDP occupant fail honestly — the panel never kills foreign
  processes.
- **Tailscale endpoint outbound (optional)**: a new outbound type in
  the 1.2.5 outbounds section, applied as a sing-box `tailscale`
  endpoint on sing-box engines only (Trojan/SS2022/TUIC/ShadowTLS/
  shared AnyTLS; Xray/Hysteria2/AnyTLS-single/SSH/WireGuard honestly
  stay without it, shown in the engine matrix). Auth key is
  write-only (masked `hasAuthKey`, empty keeps the stored key, masked
  in logs/diagnostics), with node hostname, Headscale control URL
  (https only, empty = Tailscale SaaS), exit node **or** advertise as
  exit node, accept-routes and advertised subnet routes. Each
  sing-box inbound joins the tailnet as its own device with its own
  state directory under the data dir; the 100.64.0.0/10 tailnet range
  is routed to the endpoint automatically, before the private-IP
  reject.
- **Migration/backup**: pre-1.2.7 data gets inert WireGuard defaults
  (no key, no interface) and existing profiles/processes are
  untouched; backups round-trip WireGuard settings/peers and the
  Tailscale outbound, hand-edited WireGuard rows heal to the shared
  interface identity, and duplicate peer addresses/keys are rejected.
  With this the s-ui roadmap is complete; AmneziaWG stays a separate
  future step and was not started.
- Verified locally: new unit tests
  (`tests/wireguard-tailscale.test.ts`: keypair derivation against
  the published WireGuard vector, unique IP allocation, settings/
  input validation, per-peer counting, link/.conf/Hiddify/Clash
  outputs, Tailscale validation + masking + sing-box endpoint,
  migration and backup healing, secret-free diagnostics), full unit
  suite, lint, build, shell syntax, an isolated panel smoke with
  stub `wg`/`ip`/`nft` binaries (create WireGuard users, settings,
  subscription outputs, disable/delete peer sync, Tailscale outbound
  save + masked API), and `sing-box check` on the generated
  Tailscale/WireGuard configs. Real WireGuard traffic on the server
  and phone (provider UDP firewall, Hiddify + official WireGuard
  app) and a real tailnet join still pending Armin's test.

## 1.2.6 — 2026-12-18

- **Token API (roadmap step 3)**: programmatic access for bots and
  reseller panels, designed clean-room for TipUI. Tokens are created and
  revoked in Settings (current admin password required, FA/EN,
  dark/light, brand navy tokens); the raw `tipui_…` token is shown
  exactly once and only its SHA-256 hash is stored, so data files and
  backups never contain a usable token. Scopes are `read` (status,
  profiles and config lists with no passwords/sub tokens/keys) and
  `write` (create/delete/enable/disable/renew users, subscription
  links), with optional expiry in days, max 20 tokens, per-token rate
  limiting (default 120/min, `TIP_API_RATE_LIMIT_PER_MIN` override),
  failed-auth throttling and audit entries for every mutation. The v1
  API (`Authorization: Bearer`) lives under the panel's secret base
  path like the admin API and never on the public 443 subscription
  surface; with no token created it stays closed. User creation shares
  the exact panel code path (validation, grouping, shared-inbound
  join, process start). Migration is behaviour-preserving: existing
  data gets an empty token list and nothing else changes; backups
  round-trip token hashes and pre-1.2.6 backups restore with the API
  closed. Raw tokens are masked in live logs/diagnostics.
- Verified locally: unit tests (token hash/verify/scope/expiry,
  normalization, secret-free public views, profiles/stats, backup
  round-trip, log redaction), lint, build, shell syntax, and an
  isolated panel smoke (login, token create/list/revoke, 401/403/404/
  429 paths, create/disable/enable/renew/subscription/delete user,
  audit entries, hash-only data file). Server/phone test still pending.

## 1.2.5 — 2026-12-18

- **Outbounds + routing (roadmap step 2)**: a dedicated FA/EN panel
  section (sidebar + mobile nav) manages server egress without touching
  existing user profiles or subscriptions: direct, chained SOCKS5/HTTP
  proxies, and WARP over WireGuard (private/peer keys, endpoint host and
  port, local IPv4/IPv6 address, reserved bytes and MTU all editable;
  bring keys from your own WARP account). Routing rules match ANY of
  their domain suffixes, IPs/CIDRs or sniffed protocols
  (http/tls/quic/dns/bittorrent/ssh/rdp/ntp/stun), optionally restricted
  to TCP or UDP, tried in order, with a selectable default outbound.
  Explicit rules are evaluated before the private-IP block; unmatched
  private destinations stay blocked on sing-box/Xray. Secrets are
  write-only: the API returns only hasPassword/hasPrivateKey, an empty
  secret keeps the stored value, and logs/diagnostics mask them.
  Saving restarts only engines that apply the settings.
- **Honest per-engine application**, shown as a matrix in the panel:
  sing-box (Trojan/SS2022/TUIC/ShadowTLS/shared AnyTLS) and Xray
  (VLESS Reality/WS/gRPC/VMess) apply chain, WARP and all rules (Xray
  sniffs http/tls/quic/bittorrent). Hysteria2 applies SOCKS/HTTP and
  domain/IP/network ACL rules but has no WireGuard and no protocol
  sniffing, so WARP targets fall back to direct there and the protocol
  part of a rule does not apply. Single AnyTLS (anytls-go) and SSH
  (sshd) have no outbound support and always stay direct. HTTP chains
  reject UDP. With factory settings (direct default, no rules) every
  generated core config is identical to 1.2.4; migration seeds exactly
  that, and backups round-trip the new settings.
- Verified locally: unit tests, lint, build, isolated panel smoke
  (login, masked API, restart on save), and real pinned binaries
  (sing-box 1.14.9, Xray 26.11.9, Hysteria2 v2.14.1): domain and
  protocol rules carried real traffic through SOCKS/HTTP chains on
  sing-box and Xray, Hysteria ACL selection was proven with
  `hysteria acl test` and its server accepted the generated YAML, and
  WARP/WireGuard configs (with reserved bytes) passed `sing-box check`
  and `xray run -test`. WireGuard/QUIC traffic itself could not run in
  the sandbox (seccomp blocks sendmsg); server/phone test still pending.

## 1.2.4 — 2026-12-18

- **Shared multi-user inbound (roadmap step 1)**: join a new user to an
  existing inbound or bulk-create many users on one port/process, for
  every protocol (AnyTLS, Hysteria2, SSH, VLESS Reality/WS/gRPC, VMess,
  Trojan, Shadowsocks 2022, TUIC, ShadowTLS). Each user keeps its own
  credential, limit, expiry, subscription and profile; disabling,
  expiring or deleting one user rebuilds the inbound without them and
  never cuts the others. Shared AnyTLS runs on the sing-box core
  (anytls-go is single-password); solo AnyTLS is unchanged. Honest
  limit, shown in the UI and subscription: traffic counting is the
  real inbound total, per-user usage inside a shared inbound is not
  separated, so a personal traffic cap is not auto-enforced there;
  date expiry and disable apply per user. Unshare gives a user its
  own port/process again.
- **External subscriptions + extra addresses**: up to 8 extra hosts per
  config (one entry each in every output) and up to 8 external
  subscription URLs merged into the same unified Hiddify profile and
  the sing-box/Clash/direct/JSON outputs, after your own configs.
  Server-side fetch is SSRF-hardened: public http/https only, DNS
  resolved and every address must be public, connection pinned to a
  validated address, redirects re-validated, size/time capped, last
  good cache served on failure.
- **Update-check stale-version fix**: raw.githubusercontent serves
  main/package.json through a CDN cache, so a just-pushed release read
  as the old version ("Panel is up to date" on 1.2.2 while 1.2.3 was
  out) and the panel also cached the check for 6 hours. Both the
  tip-ui menu and the panel now ask the GitHub API for the current
  main commit (cache-busted, no-cache headers), read package.json at
  that commit, keep a cache-busted raw-main fallback, take the higher
  version, and cache for 15 minutes.
- **ShadowTLS/TUIC real-server fix**: ShadowTLS inner cipher is now
  legacy xchacha20-ietf-poly1305 instead of Shadowsocks 2022 (SIP022
  timestamp/EIH/key-encoding fragility surfaced as "cipher: message
  authentication failed" with no traffic on both operators); the
  stored inner key value is kept, refresh the subscription once.
  Panel copy outputs for ShadowTLS/Trojan/SS2022/WS/gRPC/VMess no
  longer fall through to an AnyTLS outbound. TUIC server/client now
  pin network tcp+udp explicitly beside ALPN h3, and a missing
  ShadowTLS inner key / TUIC UUID is healed (generated, persisted,
  inbound restarted) before a subscription is emitted. Verified
  locally end-to-end with the real sing-box 1.14.9 binary: solo,
  multi-protocol profile and shared two-user ShadowTLS and TUIC all
  carried real HTTP traffic through the generated subscription
  client. Server/phone test still pending.

## 1.2.3 — 2026-12-18

- **User management step of the s-ui roadmap**: expiry can start on
  first real counted traffic (waiting state shown on the profile card
  and subscription page), automatic periodic traffic reset (every N
  days, audited, revives cap-expired configs), user-group label with
  search, honest online indicator (real traffic in the last 5 minutes)
  and per-protocol traffic stats on the dashboard.
- Backup/restore already in the panel is kept and the export file is
  now named `tipui-backup-*.json`; restore validates the backup and
  keeps a pre-restore rotating backup. Panel name stays TipUI.

## 1.2.2 — 2026-12-18

- **ShadowTLS v3 engine on the sing-box core**, under the same single
  user profile: selectable in create/edit/bulk forms and "add protocol
  to this user"; strict v3 relays a real site's TLS handshake
  (handshake destination picked from the Reality SNI catalog/scan,
  default www.microsoft.com) and carries Shadowsocks 2022 inside with
  a separate automatic inner key on a loopback-only inbound.
- nftables TCP accounting, traffic cap with cut-off, and expiry work
  like every other protocol. Outputs: `shadowtls://` link, the grouped
  one-profile Hiddify subscription (Shadowsocks outbound detouring
  through ShadowTLS; AnyTLS stays selector default), sing-box and
  Mihomo/Clash (shadow-tls plugin v3), and the subscription page.
  Diagnostic report and logs stay secret-free. Panel name stays TipUI.

## 1.2.1 — 2026-12-18

- **TUIC engine on the sing-box core**, under the same single user
  profile: selectable in create/edit/bulk forms and "add protocol to
  this user"; each user gets their own sing-box process and UDP port
  with their own UUID and password. TLS comes from the TLS center
  (Auto / Panel certificate / Self-signed with pin, same rules as
  Hysteria2 and Trojan), ALPN is fixed to `h3`, and congestion control
  is selectable with `bbr` as the default (`cubic`, `new_reno`).
- nftables UDP accounting, traffic cap with cut-off at the cap, and
  expiry work like every other protocol. Outputs: `tuic://` link, the
  grouped one-profile Hiddify subscription beside the other protocols
  (AnyTLS stays the selector default), sing-box and Mihomo/Clash
  configs, and the user subscription page.
- Honest UI note: TUIC runs over UDP/QUIC — if the operator or the
  provider firewall blocks UDP, TUIC will not connect at all. The UDP
  port must be open in the server and provider firewalls; `tip-ui`
  status/firewall covers TUIC UDP ports and the diagnostic report
  stays secret-free. Panel name stays TipUI with the TipsTopNetwork
  identity; FA/EN, dark/light, zero mobile horizontal overflow.

## 1.2.0 — 2026-12-18

- **TLS & Certificate Center (مرکز TLS)**: a dedicated panel section
  (sidebar + mobile bottom nav) showing the panel certificate in one
  place — SSL domain, issuer, issued/expiry dates with days left, ACME
  method/provider and certificate domains — next to the central,
  editable Reality destination/SNI catalog and AnyTLS SNI catalog, each
  entry showing how many configs use it, plus every config's current
  TLS/SNI selection. Removing a catalog entry never breaks existing
  configs; they keep their stored SNI.
- Per-protocol TLS/SNI choice from the center: Hysteria2 and Trojan pick
  a certificate source in the create/edit/bulk forms — **Auto** (the
  exact previous behaviour: panel domain certificate when SSL is
  active, otherwise self-signed with pin), **Panel certificate** only
  (honest failure when domain SSL is not active, never a silent
  self-signed fallback, stale pins are never emitted), or
  **Self-signed with pin** (always self-signed even with active SSL;
  the certificate name can be picked from the central AnyTLS catalog
  and the certificate is regenerated when the name changes so the pin
  matches). Reality destinations and AnyTLS SNIs in the forms now come
  from the central catalogs. Choices are stored in the config data and
  applied to the server config and every subscription output (direct
  links, sing-box/Hiddify, Mihomo/Clash).
- Safe migration: existing SSL state, configs, ports, passwords and
  subscription tokens are untouched; the catalogs are seeded from the
  presets plus destinations/SNIs already in use, and pre-1.2.0
  Hysteria2/Trojan rows keep the historical `auto` source. New API:
  `GET/PUT /api/tls-center` (authenticated). Panel name stays TipUI
  with the TipsTopNetwork identity; FA/EN, dark/light, zero mobile
  horizontal overflow.

## 1.1.9 — 2026-12-18

- The panel is now named **TipUI** everywhere it shows: header, login,
  subscription page, diagnostic report, `tip-ui` menu, browser title,
  installer and docs. The AnyTLS protocol name stays as-is, and the
  TipsTopNetwork identity/official logo are unchanged. Internal
  service/path names (`anytls-panel`) stay for safe in-place updates;
  the old Caddy/nginx managed-marker is still recognized.
- sing-box server core (official SagerNet v1.14.9, SHA-256 pinned in
  the installer) with **Trojan** (TCP/TLS; panel domain certificate when
  SSL is active, otherwise self-signed with pin) and **Shadowsocks
  2022** (`2022-blake3-aes-128-gcm`, TCP+UDP, auto key, nftables
  counting for both transports on one counter). Both live under the
  same profile card and the one Hiddify subscription with direct
  links, sing-box outbounds and Mihomo proxies; traffic cap and expiry
  like the other engines. The SS2022 port must be open for TCP and UDP
  in the provider firewall.

## 1.1.8 — 2026-12-18

- Xray family completed on the same pinned core: VLESS WebSocket,
  VLESS gRPC and VMess (AEAD, alterId 0), each with its own Xray
  process/TCP port and UUID, secret WS path / gRPC service name,
  nftables counting, traffic-cap stop and expiry like the other
  engines. All live under the same profile card and the one Hiddify
  subscription; outputs include direct links, sing-box outbounds and
  Mihomo proxies. Honest note in the UI: WS/gRPC/VMess have no TLS
  camouflage on a direct port — Reality remains the recommended
  stealth option for Iran.
- Reality SNI scan + rotation: the scan is two-sided (server verifies
  TLS 1.3 + HTTP/2 and reachability, the browser checks the Iran path)
  with green/yellow/red latency bands and best-destination pick.
  Rotation with at least three destinations: each dest is its own
  Reality sub-config under the same profile (one dest per inbound —
  a single inbound cannot rotate dests) and the subscription
  collapses them into one urltest group (sing-box/Hiddify) / url-test
  group (Mihomo). One-click "Add Reality rotation" on the profile
  card tops the profile up to three dests.

## 1.1.7 — 2026-12-18

- Profile grouping in the panel list: one card per user/profile
  (e.g. khodam.mobile) with every protocol (AnyTLS, VLESS Reality, SSH,
  Hysteria2 and future engines) as a compact row inside the same card —
  status, port, traffic and its own edit/logs/toggle/delete buttons —
  instead of a separate card per protocol. Profile card carries the
  shared subscription, QR, total traffic, nearest expiry and aggregate
  status; adding a missing protocol, renewing the whole profile and
  deleting the whole profile (with a clear confirmation) happen from the
  card. Search, status filter, sorting, selection and bulk actions work
  at profile level; the table view groups rows under a profile header.
  No data migration: grouping mirrors the server rule (groupId, else
  same remark), and subscriptions/processes are untouched.

## 1.1.6 — 2026-12-18

- Xray core (official XTLS/Xray-core v26.11.9, zip SHA-256 pinned in
  install.sh for amd64/arm64) with VLESS Reality (TCP): per-user Xray
  process/TCP port, UUID client, X25519 Reality keys + shortId generated
  securely, clean destination SNI presets (default www.microsoft.com)
  with the honest scan, xtls-rprx-vision flow, nftables counting and
  traffic-cap stop like the other engines. Outputs: vless:// reality
  link, ONE group Hiddify profile beside AnyTLS (selector default),
  Hysteria2 and SSH, sing-box vless outbound with uTLS/Reality, Mihomo
  vless reality-opts, subscription page, tip-ui Xray status and
  diagnostic report without secrets. Next: WebSocket, gRPC and VMess on
  the same Xray core, step by step.

## 1.1.5 — 2026-12-18

- SSH engine (TCP): dedicated sshd per config on its own TCP port
  (separate from the server management SSH), no-shell tunnel account
  (nologin shell, ForceCommand /bin/false, no TTY/X11/agent/reverse
  forwarding, local SOCKS forwarding only, MaxSessions 0), account
  locked and sessions killed on disable/expire/delete, per-port
  nftables counting and traffic-cap stop like the other engines.
  SSH joins the ONE group profile beside AnyTLS (selector default) and
  Hysteria2: sing-box/Hiddify ssh outbound with host-key pinning,
  Mihomo/Clash ssh proxy (udp: false), ssh:// direct link, subscription
  page and tip-ui status/firewall support. install.sh installs
  openssh-server. Honest limit: SSH is TCP (avoids the Iran UDP block)
  but does not relay UDP. Next: Xray family step by step, VLESS Reality
  first, then WebSocket/gRPC/VMess.

## 1.1.4 — 2026-12-18

- Hysteria2 Salamander obfs (default on for new configs, separate
  auto-generated password, migrated on once for existing Hysteria2
  configs) and UDP port hopping (port range + hop interval, nftables
  redirect to the base port so counting/cap keep working, ufw range
  opening, overlap/reserved-port validation). All outputs carry them:
  hysteria2:// link (obfs/obfs-password, mport), sing-box/Hiddify group
  subscription (obfs, server_ports, hop_interval), Mihomo/Clash (obfs,
  ports, hop-interval). AnyTLS stays the selector default in the ONE
  group profile. The hopping range must also be opened in the
  VPS/provider firewall; this improves the odds on filtered UDP paths
  but does not guarantee connection in Iran.

## 1.1.3 — 2026-12-18

- Hysteria2 in the ONE group profile: outbound/link/Clash always carry the panel certificate domain as server_name with explicit ALPN h3, insecure only for a self-signed pin, AnyTLS is the selector default so a blocked UDP path cannot make the whole profile unavailable, subscription responses are no-store, diagnostics show the real server_name plus local ss/ufw UDP facts with an explicit provider-firewall warning (local listening is never presented as external reachability), and an active ufw gets the Hysteria2 UDP port opened automatically.

## 1.1.2 — 2026-12-18

- Hysteria2 forms no longer show an optional SNI input: a "Panel
  certificate" section shows the active SSL domain (the Hysteria2 SNI is
  that certificate domain; camouflage SNI scanning is AnyTLS-only), or
  honestly says a self-signed pinSHA256 cert will be used until domain
  SSL is enabled. The server ignores any user-supplied Hysteria2 SNI.
- Diagnostics no longer report the panel version as the anytls-go core
  version: only an explicitly anytls-named version is parsed, otherwise
  it stays honestly unknown.
- Single-protocol config cards show a prominent full-width "Add second
  protocol to this user" button so it cannot be missed.


## 1.1.1 — 2026-12-18

- Multi-protocol user groups: AnyTLS and Hysteria2 of the same user live in
  ONE subscription side by side (Hiddify/sing-box selector, Mihomo select
  group, direct link list, subscription page members). Same-remark configs
  join automatically; "Add second protocol" on a config card creates the
  other protocol without touching the running one. Usage is the sum of
  members, each protocol still counted separately by nftables.
- Editing a config and changing its protocol now warns clearly that THIS
  config is converted and the previous tunnel stops, and requires explicit
  confirmation (`confirmProtocolChange`); the AnyTLS camouflage SNI no
  longer survives conversion to Hysteria2, and an active panel domain
  certificate always wins over a leftover SNI (no forced self-signed pin).
- Hysteria2 log lines (`INFO`, ANSI-coloured, on stderr) are classified by
  their real level and stripped of colour codes, so "server up and running"
  no longer appears as an error in diagnostics/live logs.
- Diagnostics and cards show the Hysteria2 certificate mode honestly
  (`cert=domain|pinSHA256`, `server_name=...`) instead of a camouflage SNI
  with `insecure=1`; restart log lines state the reason (edit, conversion,
  second protocol added). Watchdog also restarts on protocol change and
  waits for the UDP port on Hysteria2 restarts.

## 1.1.0 — 2026-12-18

- **Multi-protocol branch, step 1: Hysteria2.** Create/edit/bulk forms
  pick AnyTLS (TCP) or Hysteria2 (UDP); pre-1.1.0 configs migrate as
  AnyTLS untouched. Cards/table/search show the protocol.
- Official HyNetworks/hysteria v2.14.1 binary pinned with SHA-256 in
  install.sh (amd64/arm64), one process + UDP port + password per user,
  mode-600 YAML config with masquerade, panel domain certificate when
  SSL is active otherwise a self-signed cert with `pinSHA256` in every
  output. The AnyTLS SNI scan/rotation does not apply to Hysteria2 and
  the UI says so honestly. Foreign UDP occupants are never killed.
- Real nftables traffic counting on each UDP port, traffic cap with
  real cutoff, expiry/renew/enable/disable — same as AnyTLS.
- Outputs: standard `hysteria2://` link, full anti-leak sing-box,
  Mihomo/Clash, Hiddify subscription with no undefined dns reference,
  QR, and the user subscription page with Hiddify guide + downloads.
- `tip-ui`: Hysteria2 processes in status/restart, core versions,
  firewall menu option to open Hysteria2 UDP ports (with confirm).
  Menu stays English by default.
- Branch 6 is closed (1.0.9 installed and healthy on Armin's server,
  Hiddify import fixed). TUIC, SSH and AmneziaWG are not started yet;
  they come one by one after the Hysteria2 gate.

## 1.0.9 — 2026-12-17

- **Root fix for Hiddify import error `domain resolver not found:
  dns-bootstrap`:** Hiddify's subscription parser keeps only the
  outbounds and drops the dns section, but our outbounds referenced
  `domain_resolver: dns-bootstrap`, so "Add to Hiddify" failed while
  manual sing-box paste worked. The Hiddify subscription payload now
  carries no reference to a dropped dns server (SNI rotation and the
  anti-leak shape stay); the full sing-box format for manual paste
  keeps the bootstrap resolver. Regression test simulates Hiddify's
  outbound-only parse.
- **Live SSL issuance steps (x-ui style):** panel (FA/EN) and `tip-ui`
  now show the real issuance steps with per-step status, a real
  elapsed timer and a copyable redacted issuance log: DNS check, proxy
  site, the ACME request/challenge for the chosen method, waiting for
  issuance (probed every 5s), installing the certificate on panel +
  subscription, and final SAN/expiry verification. No fabricated
  steps; `active` is only set with a valid SAN/in-date certificate.
- **Certificate facts are visible:** issuer, issued date, expiry,
  days left and certificate domains in panel Settings, `tip-ui` SSL
  status and the diagnostic report.

## 1.0.8 — 2026-12-17

- Root fix for SSL stuck on "pending" while HTTPS already worked from
  outside: self-verification now probes 127.0.0.1 with SNI and validates
  the certificate SAN/expiry, instead of fetching the server's own domain
  (which needs NAT hairpin many VPS networks do not provide). A recovered
  pending state auto-verifies in the background and settles to active.
- Panel saves no longer clobber SSL state written by tip-ui.
- Share modal warns while the certificate is not active and puts the
  copy-sing-box fallback first; the Hiddify deep link only uses the
  HTTPS domain once the certificate is registered active.
- Removing HTTPS now deletes both managed Caddy and nginx sites, so a
  leftover site cannot resurrect a pending state.
- ACME methods are explicit in panel and tip-ui: Caddy automatic
  HTTP-01 + TLS-ALPN-01 (recommended), Cloudflare DNS-01, certbot+nginx
  HTTP-01 fallback, and the short-lived IP certificate in tip-ui.

## 1.0.7 — 2026-12-17

### فارسی

- **ریشه تداخل SSL و Hiddify اصلاح شد:** در چیدمان دامنه، Caddy/nginx مالک پورت 443 است تا صفحه اشتراک روی `https://دامنه/sub/...` جواب بدهد؛ پس کانفیگ AnyTLS نمی‌تواند هم‌زمان روی 443 باشد. قبلاً هیچ گاردی نبود و کانفیگ بعد از گرفتن SSL با خطای مبهم «پورت در حال استفاده است» failed می‌شد و Hiddify پروکسی فعالی پیدا نمی‌کرد. حالا فعال‌سازی SSL از پنل و `tip-ui` قبل از هر تغییر، تداخل پورت‌های رزروشده 80/443/پورت HTTPS را با پیام روشن و مسیر مهاجرت به پورت آزادی مثل 8443 و به‌روزرسانی اشتراک Hiddify رد می‌کند؛ ساخت/ویرایش کانفیگ روی پورت رزروشده وقتی دامنه تنظیم است هم رد می‌شود و خطای کانفیگ موجود روی 443 علت واقعی را می‌گوید. هیچ پروسس ناشناسی کشته نمی‌شود.
- **وضعیت SSL/دامنه گم‌شده بازیابی می‌شود:** اگر فایل سایت مدیریت‌شده Caddy/nginx روی سرور هست ولی وضعیت ذخیره‌شده دامنه خالی/خطا شده باشد (مثلاً ذخیره هم‌زمان پنل و منو)، پنل و گزینه ۱۱ `tip-ui` دامنه را از همان فایل می‌خوانند و آدرس دامنه‌ای HTTPS پنل و اشتراک را نشان می‌دهند، نه IP:پورت. بررسی وضعیت SSL در منو پس از پاسخ موفق HTTPS، وضعیت را فعال و ماندگار ثبت می‌کند. گزارش تشخیصی هم آدرس اشتراک HTTPS را کنار آدرس ماسک‌شده پنل می‌آورد؛ مسیر مخفی کامل همچنان چاپ نمی‌شود.

- **آپدیت درون‌پنل و درون‌منو فعال و اصلاح ریشه‌ای شد:** بررسی آپدیت حالا هنگام بازشدن پنل و تنظیمات خودکار انجام می‌شود (کش ۶ ساعته سرور، بررسی دستی تازه) و نسخه فعلی/آخرین و وضعیت «به‌روز است/آپدیت موجود است» و خطای بررسی صادقانه دیده می‌شود؛ قبلاً فیلدهای پاسخ سرور با UI نمی‌خواند و آخرین نسخه و خطا اصلاً نشان داده نمی‌شد. دکمه «نصب آپدیت» با تأیید صریح همان مسیر ضدخطای کلون تازه و نصب‌کننده غیرتعاملی را روی همان نصب با حفظ داده/کانفیگ/مسیر مخفی/SSL اجرا می‌کند، پیشرفت و نتیجه را نشان می‌دهد و بعد از ری‌استارت خودکار به پنل برمی‌گردید. آپدیتر حالا بیرون از cgroup سرویس پنل (واحد گذرای systemd یا setsid) اجرا می‌شود؛ قبلاً فرزند مستقیم پنل بود و با ری‌استارت سرویس وسط نصب کشته می‌شد. گزینه ۲ منوی `tip-ui` و `tip-ui update` هم اول آخرین نسخه را بررسی و نسخه فعلی ← تازه را چاپ می‌کنند، اگر به‌روز باشید دوباره نصب نمی‌کنند (مگر با تأیید یا `TIP_FORCE_UPDATE=1`) و بعد از آپدیت نسخه نصب‌شده را راستی‌آزمایی می‌کنند. فقط ادمین، rate-limit و audit بدون راز؛ شکست آپدیت پنل فعلی را سالم نگه می‌دارد.

### English

- **In-panel and in-menu update enabled and root-fixed:** the update check now runs automatically when the panel and Settings open (6h server cache, manual check forces fresh) and shows current/latest versions, up-to-date/update-available state and honest check errors; before, the server response fields did not match the UI so the latest version and errors never showed. Install update, with explicit confirmation, runs the same anti-error fresh-clone + non-interactive installer on the same install preserving data/configs/secret path/SSL, shows progress and result, and returns you to the panel automatically after the restart. The updater now runs outside the panel service cgroup (transient systemd unit or setsid); before it was a direct child of the panel and was killed mid-install when the service restarted. `tip-ui` option 2 and `tip-ui update` also check the latest version first, print current -> latest, skip reinstalling when up to date (unless confirmed or `TIP_FORCE_UPDATE=1`) and verify the installed version afterwards. Admin-only, rate-limited, audited without secrets; a failed update leaves the current panel intact.
- **Root fix for the SSL/Hiddify port clash:** in the domain layout Caddy/nginx owns port 443 so subscriptions answer at `https://domain/sub/...`; an AnyTLS config cannot also use 443. There was no guard, so after enabling SSL the config failed with a vague "port already in use" and Hiddify found no available proxies. SSL setup from the panel and `tip-ui` now rejects reserved-port conflicts (80/443/HTTPS port) before changing anything, with a clear migration path to a free port such as 8443 plus updating the Hiddify subscription; creating/editing a config on a reserved port is rejected while a domain is configured, and an existing 443 config error now names the real cause. No unknown process is killed.
- **Lost SSL/domain state is recovered:** when the managed Caddy/nginx site exists but the stored domain state is empty/error (for example concurrent panel/menu saves), the panel and `tip-ui` option 11 read the domain from that site and show the HTTPS domain panel/subscription addresses instead of IP:port. The menu SSL status check persists the recovered state as active after a successful HTTPS answer. Diagnostics also include the HTTPS subscription address next to the masked panel address; the full secret path is still never printed.

## 1.0.6 — 2026-12-17

### فارسی

- **اشتراک Hiddify حالا sing-box JSON کامل است:** بعضی نسخه‌های Hiddify لینک `anytls://` را نمی‌شناسند و افزودن پروفایل با خطای Unsupported scheme شکست می‌خورد. اشتراک Hiddify و دکمه اصلی «افزودن به Hiddify» حالا کانفیگ کامل ضدنشست sing-box را با هدرهای اشتراک می‌دهند؛ لینک مستقیم AnyTLS برای کلاینت‌های پشتیبانی‌کننده با برچسب صادقانه مانده و راهنمای کپی sing-box و افزودن دستی در صفحه اشتراک و مودال آمده است.
- **هدایت خودکار بعد از تغییر مسیر مخفی اصلاح ریشه‌ای شد:** در 1.0.5 مرورگر با آدرس مطلق ساخته‌شده از هاست/IP ذخیره‌شده هدایت می‌شد و قبلش هم داده‌ها با مسیر قدیمی تازه‌سازی می‌شدند (404)؛ اگر هاست ذخیره‌شده با هاستی که ادمین از آن وارد شده بود یکی نبود، نشست گم و آدرس تازه دستی وارد می‌شد. حالا صفحه «در حال انتقال به آدرس تازه» نشان داده می‌شود و هدایت روی همان origin فعلی انجام می‌شود تا نشست بماند و کاربر از پنل بیرون نیفتد.
- **دکمه «ری‌استارت پنل» مثل x-ui:** در تنظیمات پنل (فارسی/انگلیسی) و گزینه ۱۴ منوی `tip-ui` با تأیید صریح؛ فقط سرویس پنل ری‌استارت می‌شود و خودکار به همان آدرس برمی‌گردید. هشدار صادقانه در UI: تونل‌های AnyTLS در همان cgroup سرویس‌اند، چند ثانیه قطع و خودکار دوباره وصل می‌شوند. endpoint فقط ادمین، با rate-limit (۳ بار در ۱۰ دقیقه) و audit بدون راز است.
- **گزارش تشخیصی کامل شد:** وضعیت SSL و دامنه و روش و پورت HTTPS و انقضای گواهی، تنظیم‌بودن مسیر مخفی با شکل ماسک‌شده و آدرس ورود پنل با مسیر ماسک‌شده در گزارش می‌آید؛ رمز/توکن/مسیر کامل هرگز چاپ نمی‌شود. مسیر مخفی به فهرست رازهای ماسک‌شونده لاگ زنده هم اضافه شد.
- **ورود ناموفق در audit ثبت می‌شود** با IP ماسک‌شده؛ پیام خطای ورود همچنان عمومی است و rate-limit ورود (۵ تلاش در ۱۵ دقیقه) سر جایش است.

### English

- **Hiddify subscription is now a full sing-box JSON:** some Hiddify builds cannot parse `anytls://` links and profile import failed with Unsupported scheme. The Hiddify subscription and the primary Add to Hiddify button now serve the full anti-leak sing-box config with subscription headers; the direct AnyTLS link stays for supporting clients with an honest label, and copy-sing-box manual import guidance is in the subscription page and modal.
- **Root-cause fix for the redirect after a secret-path change:** in 1.0.5 the browser was sent to an absolute URL built from the stored public host/IP, after refreshing data under the old (now 404) path; when the stored host differed from the one the admin was using, the session was lost and the new address had to be typed by hand. Now a "moving to the new address" screen shows and the redirect stays on the current origin, preserving the session.
- **x-ui style "Restart panel" button:** in Settings (FA/EN) and `tip-ui` option 14, with explicit confirmation; only the panel service restarts and you return to the same address automatically. Honest UI warning: AnyTLS tunnels share the service cgroup, so they drop for a few seconds and reconnect. The endpoint is admin-only, rate-limited (3 per 10 minutes) and audited without secrets.
- **Complete diagnostic report:** SSL status/domain/provider/HTTPS port/cert expiry, whether a secret path is set (masked) and the masked panel login address are included; passwords/tokens/the full path are never printed. The secret path also joined the live-log redaction list.
- **Failed logins are audited** with a masked IP; the login error stays generic and the 5-per-15-minutes rate limit is unchanged.

## 1.0.5 — 2026-12-17

### فارسی

- **منوی `tip-ui` پیش‌فرض انگلیسی شد** چون فارسی در ترمینال به‌هم‌ریخته دیده می‌شد؛ فارسی با گزینه ۳۰ (تغییر زبان) می‌آید و انتخاب ذخیره‌شده کاربر حفظ می‌شود.
- **آدرس پنل بعد از SSL مثل x-ui شد:** `https://دامنه:پورت‌پنل/مسیر-مخفی`؛ دامنه خالی دیگر پنل را باز نمی‌کند (روی 443 فقط صفحه و API اشتراک جواب می‌دهد و بقیه 404 است) و اشتراک روی `https://دامنه/sub/...` می‌ماند تا لینک Hiddify نشکند. Caddy/nginx روی پورت پنل TLS را خاتمه می‌دهد و به بک‌اند داخلی روی `127.0.0.1` پروکسی می‌کند. اگر مسیر مخفی نداشته باشید هنگام فعال‌سازی SSL خودکار ساخته و نشان داده می‌شود؛ نصب‌های 1.0.4 با SSL فعال هنگام آپدیت خودکار مهاجرت می‌کنند و داده/کانفیگ/رمز/توکن حفظ می‌شود. پیش‌نیاز تازه: پورت پنل هم کنار 80/443 در فایروال ارائه‌دهنده باز باشد. اگر پورت پنل 443 باشد آدرس `https://دامنه/مسیر-مخفی` است و پورت 80 برای پنل HTTPS رد می‌شود با پیام روشن.
- **مسیر مخفی دلخواه مثل x-ui:** در تنظیمات پنل (فارسی/انگلیسی، همان طراحی برند) و منوی `tip-ui` گزینه ۸ می‌توانید اسم دلخواه مسیر مخفی را بگذارید؛ اعتبارسنجی سرور (حرف/عدد/خط تیره/زیرخط، ۳ تا ۴۸ نویسه، رد مسیر رزروشده و اسلش/نقطه/فاصله)، دکمه ساخت تصادفی، پیش‌نمایش زنده آدرس کامل و تأیید صریح قبل از اعمال هست. تغییر بلافاصله اعمال می‌شود، آدرس قبلی 404 می‌شود و به آدرس تازه هدایت می‌شوید؛ اشتراک `/sub` دست نمی‌خورد. حذف SSL مسیر مخفی را نگه می‌دارد و پنل به `IP:پورت/مسیر-مخفی` برمی‌گردد.

### English

- **`tip-ui` menu defaults to English** (Persian rendered garbled in the terminal); Persian is option 30 and a saved language choice is preserved.
- **x-ui style panel address after SSL:** `https://domain:panel-port/secret-path`; the bare domain no longer opens the panel (443 serves only the subscription page/API, everything else 404) and subscriptions stay at `https://domain/sub/...` so Hiddify links keep working. Caddy/nginx terminates TLS on the panel port and proxies to an internal backend on `127.0.0.1`. A secret path is generated and shown when none exists; 1.0.4 installs with active SSL migrate automatically on update with data/configs/password/tokens preserved. New requirement: the panel port must be open next to 80/443 in the provider firewall. Panel port 443 yields `https://domain/secret-path`; panel port 80 is rejected for HTTPS with a clear message.
- **Custom secret path (x-ui style):** Settings (FA/EN, same brand design) and `tip-ui` option 8 let you set your own secret path name, with server validation (letters/digits/-/_ , 3-48 chars, reserved names and slashes/dots/spaces rejected), a random generator, live full-address preview and explicit confirmation before applying. The change applies immediately, the old address 404s and you are taken to the new one; `/sub` is untouched. Removing SSL keeps the secret path and returns the panel to `IP:port/secret-path`.

## 1.0.4 — 2026-12-17

### فارسی

- منوی ترمینال **`tip-ui`**: با تایپ `tip-ui` در SSH سرور، منوی شماره‌دار فارسی (پیش‌فرض) / انگلیسی مثل منوی x-ui سنایی باز می‌شود (گزینه‌های ۰ تا ۳۰): نصب/تعمیر، آپدیت پنل و هسته و خود منو، بازگشت به بکاپ، حذف کامل با تأیید تایپی، ریست نام کاربری/رمز (scrypt)، مسیر مخفی پنل، ریست تنظیمات، تغییر پورت، مشاهده تنظیمات و لینک، شروع/توقف/ری‌استارت پنل و فقط پروسس‌های AnyTLS، وضعیت، مدیریت لاگ، شروع خودکار، SSL دامنه و Cloudflare و IP، محدودیت IP با Fail2ban، فایروال ufw، دسترسی فقط localhost برای فوروارد SSH، بکاپ/بازیابی، BBR، دامنه عمومی، تست سرعت و پینگ/DNS و تغییر زبان. زیرفرمان‌های غیرتعاملی هم هست (`tip-ui status|update|backup|ssl|port|...`). جدول تطبیق کامل با x-ui در README است؛ گزینه‌های بدون معادل صادقانه (کانال dev، PostgreSQL، فایل‌های geo) با دلیل و جایگزین واقعی مشخص شده‌اند. نصب‌کننده `tip-ui` را در PATH نصب می‌کند (`anytls` فقط alias فرعی است).
- **SSL دامنه داخل پنل و منو:** در تنظیمات ← دامنه و HTTPS (یا `tip-ui` گزینه ۲۰) دامنه وارد می‌شود؛ Caddy خودکار نصب و با فایل مدیریت‌شده جدا ریورس‌پروکسی می‌شود، گواهی Let’s Encrypt گرفته و خودکار تمدید می‌شود، پنل و `/sub` روی `https://دامنه` می‌آیند و `publicHost` خودکار دامنه می‌شود تا لینک اشتراک HTTPS شود. روش Cloudflare DNS با توکن API (فقط روی سرور، مجوز 600، بدون لاگ) و در صورت ممکن‌نبودن Caddy راه certbot+nginx هست. پیش‌نیاز DNS و پورت 80/443 و وضعیت/انقضای گواهی در پنل فارسی/انگلیسی دیده می‌شود و خطاها صادقانه‌اند. endpoint ادمین با اعتبارسنجی دامنه، تأیید صریح، rate-limit و فقط در نصب standalone به‌عنوان root اجرا می‌شود.
- **آپدیت ضدخطا:** `install.sh` اگر داخل `/opt/anytls-panel` اجرا شود یا با `curl | bash` بیاید، خودش کلون تازه فورک را می‌گیرد و از آن نصب می‌کند؛ هرگز کد قدیمی را به‌عنوان آپدیت نصب نمی‌کند، در صورت شکست کلون با دستور درست متوقف می‌شود و پنل فعلی دست نخورده می‌ماند، دانگرید را رد می‌کند و آخر نصب نسخه نصب‌شده را چاپ و راستی‌آزمایی می‌کند (هشدار روشن اگر عوض نشده باشد). دستور آپدیت یک‌خطی در README و پنل و منوی `tip-ui` یکدست شد و آپدیت داخل پنل هم با کلون تازه + نصب‌کننده کار می‌کند (دیگر به `.git` داخل پوشه نصب نیاز ندارد). هدر کش: `index.html` بدون کش و assetهای هش‌دار immutable.
- مسیر مخفی پنل (web base path) واقعی شد: پنل و API ادمین زیر مسیر می‌روند و ریشه 404 می‌شود؛ صفحه اشتراک کاربر در `/sub/:token` می‌ماند. داده و کانفیگ‌های موجود با مهاجرت امن حفظ می‌شوند.

### English

- **`tip-ui` terminal menu**: typing `tip-ui` in server SSH opens a numbered Persian (default) / English menu like the Sanaei x-ui menu (options 0-30): install/repair, panel/core/menu update, rollback, typed-confirm uninstall, username/password reset (scrypt), secret panel path, settings reset, port change, view settings/link, start/stop/restart panel and AnyTLS processes only, status, logs, autostart, domain/Cloudflare/IP SSL, Fail2ban IP limit, ufw firewall, localhost-only SSH forwarding, backup/restore, BBR, public host, speed and ping/DNS tests, language switch. Non-interactive subcommands included. Full x-ui mapping table is in README; options with no honest equivalent (dev channel, PostgreSQL, geo files) are explained with real replacements. The installer puts `tip-ui` in PATH (`anytls` is only a secondary alias).
- **Domain SSL in panel and menu**: Settings → Domain & HTTPS (or `tip-ui` option 20) takes a domain; Caddy is auto-installed with a separate managed site file, Let's Encrypt issuance + auto-renewal, panel and `/sub` on `https://domain`, and `publicHost` auto-set so subscription links are HTTPS. Cloudflare DNS-01 with API token (server-only, mode 600, never logged) and a certbot+nginx fallback when Caddy cannot be installed. DNS and port 80/443 requirements plus certificate status/expiry are shown in FA/EN with honest errors. The admin endpoint validates the domain, requires explicit confirm, is rate-limited, and only runs system operations on a standalone root install.
- **Anti-error update**: `install.sh` run inside `/opt/anytls-panel` or via `curl | bash` clones the fork fresh and installs from the clone; it never reinstalls old code as an update, aborts with the correct command on clone failure (current panel untouched), refuses downgrades, and prints/verifies the installed version (clear warning if unchanged). One unified update one-liner in README, panel and `tip-ui`; in-panel update uses fresh clone + installer (no `.git` needed in the install dir). Cache headers: `index.html` no-cache, hashed assets immutable.
- Real secret web base path: panel + admin API move under the path and root returns 404; the user subscription page stays at `/sub/:token`. Existing data/configs are preserved with safe migration.

## 1.0.3 — 2026-12-17

### فارسی

- «افزودن به Hiddify» حالا دیپ‌لینک لینک مستقیم AnyTLS است (`hiddify://import/anytls://…` با sni و insecure=1) و هیچ fetchای از سرور نمی‌خواهد؛ علت اضافه‌نشدن قبلی همین بود: Hiddify باید اشتراک HTTP روی پورت پنل را از شبکه گوشی می‌گرفت و timeout می‌خورد، درحالی‌که پیست دستی sing-box کار می‌کرد.
- اشتراک به‌روزشونده گزینه دوم ماند («افزودن اشتراک به Hiddify») با هشدار روشن وقتی پنل روی HTTP/IP است: برای اشتراک مطمئن دامنه و HTTPS لازم است. کپی لینک مستقیم، کپی لینک اشتراک، کپی sing-box/Clash و QR با برچسب‌های روشن ماندند.
- صفحه اشتراک کاربر (`/sub/:token`) کامل شد: نام و وضعیت فعال/منقضی/تمام‌شدن حجم، حلقه و نوار حجم مصرف‌شده و باقی‌مانده و سقف، زمان باقی‌مانده و تاریخ انقضا، آخرین به‌روزرسانی و تازه‌سازی خودکار هر دقیقه، دکمه‌های یک‌کلیکه و آموزش قدم‌به‌قدم Hiddify و sing-box و NekoBox و Clash Meta با لینک دانلود رسمی؛ درباره v2rayNG صادقانه گفته می‌شود که AnyTLS را پشتیبانی نمی‌کند. هیچ رمز یا اطلاعات ادمینی در صفحه نیست.
- کیفیت اتصال (شاخه ۲ درخت): در کانفیگ sing-box/Mihomo یک session گرم نگه داشته می‌شود (`min_idle_session: 1` طبق مستندات sing-box) تا بعد از بیکاری، اتصال از صفر شروع نشود؛ گزارش تشخیصی حالا آپتایم و تعداد ری‌استارت هر پروسس و ترافیک یک ساعت اخیر را نشان می‌دهد و رویدادهای شروع/خروج پروسس در لاگ زنده هست تا نوسان سرعت از روی لاگ تشخیص داده شود؛ بخش «اگر سرعت نوسان داشت» به صفحه اشتراک اضافه شد. ادعای سرعت نمی‌کنیم؛ فقط با تست شبکه آرمین ثابت می‌شود.
- اسکن SNI دوطرفه (شاخه ۲): دکمه «اسکن SNI» در فرم ساخت/ویرایش/گروهی؛ سرور هلند دست‌دادن TLS و گواهی نامزدها را می‌سنجد و مرورگر کاربر رسیدن‌پذیری از اینترنت خودش را. لیست زنده از کمترین تأخیر مرتب است، کنار هر SNI پینگ میلی‌ثانیه‌ای هر دو سمت نوشته می‌شود و رنگ‌بندی شفاف دارد: سبز تا ۳۰۰ms، زرد ۳۰۱ تا ۸۰۰ms، قرمز بالای ۸۰۰ms یا ناموفق. دکمه «انتخاب بهترین SNI» بهترین را در فرم می‌نشاند. اسکن فقط پیشنهاد است (رسیدن به خود دامنه را می‌سنجد، نه ترکیب SNI با IP هلند؛ به اپراتور و ساعت بستگی دارد) و اثبات نهایی اتصال در Hiddify است. اسکن فقط برای ادمین، با سقف نامزد و timeout و rate-limit است و به آدرس‌های خصوصی/داخلی سرور نمی‌رود (ضد SSRF).
- SNI گردشی: برای هر کانفیگ ۳ تا ۴ SNI برتر انتخاب می‌شود؛ در خروجی sing-box چند outbound یکسان AnyTLS با SNIهای متفاوت داخل گروه urltest قرار می‌گیرد (generate_204، هر ۳ دقیقه، tolerance ‏50ms طبق مستندات sing-box) تا کلاینت سریع‌ترین سالم را انتخاب و هنگام خرابی/کندی خودکار سوییچ کند؛ در Clash گروه url-test و در اشتراک Hiddify یک لینک به‌ازای هر SNI می‌آید. لینک مستقیم تکی صادقانه فقط یک SNI دارد. داده قدیمی بدون فهرست گردشی امن مهاجرت می‌شود.
- نقشه راه «تنه و شاخه‌ها» در `ROADMAP.md` اضافه شد: تنه پایدار و هفت شاخه با وضعیت صادقانه و دروازه عبور هر شاخه؛ شاخه تازه قبل از جاافتادن شاخه قبلی روی سرور/گوشی شروع نمی‌شود.

### English

- "Add to Hiddify" is now a direct AnyTLS deep link (`hiddify://import/anytls://…` with sni + insecure=1) needing no server fetch; that fetch was why import failed before: Hiddify had to download the HTTP subscription from the panel port over the phone network and timed out, while manual sing-box paste worked.
- The updatable subscription stays as the second option ("Add subscription to Hiddify") with a clear warning while the panel is on HTTP/IP: a domain + HTTPS is needed for a reliable subscription. Copy direct link, copy subscription link, copy sing-box/Clash and QR remain with clear labels.
- The user subscription page (`/sub/:token`) is complete now: name and active/expired/traffic-exhausted status, usage ring + bar with used/remaining/limit, time left and expiry date, last-updated with gentle one-minute auto-refresh, one-tap import buttons and step-by-step guides for Hiddify, sing-box, NekoBox and Clash Meta with official download links; v2rayNG is honestly noted as not supporting AnyTLS. No password or admin data on the page.
- Connection quality (tree branch 2): sing-box/Mihomo configs keep one warm session (`min_idle_session: 1`, per sing-box docs) so reconnects after idle do not start from zero; diagnostics now show per-process uptime, restart count and last-hour traffic, and process start/exit events are in the live log so speed fluctuation can be diagnosed from logs; an "If speed fluctuates" guide was added to the subscription page. No speed claims — only Armin's network test can prove it.
- Two-sided SNI scan (branch 2): a "Scan SNI" button in the create/edit/bulk forms; the Netherlands server probes TLS handshake + certificate and the user's browser probes reachability from their own network. The live list is sorted by lowest latency with per-SNI millisecond ping for both sides and transparent colors: green up to 300ms, yellow 301–800ms, red over 800ms or failed. "Select best SNI" applies the winner. The scan is only a suggestion (it measures reaching the domain, not the SNI combined with the Netherlands IP; it depends on operator and time) — the final proof is connecting in Hiddify. Admin-only, capped candidates, short timeout, rate-limited, and never probes private/internal addresses (SSRF-safe).
- Rotating SNI: pick the top 3–4 SNIs per config; the sing-box output puts identical AnyTLS outbounds with different SNIs in a urltest group (generate_204, 3m interval, 50ms tolerance per sing-box docs) so the client auto-picks the fastest healthy one and switches on failure/slowness; Clash gets a url-test group and the Hiddify subscription one link per SNI. The single direct link honestly carries one SNI. Legacy data migrates safely.
- Added the "Trunk & Branches" roadmap in `ROADMAP.md`: a stable trunk and seven branches with honest statuses and a gate per branch; a new branch never starts before the previous one is settled on the real server/phone.

## 1.0.2 — 2026-12-17

### فارسی

- SNI تمیز اجباری شد: در ساخت/ویرایش/ساخت گروهی، SNI همیشه لازم است و پیش‌فرض‌های پنل اصلی (cloudflare.com، speedtest.net، yahoo.com، zoom.us) با انتخاب خودکار cloudflare.com برگشتند؛ سوییچ خاموش‌کردن SNI حذف شد. insecure پیش‌فرض روشن است و خاموش‌کردنش هشدار وصل‌نشدن می‌دهد. علت: گواهی anytls خودامضاست و کانفیگ بدون SNI/insecure در Hiddify اصلاً وصل نمی‌شد.
- مهاجرت خودکار کانفیگ‌های موجود: کانفیگ بدون SNI، پیش‌فرض تمیز می‌گیرد و insecure خاموش یک‌بار روشن می‌شود؛ رمز/پورت/توکن اشتراک عوض نمی‌شود و پروسس ری‌استارت نمی‌شود. همه خروجی‌ها (لینک AnyTLS، sing-box، Mihomo/Clash و اشتراک Hiddify) همیشه sni و insecure=1 دارند.
- افزودن به Hiddify بدون timeout: فرمت اشتراک مسیرمحور شد (`/api/sub/:token/hiddify`، بدون query داخل دیپ‌لینک) و فرمت قدیمی query برای سازگاری ماند. «کپی لینک مستقیم AnyTLS» و QR به‌عنوان راه مطمئن برجسته شدند، با توضیح اینکه fetch اشتراک نیازمند رسیدن گوشی به پورت پنل است.
- گزارش تشخیصی و لاگ دقیق‌تر: نسخه واقعی هسته از لاگ پروسس/باینری خوانده می‌شود (دیگر v0.0.0 جعلی از آدرس 0.0.0.0 ساخته نمی‌شود)، سطح لاگ از `level=` واقعی خوانده می‌شود تا خطوط info خطا نشوند و برای هر کانفیگ SNI و insecure در گزارش می‌آید.

### English

- Clean SNI is now required: create/edit/bulk always need an SNI, with the original upstream presets (cloudflare.com, speedtest.net, yahoo.com, zoom.us) and cloudflare.com preselected; the SNI off-switch is gone. insecure defaults on and turning it off warns that the client will not connect. Reason: the anytls certificate is self-signed, so a config without SNI/insecure never connected in Hiddify.
- Automatic migration of existing configs: a config without SNI gets the clean default and insecure=false is flipped on once; password/port/subscription token are untouched and processes are not restarted. Every output (AnyTLS link, sing-box, Mihomo/Clash, Hiddify subscription) always carries sni and insecure=1.
- Hiddify import without timeout: the subscription format is path-based now (`/api/sub/:token/hiddify`, no query inside the deep link); the legacy query form still works. "Copy direct AnyTLS link" and QR are prominent as the reliable path, with a note that subscription fetch needs the phone to reach the panel port.
- Truer diagnostics and logs: the real core version is read from the process log/binary (no more bogus v0.0.0 parsed from 0.0.0.0), log level comes from the real `level=` field so info lines are not errors, and each config's SNI/insecure appear in the report.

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
