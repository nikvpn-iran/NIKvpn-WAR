package cloud

import (
	"fmt"
	"net/url"
	"strings"
)

func readme(req Request) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<div dir="rtl" align="right">

# بستهٔ خصوصی استقرار رلهٔ HTTP

این ZIP خصوصی است. کد رلهٔ HTTP کلید x-relay-key را دارد. آن را در مخزن عمومی، پیام عمومی یا پوشهٔ قابل دانلود وب قرار ندهید. فقط فایل‌های اجرای معرفی‌شده در پایین را مستقر کنید؛ PRIVATE.txt، deployment.json و این راهنما برای انتشار عمومی نیستند. مجوز فایل‌های ZIP برابر 0600 است؛ بعضی ابزارهای ویندوز/میزبان این مجوز را حفظ نمی‌کنند و باید دسترسی فایل را خودتان بررسی کنید. پس از افشای بسته، کلید را عوض و دوباره مستقر کنید. بدنه و هدر احراز هویت را در لاگ‌ها ثبت نکنید.

سرویس: %s
بالادست ثابت: %s
پیشوند مسیر عمومی: %s
نشانی عمومی اعلام‌شده: %s

این قالب‌ها کد کوچک و مستقل برای رلهٔ HTTP هستند و پروتکل تازه‌ای نمی‌سازند. پروتکل XHTTP متعلق به Xray-core است: https://github.com/XTLS/Xray-core (مجوز MPL-2.0). فقط از نسخه، مجوز و تنظیمات واقعی پروژهٔ اصلی استفاده کنید. XHTTP به سرور خروجی سازگار و کلاینتی نیاز دارد که بتواند هدر x-relay-key را در همهٔ درخواست‌های انتقال بفرستد. این بسته سرور Xray، کانفیگ کامل تونل، MITM یا کلاینت جدید تولید نمی‌کند.

## مسیر و امنیت رله‌های HTTP

برای Workers، Vercel، Netlify و PHP، هدر x-relay-key باید همان کلید تصادفی فرم خروجی باشد؛ کلید در راهنما تکرار نشده است. حداقل ۱۶ نویسهٔ تصادفی base64url پذیرفته می‌شود؛ توصیه: ۳۲ بایت از مولد رمزنگارانهٔ سیستم و تبدیل به base64url بدون padding. صرف طول رشته، تصادفی‌بودن آن را ثابت نمی‌کند. AuthKey در Google Apps Script استفاده یا جاسازی نمی‌شود؛ توضیح آن جداست.

تنها پیشوند انتخاب‌شده با مرز کامل مسیر قبول می‌شود. پسوند همان مسیر به base path بالادست ثابت اضافه و query بدون استفاده برای انتخاب میزبان منتقل می‌شود. نمونه: پیشوند /relay و بالادست https://origin.example/xhttp، درخواست /relay/session/1?x_padding=abc را به https://origin.example/xhttp/session/1?x_padding=abc می‌برد. درخواست دقیق /relay به /xhttp می‌رود. پیشوند / تمام مسیر عمومی را به base path اضافه می‌کند. مسیرهای دارای درصدگذاری، backslash، // یا قطعهٔ . و .. رد می‌شوند. پارامتر url یا هدر Host نمی‌تواند مقصد را تغییر دهد. نام DNS را فقط به میزبان عمومی تحت کنترل خود متصل و گواهی معتبر TLS نصب کنید؛ سازندهٔ ZIP مالکیت یا پاسخ DNS آینده را بررسی نمی‌کند. از دامنه‌ای که به شبکهٔ خصوصی resolve می‌شود استفاده نکنید.

هدرهای hop-by-hop، هدرهای نام‌برده در Connection، Host، Content-Length، هدرهای هویت پراکسی و x-relay-key منتقل نمی‌شوند. Accept-Encoding: identity به بالادست فرستاده می‌شود؛ پلتفرم ممکن است HTTP را بازنویسی کند. بدنهٔ درخواست و پاسخ در کد رله‌های HTTP با stream/pipe/cURL منتقل می‌شود، بدون جمع‌کردن کامل پاسخ در حافظه. TLS validation روشن است و redirect بالادست دنبال نمی‌شود؛ 301/302/303/307/308 خطای 502 می‌دهند. پاسخ و درخواست cache نمی‌شوند؛ قانون cache سفارشی CDN نباید این سیاست را override کند. GET/HEAD/POST/PUT/PATCH/DELETE/OPTIONS مجازند؛ CONNECT، ارتقای WebSocket، TCP/UDP دلخواه و انتقال شفاف تمام پروتکل‌ها پشتیبانی نمی‌شوند. CORS عمومی اضافه نشده است.

## ارزیابی واقعی

در استقرار خود، پاسخ بدون کلید و با کلید غلط باید 401 باشد. /relay-other نباید پیشوند /relay را دور بزند. مسیر درصدگذاری‌شده و redirect بالادست را بررسی کنید. ابتدا انتقال واقعی HTTPS از داخل پروکسی کلاینت سازگار را با داده و پاسخ شناخته‌شده انجام دهید؛ سپس آپلود/دانلود بزرگ، قطع اتصال، backpressure و مدت اتصال موردنیاز را آزمایش کنید. موفقیت build، deploy، ping، TCP یا شروع پردازش نشانهٔ سلامت تونل یا دسترسی اینترنت نیست. هیچ تست میدانی در این بسته ثبت یا ادعا نشده است.

برای XHTTP معمولاً packet-up را نخست آزمایش کنید. محدودیت بدنه، buffering آپلود، idle timeout و حداکثر زمان function می‌تواند stream-up یا stream-one را ناسازگار کند. حتی اگر کد stream باشد، زیرساخت میزبان ممکن است داده را buffer یا اتصال را قطع کند. این بسته سهمیه، هزینه یا دسترسی منطقه‌ای را تغییر نمی‌دهد. عبور از خاموشی سراسری/ملی یا قطع مسیر بین‌الملل تضمین نمی‌شود؛ بدون دسترسی واقعی به لبهٔ عمومی و egress خارجی مسیر کار نمی‌کند.

`, req.Provider, req.Upstream, req.Path, displayPublicURL(req))
	switch req.Provider {
	case "cloudflare-workers":
		b.WriteString(`## Cloudflare Workers

worker.mjs و wrangler.toml را در پروژهٔ Worker خود قرار دهید. با ابزار رسمی حساب خود (Wrangler یا داشبورد Workers) بازبینی و deploy کنید؛ این ZIP هیچ دستور ورود یا deploy را اجرا نمی‌کند. workers.dev در تنظیمات روشن است. دامنهٔ عمومی را پس از استقرار در کلاینت وارد کنید؛ مسیر پیشوند و هدر x-relay-key باید دقیق باشند. کلید به‌صورت ثابت در سورس خصوصی است؛ دسترسی پروژه و source mapها را محدود کنید. در استقرار عملی می‌توانید کلید را پس از بازبینی به Workers Secret منتقل کنید.

fetch با redirect: manual، cache: no-store و cf.cacheTtl: 0 کار می‌کند. پاسخ ReadableStream است؛ Workers یک مقصد HTTPS ثابت را fetch می‌کند و این قالب از API سوکت TCP استفاده نمی‌کند. هیچ قابلیت VLESS/WebSocket/UDP مستقل ساخته نمی‌شود. قواعد Cache Everything، Transform Rule یا Worker دیگری جلوی این Worker ممکن است رفتار را تغییر دهند.

سهمیهٔ دقیق به پلن و تنظیمات حساب وابسته است: تعداد درخواست روزانه، CPU time، حافظهٔ isolate، سقف اندازهٔ بدنهٔ ورودی، subrequest در هر invocation، اتصال‌های هم‌زمان و صورتحساب را در داشبورد همان حساب بررسی کنید. این بسته ظرفیت رزرو یا سهمیهٔ رایگان تضمینی ندارد. در Worker استاندارد سقف حافظهٔ مستند 128 MB است؛ اندازهٔ body و CPU/تعداد درخواست‌ها وابسته به پلن‌اند و این عدد جایگزین سند روز نیست. مهلت دریافت headers بالادست، قطع کلاینت و محدودیت زنجیرهٔ CDN نیز برقرارند.

مراجع اصلی: https://developers.cloudflare.com/workers/platform/limits/ و https://developers.cloudflare.com/workers/runtime-apis/fetch/ و https://developers.cloudflare.com/workers/runtime-apis/streams/
`)
	case "vercel":
		b.WriteString(`## Vercel Node.js

فایل‌های api/relay.js، package.json، vercel.json و .vercelignore را در پروژهٔ اختصاصی Node.js خود نگه دارید؛ framework preset را Other/بدون framework انتخاب و از ابزار رسمی خود برای deploy استفاده کنید. .vercelignore مانع ارسال README و metadata خصوصی به استقرار می‌شود؛ آن را حذف نکنید. وابستگی npm برای خود رله لازم نیست. Node 22.x در package.json درخواست شده و باید در پلن حساب قابل انتخاب باشد. rewrites پیشوند را به تابع می‌فرستند؛ تابع همچنان مسیر عمومی را کنترل می‌کند. درخواست مستقیم /api/relay به‌جای پیشوند 404 می‌گیرد، مگر آنکه پیشوند ریشه انتخاب شده باشد. نام مسیر را با مسیر API یک پروژهٔ دیگر تداخل ندهید.

کد از node:https و pipe/pipeline با backpressure استفاده می‌کند، TLS را با CA عادی Node بررسی می‌کند و برای مرحلهٔ اتصال بالادست ۱۵ ثانیه مهلت دارد. در vercel.json مقدار maxDuration برابر 60 ثانیه است؛ پس از پایان این مدت runtime می‌تواند stream را قطع کند. این مقدار فقط در محدودهٔ پلن قابل اعمال است و وعدهٔ اتصال دائمی نیست. برای اتصال بلند یا mode نیازمند full-duplex مناسب نیست.

Vercel می‌تواند ورودی تابع را قبل از اجرای کد buffer کند. محدودیت مستند payload تابع 4.5 MB است؛ محدودیت پاسخ streaming و پشتیبانی streaming را برای runtime/پلن روز خود بررسی کنید و بر اساس pipe کد، نامحدودبودن آپلود/دانلود را فرض نکنید. مدت invocation، concurrency، memory، تعداد invocation، پهنای باند و هزینهٔ Fluid Compute به پلن وابسته‌اند. XHTTP باید با packet-up و بدنهٔ کمتر از سقف جاری تست شود؛ stream-up/stream-one بدون تست واقعی قابل ادعا نیست. این قالب WebSocket server نیست.

مراجع اصلی: https://vercel.com/docs/functions/limitations و https://vercel.com/docs/functions/runtimes/node-js و https://vercel.com/docs/functions/streaming-functions
`)
	case "netlify-edge":
		b.WriteString(`## Netlify Edge Functions

netlify/edge-functions/relay.js، netlify.toml و پوشهٔ public را با ساختار همین ZIP در پروژهٔ اختصاصی Netlify قرار دهید؛ بدون وابستگی خارجی و بدون build فرانت‌اند است. فقط public پوشهٔ انتشار است؛ ریشهٔ ZIP و metadata را به‌صورت استاتیک منتشر نکنید. با فرایند رسمی خود Netlify را deploy کنید. مسیر دقیق پیشوند و مسیرهای زیرمجموعه در netlify.toml نگاشت شده‌اند. از plugin یا redirect دیگری که مسیر یا query را تغییر می‌دهد اجتناب کنید. تابع از context.next و محتوای سایت استفاده نمی‌کند و تنها fetch مقصد ثابت را انجام می‌دهد.

fetch و ReadableStream برای انتقال بدنه به‌کار رفته‌اند؛ این تابع HTTP proxy برای CONNECT یا سرور WebSocket نیست. response cache ممنوع است. Edge ممکن است قبل از اجرای کد آپلود را buffer کند یا زمان اجرای/idle اتصال را محدود کند؛ انتقال پاسخ streaming این محدودیت را حذف نمی‌کند.

سقف CPU، حافظه، wall time/idle time، اندازهٔ درخواست و پاسخ، تعداد invocation و پهنای باند Edge را برای پلن حساب بررسی کنید. این بسته عدد نامحدود یا اعتبار/سهمیهٔ ماهانهٔ تضمینی ندارد و نرخ یا محدودیت شبکه را دور نمی‌زند. سقف مدت اجرای تابع و رفتار stream ممکن است با Functions معمول Node متفاوت باشد؛ محدودیت همان Edge Functions ملاک است. برای آپلود مداوم XHTTP و هر mode فقط تست دادهٔ واقعی قابل اتکاست.

مراجع اصلی: https://docs.netlify.com/build/edge-functions/overview/ و https://docs.netlify.com/build/edge-functions/limits/ و https://docs.netlify.com/build/edge-functions/api/
`)
	case "php":
		b.WriteString(`## PHP در هاست اشتراکی

فقط relay.php و .htaccess را به document root یک دامنهٔ اختصاصی HTTPS منتقل کنید. PHP باید فایل را اجرا کند؛ اگر وب‌سرور سورس PHP را به کاربر می‌دهد، کلید افشا می‌شود و باید فوراً عوض شود. README، ZIP و deployment.json را بیرون public_html نگه دارید. PHP 8.1 یا بالاتر با ext-curl و CA bundle معتبر، Apache 2.4 با mod_rewrite و AllowOverride FileInfo لازم است. فایل .htaccess از END استفاده می‌کند. نصب روت، تغییر firewall یا سرویس سیستمی نیاز نیست. برای Nginx/LiteSpeed یا محیطی که .htaccess را قبول نمی‌کند، نگاشت دقیق معادل را با میزبان هماهنگ کنید؛ بدون نگاشت، مسیر عمومی تضمین نمی‌شود.

هاست باید از همان محیط PHP واقعاً به HTTPS بالادست خارجی egress داشته باشد. هاست داخل شبکهٔ قطع‌شده با نام دامنهٔ خارجی، خروجی خارجی ایجاد نمی‌کند. cURL فقط HTTPS ثابت را می‌خواند، redirect را دنبال نمی‌کند، گواهی/hostname را اعتبارسنجی می‌کند، upload را از php://input می‌خواند و response را chunk به chunk همراه flush می‌فرستد. روش‌های GET و HEAD بدنهٔ آپلود ندارند. زمان اتصال cURL پانزده ثانیه است و CURLOPT_TIMEOUT=0 فقط مهلت خود cURL را حذف می‌کند؛ محدودیت میزبان همچنان برقرار است.

Apache/FastCGI/PHP ممکن است کل آپلود را پیش از اجرای اسکریپت buffer کنند. output_buffering، compression، buffering وب‌سرور، post_max_size، محدودیت بدنهٔ Apache/WAF، max_execution_time، request_terminate_timeout در PHP-FPM، idle timeout و سقف worker/concurrent request، CPU، RAM، پهنای باند و egress پلن را بررسی کنید. X-Accel-Buffering: no و flush درخواست هستند و اجبار میزبان به stream نیستند. هر stream یک PHP worker را اشغال می‌کند؛ خطر مصرف سهمیه/قطع حساب را با محدودیت واقعی حساب بسنجید. دانلود و packet-up را ابتدا تست کنید؛ stream-up/full-duplex فرض نمی‌شود. هیچ TCP/UDP دلخواه یا تونل لایهٔ شبکه بدون سرور خروجی ایجاد نمی‌شود.

مراجع اصلی: https://www.php.net/manual/en/book.curl.php و https://www.php.net/manual/en/features.file-upload.php و https://httpd.apache.org/docs/2.4/rewrite/ و محدودیت رسمی پلن میزبان شما.
`)
	case "google-apps-script":
		b.WriteString(`## Google Apps Script و GooseRelayVPN

پروژهٔ اصلی GooseRelayVPN: https://github.com/Kianmhz/GooseRelayVPN (MIT). نسخهٔ upstream، فرمت JSON/body، رمزنگاری و احراز هویت همان پروژه ملاک‌اند. این قالب جایگزین پیاده‌سازی کامل آن نیست، پروتکل جدید/فیلد جدید/کلید جدید به پیام اضافه نمی‌کند و سازگاری با همهٔ نسخه‌ها ادعا نمی‌شود. فقط وقتی استفاده کنید که کلاینت و endpoint خروجی نسخهٔ انتخابی واقعاً یک POST متنی opaque سازگار را از طریق Apps Script می‌پذیرند. در غیر این صورت فایل استقرار همان نسخهٔ upstream را استفاده کنید.

Code.gs و appsscript.json را در پروژهٔ Apps Script حساب خود قرار دهید. نمایش manifest را در تنظیمات پروژه روشن و بازبینی کنید. با حساب خود دسترسی external_request را بدهید، Web app نسخه‌دار بسازید و نشانی /exec را در کلاینت موجود قرار دهید؛ /dev نشانی production نیست. Execute as و Who has access را طبق مدل امنیتی نسخهٔ اصلی و سیاست Google Workspace انتخاب کنید؛ حساب سازمانی ممکن است دسترسی عمومی را ممنوع کند. انتشار عمومی بدون payload احرازشده اجازهٔ مصرف سهمیهٔ شما را می‌دهد. این ZIP ورود یا deploy خودکار ندارد.

Google Apps Script هدر ورودی دلخواه از جمله x-relay-key را در رویداد doPost ارائه نمی‌کند؛ بنابراین AuthKey فرم در این خروجی استفاده یا ذخیره نشده و x-relay-key کنترل دسترسی ایجاد نمی‌کند. endpoint خروجی باید اعتبار payload رمزنگاری/احرازشدهٔ پروتکل موجود را پیش از کار واقعی بررسی کند. آن احراز هویت یا رمزگشایی را به این template اضافه نکنید. upstream ثابت است و تنها e.postData.contents بدون JSON.parse/stringify، decrypt یا wrap به همان URL ثابت POST می‌شود. مسیر و query ورودی برای انتخاب مقصد مصرف نمی‌شوند و Path فرم در این سرویس کاربرد routing ندارد.

UrlFetchApp و ContentService کاملاً buffer می‌کنند. رشتهٔ متنی Apps Script برای دادهٔ باینری byte-exact مناسب نیست. XHTTP، streaming، full-duplex، custom incoming headers، status بالادست و custom response headers قابل بازتولید نیستند. ContentService متن پاسخ را با MIME متن/JSON برمی‌گرداند و معمولاً خروجی را با redirect به script.googleusercontent.com ارائه می‌کند؛ کلاینت موجود باید این رفتار Google را پشتیبانی کند. خود fetch بالادست followRedirects: false و validateHttpsCertificates: true دارد؛ redirect بالادست رد می‌شود. خطای HTTP بالادست می‌تواند با status متفاوت Google به کلاینت برسد؛ سازگاری و تشخیص خطا باید در بدنهٔ موجود پروتکل باشد. doGet تعریف نشده است.

سقف‌های مستند معمول Apps Script: مدت هر اجرا ۶ دقیقه، اندازهٔ POST و پاسخ URL Fetch هر کدام ۵۰ MB در هر فراخوانی، ۲۰٬۰۰۰ URL Fetch در روز برای حساب consumer و ۱۰۰٬۰۰۰ برای Workspace. این اعداد رزرو یا تضمین نیستند؛ Google می‌تواند سهمیه را تغییر دهد و محدودیت حساب جدید/آزمایشی، اجرای هم‌زمان (مستند: ۳۰ اجرای هم‌زمان به‌ازای کاربر و ۱۰۰۰ به‌ازای script)، فضای حساب و سیاست سازمانی نیز برقرار است. هر POST حداقل یک fetch سهمیه مصرف می‌کند؛ سرویس برای تونل دائمی با سرعت یا ظرفیت تضمینی طراحی نشده است. سهمیهٔ دقیق و eligibility حساب خود را در سند و داشبورد روز بررسی کنید.

مراجع اصلی: https://developers.google.com/apps-script/guides/web و https://developers.google.com/apps-script/guides/content و https://developers.google.com/apps-script/reference/url-fetch/url-fetch-app و https://developers.google.com/apps-script/guides/services/quotas
`)
	}
	switch req.Provider {
	case "cloudflare-workers":
		b.WriteString("\n### فرمان استقرار\n\nاز پوشهٔ همین بسته و با Node.js سازگار، ابتدا نام Worker را در wrangler.toml یکتا کنید؛ سپس با حساب خودتان:\n\n<div dir=\"ltr\" align=\"left\">\n\n```sh\nnpx wrangler login\nnpx wrangler deploy\n```\n\n</div>\n")
	case "vercel":
		b.WriteString("\n### فرمان استقرار\n\nاز پوشهٔ همین بسته، با Node.js و پروژهٔ اختصاصی Other، فایل .vercelignore را حفظ کنید:\n\n<div dir=\"ltr\" align=\"left\">\n\n```sh\nnpx vercel login\nnpx vercel --prod\n```\n\n</div>\n")
	case "netlify-edge":
		b.WriteString("\n### فرمان استقرار\n\nاز ریشهٔ همین بسته با Node.js و Netlify CLI دارای پشتیبانی Edge manual deploy؛ سایت درست را در پرسش‌های CLI ایجاد یا انتخاب کنید:\n\n<div dir=\"ltr\" align=\"left\">\n\n```sh\nnpx netlify-cli login\nnpx netlify-cli deploy --prod --dir=public\n```\n\n</div>\n")
	}
	b.WriteString("\n</div>\n")
	return b.String()
}

func displayPublicURL(req Request) string {
	if req.PublicURL == "" {
		return "تعیین نشده؛ پس از deploy نشانی واقعی را در کلاینت ثبت کنید"
	}
	if req.Provider == "google-apps-script" {
		return req.PublicURL
	}
	u, err := url.Parse(req.PublicURL)
	if err != nil {
		return req.PublicURL
	}
	u.Path = req.Path
	return u.String()
}
