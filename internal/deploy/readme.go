package deploy

const readmeEN = `# nikvpn-war private offline server bundle

PRIVATE PLAINTEXT ARCHIVE. Native server configs and generator notes can contain
private keys, passwords, tokens and source data. The ZIP is not encrypted. Keep
the archive and its extracted directory accessible only to its owner (directory
0700, files 0600). Do not upload it to a public repository, paste it into support
logs or share it as the public offline toolbox. Transfer it by a trusted channel.
Some extractors ignore ZIP permission bits; set restrictive permissions yourself.
Neither README nor manifest names include node addresses, input names or keys.

This bundle is prepared locally. It does not log into a node, fetch software,
alter a firewall, change DNS, disable a host service, or test tunnel connectivity.
The target node is informational: its SSH user/host are never executed or used
to invent bind addresses. The server configs come from engine.Generate with
role=server. Only selected profiles with that role are included.

## Review and supply binaries while offline

1. Read plan.json. "ready" means a reviewed installable command format, NOT a
   running or tested tunnel. "manual" contains native config/instructions but no
   automatic service; "unsupported" has no usable native server config. Each
   profile uses an opaque directory ID. No client profile becomes a server.
2. Review every profiles/*/server.* and generator-notes.json privately. Notes
   are data, never installation commands. A generated configuration can require
   authentication, matching clients, a domain, TLS certificates, key files, or
   Xray geosite/geoip assets that are not supplied. Review all dependencies and
   put required external files in an explicit, service-readable private path;
   ProtectHome prevents reading files from /root or a user's home. Do not widen
   permissions on a private key. Update and review configs and manifests after
   making any intentional changes.
3. Obtain the exact upstream Linux engine release for your target CPU on a
   trusted machine, or build reviewed source yourself. Verify its provenance,
   upstream signature/checksum and license independently. Do not run an upstream
   installer. Put the reviewed executable in bin/ using its required name from
   plan.json (for example bin/xray or bin/backhaul). No binary is included here.
4. Put the independently verified expected SHA256 in bin/<binary>.sha256 as
   exactly 64 hexadecimal digits, optionally followed by one newline. This
   sidecar is required even when binaries are added after ZIP creation. Merely
   hashing an untrusted download does not establish its provenance. No engine
   executable, even --version, runs during installation. ELF/CPU compatibility
   checks cannot prove a dynamic loader or all runtime dependencies are present.
5. Check the generated content with: sha256sum --check MANIFEST.sha256
   The manifest covers all original files except itself. Added binaries use
   their own sidecars. A checksum detects corruption; it is not a signature.
   Review install.sh and systemd/*.service before invoking a privileged script.

## Install locally on a reviewed Debian/Ubuntu server

Use a running systemd host with bash, coreutils, findutils, awk, passwd tools and
ss from iproute2 already installed from trusted local media. No apt command or
network access runs in the installer. Work in a private extracted directory.
Run: sudo /bin/bash ./install.sh

The installer requires root to create dedicated system users, install files and
register units. Engines run as separate non-login users, not root. No web panel
is installed. Config files are root-owned and only readable by their service
group (0640); manual-only configs stay root-only (0600). Binaries are root-owned
under /opt/nikvpn-war/bin; configs are under /opt/nikvpn-war/profiles/<opaque-id>.
The working directory is that private profile directory, so relative key/cert
paths resolve there. It is read-only to the engine; writable state has its own
systemd StateDirectory under /var/lib/nikvpn-war-<opaque-id>.
Only CAP_NET_BIND_SERVICE is granted when a configured port is below 1024. No
NET_ADMIN capability, firewall rule, remote administration listener, host DNS
change or root tunnel process is configured.

All TCP and UDP listener ports of an automatic recipe are checked before any
installation changes and on service start. Reservations are conservative across
all local IPs and both protocols. Overlap between automatic profiles is rejected;
there is no automatic port selection, process termination or service disabling.
This check cannot eliminate a race with another process binding afterward.
Already running generated services and already enabled target units must be
stopped/disabled explicitly by you before replacement. Existing regular files
are preserved under /opt/nikvpn-war/backups/install.<random>/, private to root.
The installer refuses symlink destinations, insecure ownership/permissions and
non-regular source files. A failure can leave a partial installation; consult the
printed backup path and restore reviewed files manually before retrying.

Every new unit is left stopped and disabled. Review its exact ExecStart and
config, then start the specific service name shown in plan.json with systemctl.
Enable it for boot only after you independently verify its behavior. A running
process, open port or successful TCP handshake does not establish healthy tunnel
egress. Test authenticated traffic through the complete tunnel with real HTTPS
and certificate verification. An external firewall or provider security group
may need a narrow, deliberate rule; this bundle never adds one.

## DNS delegation is a separate operator action

dnstt and other authoritative DNS tunnels require a domain you control. Outside
this bundle, create an A/AAAA record for the server nameserver and delegate a
separate tunnel subdomain with an NS record pointing at that nameserver. Keep
the nameserver hostname outside the delegated tunnel zone. Verify authoritative
resolution and UDP 53 reachability from another network. Check existing local
DNS listeners first. Do not disable systemd-resolved, bind9 or another host
resolver to make a port available. A nonprivileged listener needs a separately
reviewed forwarding/routing design; the bundle adds no NAT/firewall rules.
dnstt transports TCP streams to a chosen upstream; it does not itself provide
a SOCKS/HTTP proxy or a TUN interface. A protected loopback upstream must already
exist and client authentication still needs review.

## Original projects and compatibility limits

Xray-core: https://github.com/XTLS/Xray-core (MPL-2.0).
Its reviewed command is xray run -config <native-json>. This recipe accepts
strict JSON and enumerable numeric TCP/UDP inbounds. JSON comments, port ranges,
Unix sockets, TUN and unknown inbound protocols require manual deployment.

Backhaul: https://github.com/Musixal/Backhaul (AGPL-3.0).
Its reviewed command is backhaul -c <native-toml>. To prevent an unexpected
monitoring listener and host optimizations, automatic deployment requires
explicit web_port=0, sniffer=false and skip_optz=true plus an enumerable server
bind_addr and ports list. Other configs remain manual. This bundle does not
rewrite a config or claim all Backhaul versions implement the same options.

dnstt: https://www.bamsoftware.com/software/dnstt/ (public domain).
Its server uses CLI arguments and a private-key file. The exact generated JSON
argument document is validated and translated into systemd argv, not executed
as shell or passed as a native config. Automatic deployment requires a loopback
TCP target and the 64-hex-character private key in the profile Secret field.
An optional PublicKey must match the X25519 private key. Missing keys, other
arguments or remote targets remain manual. The generated UDP listener is 5300;
UDP/53 delegation/forwarding is an external requirement. Keys are put in the
private server.key file, never a public unit or environment variable.

MasterDnsVPN: https://github.com/masterking32/MasterDnsVPN (MIT).
This adapter targets the Go server only, with masterdnsvpn-server -config
<native-toml> -nowait. The exact generated method-5 AES-256-GCM config requires
a 32-byte printable ASCII shared key in profile Secret; it is copied into the
private encrypt_key.txt beside the native config. Other key lengths remain
manual because upstream would otherwise try to replace the key. WARN/ERROR
logging is required: the reviewed upstream Go server logs its active key at
INFO. Do not increase its logging level or publish its logs without review.

GooseRelayVPN: https://github.com/Kianmhz/GooseRelayVPN (MIT).
The reviewed command is goose-server -config <native-json>. This recipe needs
the exact server JSON fields, explicit IP/port and a 64-hex-character tunnel_key.
Apps Script deployment, its public entry point, Google account quotas and the
matching client are provisioned externally; none are created by this bundle.
No promise of Google reachability or tunnel throughput is made.

Other engines and incompatible schema versions remain explicitly manual or
unsupported. This package does not relabel upstreams or bundle their binaries,
source or licenses. Preserve original licenses/notices when adding binaries,
and satisfy their redistribution/source obligations before sharing any bundle.
`

const readmeFA = `# بستهٔ خصوصی و آفلاین استقرار سرور nikvpn-war

این ZIP رمزگذاری نشده و خصوصی است. تنظیمات بومی سرور و یادداشت‌های مولد
ممکن است کلید خصوصی، گذرواژه یا توکن داشته باشند. فایل ZIP و پوشهٔ استخراج‌شده
را فقط در دسترس مالک نگه دارید: مجوز پوشه 0700 و فایل‌ها 0600. بعضی ابزارهای
استخراج مجوزهای ZIP را رعایت نمی‌کنند. این بسته را در مخزن عمومی، گزارش خطا
یا بستهٔ عمومی آفلاین منتشر نکنید؛ انتقال آن باید از مسیر مورد اعتماد باشد.
نام‌های ورودی، آدرس گره و کلیدها در README یا نام‌های manifest درج نمی‌شوند.

ساخت این بسته کاملاً محلی است: هیچ اتصال به گره، دریافت باینری، اجرای فرمان
راه دور، تغییر دیوارهٔ آتش، تغییر DNS یا توقف سرویس میزبان انجام نمی‌شود.
تنظیمات با engine.Generate و نقش server تهیه شده‌اند. فقط پروفایل‌های انتخابی
با نقش server وارد می‌شوند؛ پروفایل کلاینت خودکار به سرور تبدیل نمی‌شود.

## بازبینی و افزودن باینری محلی

۱. plan.json را بخوانید. ready یعنی قالب فرمان نصب قابل بررسی است و به معنی
تونل سالم یا آزمایش‌شده نیست. manual یعنی تنظیمات یا دستورالعمل بومی برای
بررسی دستی وجود دارد ولی سرویس خودکار ساخته نشده است. unsupported یعنی مولد
تنظیمات قابل استفاده برای سرور ارائه نکرده است. شناسهٔ پوشه‌ها مبهم است.

۲. فایل‌های profiles/*/server.* و generator-notes.json را خصوصی بررسی کنید.
یادداشت‌ها داده هستند و اجرا نمی‌شوند. گواهی TLS، فایل کلید، دارایی‌های Xray،
دامنه و کلاینت سازگار ممکن است جداگانه لازم باشند. مسیر و مجوز فایل‌های
بیرونی را برای همان کاربر سرویس بررسی کنید. ProtectHome دسترسی سرویس به
/root و پوشهٔ خانگی کاربران را می‌بندد. مجوز کلید خصوصی را عمومی نکنید.
پس از هر تغییر عمدی، manifest را نیز آگاهانه به‌روز و بازبینی کنید.

۳. نسخهٔ اصلی و بازبینی‌شدهٔ باینری Linux مناسب پردازندهٔ سرور را از قبل روی
رایانهٔ مورد اعتماد آماده کنید. منشأ، امضا یا چک‌سام مستقل upstream و مجوز آن
را بررسی کنید. نصب‌کنندهٔ پروژه‌های بالادستی را اجرا نکنید. باینری را با نام
درج‌شده در plan.json داخل bin/ بگذارید؛ مانند bin/xray یا bin/backhaul.
باینری در بستهٔ تولیدشده وجود ندارد و چیزی دریافت نمی‌شود.

۴. SHA256 مورد انتظار و مستقلاً تأییدشده را در bin/<binary>.sha256 بگذارید:
فقط ۶۴ رقم هگزادسیمال و در صورت نیاز یک خط جدید. هش‌کردن یک فایل نامطمئن
به‌تنهایی منشأ آن را تأیید نمی‌کند. نصب‌کننده باینری موتور را حتی با --version
اجرا نمی‌کند؛ فقط هش، قالب ELF و معماری CPU را بررسی می‌کند. وابستگی‌های
اجرایی و سازگاری دقیق نسخه همچنان باید جداگانه بررسی شوند.

۵. صحت فایل‌های اولیه را با sha256sum --check MANIFEST.sha256 بررسی کنید.
خود manifest در فهرست خودش نیست و باینری‌های افزوده‌شده فایل هش جدا دارند.
چک‌سام امضای دیجیتال نیست. install.sh و سرویس‌های systemd را پیش از اجرای
دسترسی root بررسی کنید.

## نصب روی سرور Ubuntu یا Debian

میزبان باید systemd فعال، bash، coreutils، findutils، awk، ابزارهای passwd و
دستور ss از iproute2 داشته باشد. این پیش‌نیازها را از رسانهٔ محلی مورد اعتماد
نصب کنید. نصب‌کننده نه apt اجرا می‌کند و نه به شبکه وصل می‌شود. در پوشهٔ خصوصی:

sudo /bin/bash ./install.sh

دسترسی root فقط برای ثبت سرویس، نصب فایل‌ها و ساخت کاربران اختصاصی لازم است.
خود موتور با کاربر سیستمی بدون امکان ورود اجرا می‌شود؛ پنل وب نصب نمی‌شود.
باینری‌ها زیر /opt/nikvpn-war/bin و تنظیمات زیر
/opt/nikvpn-war/profiles/<opaque-id> قرار می‌گیرند. تنظیمات سرویس متعلق به root
و فقط برای گروه همان سرویس خواندنی هستند (0640)؛ تنظیمات دستی 0600 می‌مانند.
فقط برای درگاه زیر 1024 قابلیت محدود CAP_NET_BIND_SERVICE داده می‌شود؛
NET_ADMIN، تغییر فایروال، تغییر DNS میزبان و شنوندهٔ مدیریت راه دور وجود ندارد.

درگاه‌های TCP و UDP سرویس‌های خودکار پیش از نصب و هنگام شروع سرویس بررسی
می‌شوند. بررسی روی همهٔ آدرس‌های محلی و هر دو پروتکل محافظه‌کارانه است.
پروفایل‌های دارای درگاه مشترک رد می‌شوند. هیچ پردازه‌ای کشته و هیچ سرویس
میزبانی متوقف نمی‌شود. رقابت برای اشغال درگاه پس از بررسی همچنان ممکن است.
سرویس تولیدشدهٔ فعال یا واحد مقصدی که از قبل برای بوت فعال است باید ابتدا
صریحاً توسط خود شما متوقف یا غیرفعال شود. فایل‌های قبلی در مسیر خصوصی
/opt/nikvpn-war/backups/install.<random>/ نگه‌داری می‌شوند. مسیرهای symlink،
مالکیت ناامن و فایل‌های غیرعادی رد می‌شوند. شکست نصب ممکن است نصب ناقص باقی
بگذارد؛ مسیر پشتیبان چاپ‌شده را بررسی و فایل‌های بازبینی‌شده را دستی بازیابی کنید.

هیچ سرویس جدیدی خودکار start یا enable نمی‌شود. پس از بازبینی تنظیمات و
ExecStart، همان نام سرویس درج‌شده در plan.json را با systemctl شروع کنید.
فعال‌سازی برای بوت را پس از آزمایش مستقل انجام دهید. پردازهٔ فعال، پینگ،
درگاه باز یا اتصال TCP به معنی تونل سالم نیست. عبور واقعی HTTPS از کل تونل
را با احراز هویت و بررسی گواهی TLS آزمایش کنید. قواعد محدود فایروال بیرونی
یا ارائه‌دهنده در صورت نیاز تصمیم مستقل شما هستند؛ بسته قاعده‌ای اضافه نمی‌کند.

## واگذاری DNS بیرون از بسته انجام می‌شود

برای dnstt و تونل DNS مقتدر به دامنه‌ای که کنترل می‌کنید نیاز دارید. در پنل
DNS خود یک A/AAAA برای nameserver سرور بسازید و یک زیردامنهٔ مجزا را با NS به
آن واگذار کنید. نام میزبان nameserver را بیرون از ناحیهٔ تونل نگه دارید.
پاسخ مقتدر و دسترسی UDP 53 را از شبکه‌ای دیگر بررسی کنید. ابتدا شنونده‌های
DNS موجود را بشناسید؛ systemd-resolved، bind9 و سرویس‌های میزبان را خاموش
نکنید. استفاده از درگاه بالاتر به طرح مستقل و بازبینی‌شدهٔ هدایت درگاه نیاز
دارد و این بسته NAT یا قاعدهٔ فایروال ایجاد نمی‌کند. dnstt فقط جریان TCP را
به upstream انتخابی می‌رساند؛ خودش SOCKS/HTTP proxy یا رابط TUN نیست.
upstream محافظت‌شدهٔ loopback و بازبینی احراز هویت کلاینت جداگانه لازم است.

## نام‌های اصلی و محدودیت‌ها

Xray-core: https://github.com/XTLS/Xray-core — MPL-2.0
فرمان سازگار: xray run -config <native-json>. فقط JSON صریح با درگاه‌های عددی
و پروتکل‌های ورودی بررسی‌شده خودکار می‌شود؛ توضیح JSON، بازهٔ درگاه، Unix socket،
TUN و پروتکل ناشناخته نیازمند بررسی دستی است.

Backhaul: https://github.com/Musixal/Backhaul — AGPL-3.0
فرمان سازگار: backhaul -c <native-toml>. نصب خودکار به web_port=0،
sniffer=false و skip_optz=true صریح و فهرست درگاه‌های قابل شمارش نیاز دارد.
این شرط از شنوندهٔ نظارتی پیش‌بینی‌نشده و بهینه‌سازی میزبان جلوگیری می‌کند.
سایر تنظیمات دستی باقی می‌مانند؛ تنظیمات بی‌صدا بازنویسی نمی‌شوند.

dnstt: https://www.bamsoftware.com/software/dnstt/ — public domain
سند JSON مولد فقط آرایهٔ آرگومان است و تنظیمات بومی dnstt نیست. فقط قالب دقیق
بررسی‌شده به آرگومان systemd تبدیل می‌شود؛ متن shell اجرا نمی‌شود. برای سرویس
خودکار یک مقصد TCP از نوع loopback و کلید خصوصی ۶۴ رقم هگزادسیمال در Secret
لازم است. PublicKey اختیاری باید با کلید X25519 تطبیق کند. کلید در server.key
خصوصی قرار می‌گیرد؛ نه در واحد عمومی یا environment. کلید غایب، قالب متفاوت
یا مقصد غیرمحلی نیازمند استقرار دستی است. هدایت UDP 53 به شنوندهٔ تولیدشدهٔ
5300 و واگذاری DNS بیرون از بسته انجام می‌شوند.

MasterDnsVPN: https://github.com/masterking32/MasterDnsVPN — MIT
فقط نسخهٔ Go و قالب TOML دقیق مولد پشتیبانی می‌شود. فرمان بررسی‌شده:
masterdnsvpn-server -config <native-toml> -nowait
روش ۵ AES-256-GCM به کلید متنی ASCII دقیقاً ۳۲ بایتی در Secret نیاز دارد؛ کلید
در encrypt_key.txt خصوصی کنار تنظیمات قرار می‌گیرد. طول دیگر دستی باقی می‌ماند
چون upstream ممکن است کلید را عوض کند. فقط ثبت WARN/ERROR پذیرفته می‌شود؛
نسخهٔ بررسی‌شدهٔ upstream کلید فعال را در سطح INFO ثبت می‌کند. سطح ثبت را
بدون بازبینی افزایش ندهید و لاگ حاوی کلید منتشر نکنید.

GooseRelayVPN: https://github.com/Kianmhz/GooseRelayVPN — MIT
فرمان بررسی‌شده goose-server -config <native-json> است. قالب دقیق JSON سرور،
IP و درگاه صریح و tunnel_key با ۶۴ رقم هگزادسیمال لازم‌اند. Apps Script، ورودی
عمومی آن، سهمیهٔ حساب Google و کلاینت سازگار بیرون از بسته تهیه می‌شوند؛
هیچ ادعایی دربارهٔ دسترسی Google یا سرعت تونل وجود ندارد.

سایر موتورها یا قالب‌های ناسازگار صریحاً دستی یا پشتیبانی‌نشده باقی می‌مانند.
هنگام افزودن و بازنشر باینری، نام، مجوز، اعلان‌ها و تعهدات توزیع و ارائهٔ
سورس پروژهٔ اصلی را حفظ کنید. متن کامل‌تر راهنما در README_EN.md موجود است.
`

const binaryReadme = `PRIVATE OFFLINE BINARY INPUT DIRECTORY

No executable is included or downloaded. For each ready profile, use the fixed
binary name in plan.json. Supply a reviewed Linux ELF executable for your host
CPU and a <binary>.sha256 sidecar containing only its independently verified
64-digit SHA256. Read README_EN.md or README_FA.md first.

The original MANIFEST.sha256 covers this README, not binaries added later.
The installer copies only known required binaries, verifies them in a private
root-owned staging directory and never executes them during installation.
Preserve original project licenses/notices and redistribution obligations.
`
