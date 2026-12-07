package server

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"

	"github.com/nikvpn-iran/nikvpn-war/internal/engine"
	"github.com/nikvpn-iran/nikvpn-war/internal/model"
	"github.com/nikvpn-iran/nikvpn-war/internal/store"
)

func (a *api) catalog() []model.Engine {
	if catalog, ok := any(a.manager).(interface{ Catalog() []model.Engine }); ok {
		return catalog.Catalog()
	}
	return engine.Catalog()
}

func (a *api) backup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Passphrase string `json:"passphrase"`
	}
	if !decode(w, r, &body) {
		return
	}
	data, err := a.store.Export(body.Passphrase)
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="nikvpn-war-backup.nkv"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (a *api) restore(w http.ResponseWriter, r *http.Request) {
	a.lifecycle.Lock()
	defer a.lifecycle.Unlock()
	var body struct {
		Passphrase string `json:"passphrase"`
		Data       string `json:"data"`
	}
	if !decode(w, r, &body) {
		return
	}
	if len(body.Data) > ((store.MaxBackupBytes+2)/3)*4 {
		fail(w, http.StatusRequestEntityTooLarge, "backup exceeds size limit")
		return
	}
	data, err := base64.StdEncoding.Strict().DecodeString(body.Data)
	if err != nil {
		fail(w, http.StatusBadRequest, "backup data must be standard base64")
		return
	}
	// A restore must not silently replace the definitions of running processes.
	for _, run := range a.manager.List() {
		if run.State == "running" || run.State == "starting" {
			fail(w, http.StatusConflict, "stop managed profiles before restoring a backup")
			return
		}
	}
	if err = a.store.Restore(data, body.Passphrase); err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	ok(w)
}

func (a *api) offline(w http.ResponseWriter, r *http.Request) {
	// This bundle deliberately uses static placeholder templates. User profile
	// configs can contain secrets in arbitrary nested upstream JSON fields.
	catalog := append([]model.Engine{}, a.catalog()...)
	for i := range catalog {
		catalog[i].BinaryPath = ""
	}
	catalogJSON, err := json.MarshalIndent(catalog, "", "  ")
	if err != nil {
		fail(w, http.StatusInternalServerError, "catalog could not be encoded")
		return
	}
	files := []struct {
		name string
		data []byte
	}{
		{"README.md", []byte(offlineGuide)},
		{"README_FA.md", []byte(offlineGuideFA)},
		{"engines.json", catalogJSON},
		{"templates/xray-client.json", []byte(xrayTemplate)},
		{"templates/existing-proxy-profile.json", []byte(proxyTemplate)},
		{"guides/security.md", []byte(securityGuide)},
		{"guides/troubleshooting.md", []byte(troubleshootingGuide)},
	}
	var buffer bytes.Buffer
	zw := zip.NewWriter(&buffer)
	for _, file := range files {
		entry, createErr := zw.Create(file.name)
		if createErr != nil {
			fail(w, http.StatusInternalServerError, "offline bundle could not be created")
			return
		}
		if _, err = entry.Write(file.data); err != nil {
			fail(w, http.StatusInternalServerError, "offline bundle could not be written")
			return
		}
	}
	if err = zw.Close(); err != nil {
		fail(w, http.StatusInternalServerError, "offline bundle could not be completed")
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="nikvpn-war-offline.zip"`)
	_, _ = w.Write(buffer.Bytes())
}

const offlineGuide = `# nikvpn-war offline connectivity toolbox

This guide and its templates work without a CDN, account, or remote login.
This download contains documentation, the upstream engine catalog and placeholder
templates. It does not contain application binaries or engine executables. Use a
separately built release bundle to transfer the complete application.

1. Run the application on 127.0.0.1:8787. Keep the data directory private.
2. Import a trusted proxy link/native Xray JSON, or create your own profile.
3. Obtain engine binaries independently from their original upstream projects.
   Check the upstream release and license, then verify the exact SHA256 in the
   application. No installer is run. HTTP registration accepts only files in the
   application's engines directory.
4. Generate and review native client/server configuration. Provision remote
   servers yourself. The application never runs remote deployment commands.
5. Start a supported verified client or configure an existing explicit proxyUrl.
6. Probe the profile. Only a real verified HTTPS response through its proxy can
   be healthy. TCP/DNS/direct HTTPS results describe reachability only.
7. Select a profile for the application proxy, then configure your browser/app
   to use the proxy address shown in Settings. This does not change OS routing.
8. Emergency mode checks at most 16 enabled profiles, with at most 4 workers and
   a 45-second budget. Automatic selection requires AutoFailover to be enabled
   and a healthy, tested proxy endpoint. Existing selections remain otherwise.

No method is guaranteed to work on every network. Engine integration levels and
requirements are in engines.json. Original projects retain their names/licenses.
These templates contain placeholders, not working service access or credentials.
`

const offlineGuideFA = `# راهنمای آفلاین nikvpn-war

این بسته فقط راهنما، فهرست موتورهای اصلی و قالب‌های بدون اطلاعات خصوصی است.
برای انتقال خود برنامه، ZIP انتشار مناسب سیستم را جداگانه نگه دارید.
موتورهای بالادستی و کانفیگ خصوصی شما در این بسته وجود ندارند.

۱. برنامه را روی 127.0.0.1:8787 اجرا و پوشهٔ داده را خصوصی نگه دارید.
۲. فایل موتورهای موردنیاز را پیش از قطعی از منبع اصلی دریافت کنید؛
   آن‌ها را در پوشهٔ engines داخل پوشهٔ داده بگذارید و SHA256 مورد اعتماد را ثبت کنید.
۳. لینک خصوصی یا کانفیگ خود را وارد کنید. کانفیگ سرور، دامنه و کلیدها
   باید در سمت مقابل هم آماده باشند؛ صدور بستهٔ سرور به معنی نصب آن نیست.
۴. موتور قابل مدیریت را شروع یا proxyUrl یک پراکسی موجود را مشخص کنید.
۵. آزمایش HTTPS پروفایل را اجرا کنید. اجرای فرایند، پاسخ DNS و دسترس‌پذیری TCP
   به‌تنهایی سلامت تونل را ثابت نمی‌کنند. فقط پاسخ HTTPS معتبر از خود پراکسی
   برای مقصد آزمایش، عبور واقعی را تأیید می‌کند.
۶. پروفایل را فعال و پراکسی برنامه‌ها را روی نشانی نمایش‌داده‌شده در تنظیمات قرار دهید.
   پراکسی مشترک TCP است؛ مسیر سیستم، VPN سراسری یا UDP را خودکار تغییر نمی‌دهد.
۷. حالت اضطراری حداکثر ۱۶ پروفایل فعال و از قبل آماده‌شده را آزمایش می‌کند.
   انتخاب خودکار فقط با تنظیم autoFailover و نتیجهٔ واقعی سالم انجام می‌شود.
۸. برای انتقال دادهٔ خصوصی، از پشتیبان رمزدار پنل استفاده کنید؛ این راهنما پشتیبان نیست.

اگر هیچ مسیر رفت‌وبرگشت خارجی باقی نمانده باشد، پنل محلی به‌تنهایی اینترنت ایجاد نمی‌کند.
نتیجهٔ تست از دستگاه میزبان پنل است و نتیجهٔ خط یا سیم‌کارت دیگری را ثابت نمی‌کند.
دسترسی پنل روی سرور را با SSH forwarding یا HTTPS و رمز مدیریت محافظت کنید.
`

const securityGuide = `# Local state and backups

state.enc is AES-256-GCM encrypted; local.key is the local decryption key. Keep
both in the private application data directory. Anyone who can read both can
decrypt local state. This is not protection against malware in your user account.

Portable backups are AES-256-GCM authenticated with a fresh salt and nonce and a
PBKDF2-HMAC-SHA256 key (600,000 iterations). Use a unique strong passphrase of at
least 12 characters, preferably several random words. The passphrase is not
stored. Losing it makes a portable backup unrecoverable. Executable paths are
removed from portable backups; verify local engines again on the new machine.
Restore validates the complete bounded state before replacing current state.

The offline ZIP never includes saved profiles, subscriptions, passwords, keys,
or upstream native configurations. Download configurations separately only when
you intend to handle their credentials securely.

The API checks Host/Origin and uses HttpOnly SameSite=Strict session cookies.
Non-loopback use requires an explicit admin password of at least 12 characters.
An HTTP listener does not encrypt remote traffic; use a trusted TLS transport
for remote administration. No broad CORS or unauthenticated remote API is enabled.
`

const troubleshootingGuide = `# Read probe evidence accurately

- running: the engine process exists; internet access has not been established.
- reachable over TCP: only a TCP handshake succeeded.
- reachable over DNS: a resolver answered a fresh DNS question.
- reachable over direct HTTPS: this machine reached a TLS-verified target.
- healthy through tunnel: the chosen proxy delivered a verified HTTPS response
  for the tested target. It does not prove access to every service or hide all
  browser/application traffic automatically.

Check your remote server, credentials, certificate, delegated DNS domain and
upstream requirements. A raw forwarding port is not automatically SOCKS/HTTP.
For dnstt and other TCP forwarders, explicitly configure a real proxy endpoint.
Do not disable certificate verification to obtain a passing result. No host
firewall, system routing or DNS settings are changed by these API operations.
`

const xrayTemplate = `{
  "log": {"loglevel": "warning"},
  "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"auth": "noauth", "udp": false}}],
  "outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": "SERVER.example", "port": 443, "users": [{"id": "REPLACE_WITH_YOUR_UUID", "encryption": "none"}]}]}, "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "SERVER.example", "allowInsecure": false}}}]
}
`

const proxyTemplate = `{
  "name": "Existing trusted local proxy",
  "engine": "tor",
  "role": "client",
  "proxyUrl": "socks5://127.0.0.1:9050",
  "targetUrl": "https://www.gstatic.com/generate_204",
  "enabled": false
}
`
