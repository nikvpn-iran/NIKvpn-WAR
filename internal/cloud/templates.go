package cloud

import (
	"encoding/json"
	"regexp"
	"strings"
)

func providerFiles(req Request) []archiveFile {
	constants := "// PRIVATE: this source contains the relay authentication secret.\n" +
		"const UPSTREAM = " + jsString(req.Upstream) + ";\n" +
		"const PREFIX = " + jsString(req.Path) + ";\n" +
		"const RELAY_KEY = " + jsString(req.AuthKey) + ";\n"
	switch req.Provider {
	case "cloudflare-workers":
		return []archiveFile{
			{"worker.mjs", constants + fetchHelpers + workerEntry},
			{"wrangler.toml", "name = \"nikvpn-http-relay\"\nmain = \"worker.mjs\"\ncompatibility_date = \"2025-04-01\"\nworkers_dev = true\n"},
		}
	case "vercel":
		paths := []map[string]string{{"source": req.Path, "destination": "/api/relay"}}
		if req.Path == "/" {
			paths = []map[string]string{{"source": "/:path*", "destination": "/api/relay"}}
		} else {
			paths = append(paths, map[string]string{"source": req.Path + "/:path*", "destination": "/api/relay"})
		}
		config, _ := json.MarshalIndent(map[string]any{
			"rewrites": paths,
			"functions": map[string]any{
				"api/relay.js": map[string]int{"maxDuration": 60},
			},
		}, "", "  ")
		return []archiveFile{
			{"api/relay.js", "import https from 'node:https';\nimport { pipeline } from 'node:stream';\nimport { timingSafeEqual } from 'node:crypto';\n" + constants + nodeTemplate},
			{"package.json", "{\n  \"private\": true,\n  \"type\": \"module\",\n  \"engines\": { \"node\": \"22.x\" }\n}\n"},
			{"vercel.json", string(config) + "\n"},
			{".vercelignore", "README_FA.md\nPRIVATE.txt\ndeployment.json\n.env\n.env.*\n*.zip\n"},
		}
	case "netlify-edge":
		config := "[[edge_functions]]\nfunction = \"relay\"\npath = " + jsString(req.Path) + "\n"
		if req.Path == "/" {
			config = "[[edge_functions]]\nfunction = \"relay\"\npath = \"/*\"\n"
		} else {
			config += "\n[[edge_functions]]\nfunction = \"relay\"\npath = " + jsString(req.Path+"/*") + "\n"
		}
		return []archiveFile{
			{"netlify/edge-functions/relay.js", constants + fetchHelpers + edgeEntry},
			{"netlify.toml", "[build]\npublish = \"public\"\n\n" + config},
			{"public/index.html", "<!doctype html><html lang=\"fa\" dir=\"rtl\"><meta charset=\"utf-8\"><title>nikvpn HTTP relay</title><p>رلهٔ HTTP؛ پنل مدیریت روی این سایت نصب نشده است.</p></html>\n"},
		}
	case "php":
		pattern := regexp.QuoteMeta(strings.TrimPrefix(req.Path, "/"))
		if pattern != "" {
			pattern = pattern + "(?:/.*)?$"
		}
		mapping := "# PRIVATE deployment: upload only relay.php and this file to the document root.\n" +
			"# Apache 2.4+, mod_rewrite, AllowOverride FileInfo are required.\n" +
			"RewriteEngine On\n" +
			"RewriteRule ^(?:README_FA\\.md|PRIVATE\\.txt|deployment\\.json)$ - [F,END,NC]\n" +
			"RewriteRule ^relay\\.php$ - [END]\n" +
			"RewriteRule ^" + pattern + " relay.php [END,QSA]\n"
		phpConstants := "<?php\n// PRIVATE: this file contains the relay authentication secret.\n" +
			"declare(strict_types=1);\n" +
			"const UPSTREAM = " + phpString(req.Upstream) + ";\n" +
			"const PREFIX = " + phpString(req.Path) + ";\n" +
			"const RELAY_KEY = " + phpString(req.AuthKey) + ";\n"
		return []archiveFile{{"relay.php", phpConstants + phpTemplate}, {".htaccess", mapping}}
	case "google-apps-script":
		return []archiveFile{
			{"Code.gs", "// Opaque POST forwarding only; authentication must already exist inside the original payload.\nconst UPSTREAM = " + jsString(req.Upstream) + ";\n" + appsScriptTemplate},
			{"appsscript.json", "{\n  \"timeZone\": \"Etc/UTC\",\n  \"dependencies\": {},\n  \"exceptionLogging\": \"NONE\",\n  \"runtimeVersion\": \"V8\",\n  \"oauthScopes\": [\"https://www.googleapis.com/auth/script.external_request\"]\n}\n"},
		}
	}
	return nil
}

// fetchHelpers is shared source for the two Fetch/ReadableStream runtimes. The
// target is built by setting pathname/search, never by resolving an incoming URL
// against the upstream. Percent-escaped path segments are intentionally refused.
const fetchHelpers = `
const BLOCKED = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'host',
  'content-length', 'x-relay-key', 'forwarded', 'x-forwarded-for',
  'x-forwarded-host', 'x-forwarded-proto', 'x-real-ip', 'cf-connecting-ip',
  'true-client-ip'
]);
const METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const REDIRECTS = new Set([301, 302, 303, 307, 308]);
const NO_CACHE = 'no-store, no-cache, max-age=0, must-revalidate, no-transform';

function matchesKey(actual) {
  if (typeof actual !== 'string' || actual.length !== RELAY_KEY.length) return false;
  let difference = 0;
  for (let i = 0; i < RELAY_KEY.length; i++) {
    difference |= actual.charCodeAt(i) ^ RELAY_KEY.charCodeAt(i);
  }
  return difference === 0;
}

function cleanHeaders(source) {
  const out = new Headers(source);
  const connection = out.get('connection') || '';
  for (const token of connection.split(',')) {
    const name = token.trim().toLowerCase();
    if (/^[!#$%&'*+.^_\x60|~A-Za-z0-9-]+$/.test(name)) out.delete(name);
  }
  for (const name of BLOCKED) out.delete(name);
  return out;
}

function noCache(headers) {
  headers.set('cache-control', NO_CACHE);
  headers.set('pragma', 'no-cache');
  headers.set('expires', '0');
  headers.set('x-accel-buffering', 'no');
  headers.delete('age');
  headers.delete('etag');
  headers.delete('last-modified');
  headers.delete('surrogate-control');
  headers.delete('cdn-cache-control');
  headers.delete('cloudflare-cdn-cache-control');
  headers.delete('netlify-cdn-cache-control');
}

function fail(status, message) {
  const headers = new Headers({'content-type': 'text/plain; charset=utf-8'});
  noCache(headers);
  return new Response(message, {status, headers});
}

function targetURL(input) {
  const path = input.pathname;
  if (!/^\/[A-Za-z0-9._~/-]*$/.test(path) || path.includes('//')) return null;
  if (path.split('/').some(segment => segment === '.' || segment === '..')) return null;
  if (PREFIX !== '/' && path !== PREFIX && !path.startsWith(PREFIX + '/')) return null;
  const suffix = PREFIX === '/' ? (path === '/' ? '' : path) : path.slice(PREFIX.length);
  const target = new URL(UPSTREAM);
  const base = target.pathname === '/' ? '' : target.pathname.replace(/\/$/, '');
  target.pathname = base + suffix || '/';
  target.search = input.search;
  return target;
}

async function relay(request, cloudflare) {
  if (!matchesKey(request.headers.get('x-relay-key'))) return fail(401, 'Unauthorized');
  if (!METHODS.has(request.method)) return fail(405, 'Unsupported HTTP method');
  if (request.headers.has('upgrade')) return fail(400, 'HTTP upgrades are unsupported');
  if (request.url.length > 16384) return fail(414, 'Request URL too long');
  const target = targetURL(new URL(request.url));
  if (!target) return fail(404, 'Relay path not found');
  const headers = cleanHeaders(request.headers);
  headers.set('accept-encoding', 'identity');
  headers.set('cache-control', 'no-store, no-transform');
  const init = {
    method: request.method,
    headers,
    redirect: 'manual',
    cache: 'no-store',
    signal: request.signal
  };
  if (request.method !== 'GET' && request.method !== 'HEAD') init.body = request.body;
  if (cloudflare) init.cf = {cacheEverything: false, cacheTtl: 0};
  let upstream;
  try {
    upstream = await fetch(target, init);
  } catch (_) {
    return fail(502, 'Upstream HTTPS request failed');
  }
  if (REDIRECTS.has(upstream.status)) {
    if (upstream.body) { try { await upstream.body.cancel(); } catch (_) {} }
    return fail(502, 'Upstream redirects are disabled');
  }
  const responseHeaders = cleanHeaders(upstream.headers);
  noCache(responseHeaders);
  return new Response(upstream.body, {
    status: upstream.status,
    headers: responseHeaders
  });
}
`

const workerEntry = `
export default {
  fetch(request) {
    return relay(request, true);
  }
};
`

const edgeEntry = `
export default function handler(request) {
  return relay(request, false);
}
`

const nodeTemplate = `
const BLOCKED = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'host',
  'content-length', 'x-relay-key', 'forwarded', 'x-forwarded-for',
  'x-forwarded-host', 'x-forwarded-proto', 'x-real-ip', 'cf-connecting-ip',
  'true-client-ip'
]);
const METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const REDIRECTS = new Set([301, 302, 303, 307, 308]);
const NO_CACHE = 'no-store, no-cache, max-age=0, must-revalidate, no-transform';

function cleanHeaders(source) {
  const out = {};
  const connection = String(source.connection || '').split(',').map(s => s.trim().toLowerCase());
  for (const [name, value] of Object.entries(source)) {
    const lower = name.toLowerCase();
    if (!BLOCKED.has(lower) && !connection.includes(lower) && value !== undefined) out[lower] = value;
  }
  return out;
}

function noCache(headers) {
  for (const name of ['age', 'etag', 'last-modified', 'surrogate-control', 'cdn-cache-control',
    'cloudflare-cdn-cache-control', 'netlify-cdn-cache-control']) delete headers[name];
  headers['cache-control'] = NO_CACHE;
  headers.pragma = 'no-cache';
  headers.expires = '0';
  headers['x-accel-buffering'] = 'no';
}

function fail(res, status, message) {
  if (res.headersSent) { res.destroy(); return; }
  const headers = {'content-type': 'text/plain; charset=utf-8'};
  noCache(headers);
  res.writeHead(status, headers);
  res.end(message);
}

function targetURL(raw) {
  if (typeof raw !== 'string' || raw.length > 16384 || !raw.startsWith('/') || raw.startsWith('//') || /[\u0000-\u0020\u007f]/.test(raw)) return null;
  const path = raw.split('?')[0];
  if (!/^\/[A-Za-z0-9._~/-]*$/.test(path) || path.includes('//')) return null;
  if (path.split('/').some(segment => segment === '.' || segment === '..')) return null;
  if (PREFIX !== '/' && path !== PREFIX && !path.startsWith(PREFIX + '/')) return null;
  const input = new URL(raw, 'https://relay.invalid');
  const suffix = PREFIX === '/' ? (path === '/' ? '' : path) : path.slice(PREFIX.length);
  const target = new URL(UPSTREAM);
  const base = target.pathname === '/' ? '' : target.pathname.replace(/\/$/, '');
  target.pathname = base + suffix || '/';
  target.search = input.search;
  return target;
}

export default async function handler(req, res) {
  const supplied = req.headers['x-relay-key'];
  const actual = typeof supplied === 'string' ? Buffer.from(supplied) : null;
  const expected = Buffer.from(RELAY_KEY);
  if (!actual || actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
    return fail(res, 401, 'Unauthorized');
  }
  if (!METHODS.has(req.method)) return fail(res, 405, 'Unsupported HTTP method');
  if (req.headers.upgrade !== undefined) return fail(res, 400, 'HTTP upgrades are unsupported');
  const target = targetURL(req.url);
  if (!target) return fail(res, 404, 'Relay path not found');
  const headers = cleanHeaders(req.headers);
  headers['accept-encoding'] = 'identity';
  headers['cache-control'] = 'no-store, no-transform';
  await new Promise(resolve => {
    let response;
    const upstream = https.request(target, {method: req.method, headers, rejectUnauthorized: true}, incoming => {
      response = incoming;
      if (REDIRECTS.has(incoming.statusCode)) {
        incoming.destroy();
        upstream.destroy();
        fail(res, 502, 'Upstream redirects are disabled');
        return;
      }
      const responseHeaders = cleanHeaders(incoming.headers);
      noCache(responseHeaders);
      res.writeHead(incoming.statusCode || 502, responseHeaders);
      pipeline(incoming, res, error => {
        if (error && !res.destroyed) res.destroy();
        resolve();
      });
    });
    // Limit connection establishment, not idle time within an established stream.
    const connectTimer = setTimeout(() => upstream.destroy(new Error('Upstream connect timeout')), 15000);
    connectTimer.unref();
    upstream.once('socket', socket => {
      if (!socket.connecting && socket.encrypted) clearTimeout(connectTimer);
      else socket.once('secureConnect', () => clearTimeout(connectTimer));
    });
    upstream.once('close', () => clearTimeout(connectTimer));
    upstream.once('error', () => {
      fail(res, 502, 'Upstream HTTPS request failed');
      resolve();
    });
    req.once('aborted', () => upstream.destroy());
    req.once('error', () => upstream.destroy());
    res.once('finish', resolve);
    res.once('close', () => {
      if (!res.writableFinished) {
        upstream.destroy();
        if (response) response.destroy();
      }
      resolve();
    });
    if (req.method === 'GET' || req.method === 'HEAD') upstream.end();
    else req.pipe(upstream);
  });
}
`

const appsScriptTemplate = `
function doPost(e) {
  if (!e || !e.postData || typeof e.postData.contents !== 'string') {
    throw new Error('POST body required');
  }
  // Do not decode, decrypt, parse, wrap or re-encode the existing GooseRelay body.
  // Apps Script supplies text and buffers both directions; this is not XHTTP.
  const contentType = e.postData.type || 'application/json';
  if (!/^[A-Za-z0-9!#$&^_.+-]+\/[A-Za-z0-9!#$&^_.+-]+(?:;[\x20-\x7e]*)?$/.test(contentType)) {
    throw new Error('Unsupported content type');
  }
  const upstream = UrlFetchApp.fetch(UPSTREAM, {
    method: 'post',
    contentType: contentType,
    payload: e.postData.contents,
    followRedirects: false,
    validateHttpsCertificates: true,
    muteHttpExceptions: true
  });
  const status = upstream.getResponseCode();
  if ([301, 302, 303, 307, 308].indexOf(status) !== -1) {
    throw new Error('Upstream redirects are disabled');
  }
  const headers = upstream.getAllHeaders();
  let mime = ContentService.MimeType.TEXT;
  for (const name in headers) {
    if (name.toLowerCase() === 'content-type' && String(headers[name]).toLowerCase().indexOf('application/json') === 0) {
      mime = ContentService.MimeType.JSON;
    }
  }
  // ContentService cannot reproduce the upstream HTTP status or custom headers.
  // It also redirects output to a Google-hosted URL; the existing client must support this.
  return ContentService.createTextOutput(upstream.getContentText()).setMimeType(mime);
}
`

const phpTemplate = `
ini_set('display_errors', '0');
ini_set('zlib.output_compression', '0');
header_remove('X-Powered-By');

function no_cache(): void {
    header('Cache-Control: no-store, no-cache, max-age=0, must-revalidate, no-transform');
    header('Pragma: no-cache');
    header('Expires: 0');
    header('X-Accel-Buffering: no');
}

function fail_request(int $status, string $message): void {
    if (!headers_sent()) {
        http_response_code($status);
        header('Content-Type: text/plain; charset=utf-8');
        no_cache();
        echo $message;
    }
    exit;
}

$key = $_SERVER['HTTP_X_RELAY_KEY'] ?? '';
if (!is_string($key) || !hash_equals(RELAY_KEY, $key)) fail_request(401, 'Unauthorized');
$method = $_SERVER['REQUEST_METHOD'] ?? '';
if (!in_array($method, ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'], true)) {
    fail_request(405, 'Unsupported HTTP method');
}
if (isset($_SERVER['HTTP_UPGRADE'])) fail_request(400, 'HTTP upgrades are unsupported');
if (!extension_loaded('curl')) fail_request(503, 'PHP cURL is required');
$raw = $_SERVER['REQUEST_URI'] ?? '/';
if (strlen($raw) > 16384) fail_request(414, 'Request URL too long');
if (preg_match('/[\x00-\x20\x7f]/', $raw)) fail_request(400, 'Unsafe request URL');
$parts = explode('?', $raw, 2);
$path = $parts[0];
if (!preg_match('~^/[A-Za-z0-9._\~/-]*$~D', $path) || str_contains($path, '//')) {
    fail_request(404, 'Relay path not found');
}
foreach (explode('/', $path) as $segment) {
    if ($segment === '.' || $segment === '..') fail_request(404, 'Relay path not found');
}
if (PREFIX !== '/' && $path !== PREFIX && !str_starts_with($path, PREFIX . '/')) {
    fail_request(404, 'Relay path not found');
}
$suffix = PREFIX === '/' ? ($path === '/' ? '' : $path) : substr($path, strlen(PREFIX));
$target = rtrim(UPSTREAM, '/') . $suffix;
if (isset($parts[1])) $target .= '?' . $parts[1];

$blocked = array_fill_keys([
    'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
    'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'host',
    'content-length', 'x-relay-key', 'forwarded', 'x-forwarded-for',
    'x-forwarded-host', 'x-forwarded-proto', 'x-real-ip', 'cf-connecting-ip',
    'true-client-ip'
], true);
$requestHeaders = function_exists('getallheaders') ? getallheaders() : [];
// Some FPM/SAPI combinations do not implement getallheaders().
if (!$requestHeaders) {
    foreach ($_SERVER as $name => $value) {
        if (str_starts_with($name, 'HTTP_')) {
            $requestHeaders[str_replace('_', '-', substr($name, 5))] = $value;
        }
    }
    if (isset($_SERVER['CONTENT_TYPE'])) $requestHeaders['Content-Type'] = $_SERVER['CONTENT_TYPE'];
}
$connectionNames = [];
foreach ($requestHeaders as $name => $value) {
    if (strtolower($name) === 'connection') {
        foreach (explode(',', $value) as $token) $connectionNames[strtolower(trim($token))] = true;
    }
}
$headers = [];
foreach ($requestHeaders as $name => $value) {
    $lower = strtolower($name);
    if (isset($blocked[$lower]) || isset($connectionNames[$lower]) || $lower === 'accept-encoding' || $lower === 'cache-control' || $lower === 'expect') continue;
    if (!preg_match('/^[A-Za-z0-9!#$%&\'*+.^_' . chr(96) . '|~-]+$/D', $name) || preg_match('/[\x00-\x1f\x7f]/', $value)) {
        fail_request(400, 'Unsafe request header');
    }
    $headers[] = $name . ': ' . $value;
}
$headers[] = 'Accept-Encoding: identity';
$headers[] = 'Cache-Control: no-store, no-transform';
$headers[] = 'Expect:';

while (ob_get_level() > 0) {
    if (!ob_end_clean()) break;
}
$input = fopen('php://input', 'rb');
if ($input === false) fail_request(500, 'Request input unavailable');
$curl = curl_init($target);
if ($curl === false) fail_request(502, 'Upstream HTTPS request failed');
$status = 0;
$responseHeaders = [];
$refusedRedirect = false;
$responseStarted = false;
curl_setopt_array($curl, [
    CURLOPT_CUSTOMREQUEST => $method,
    CURLOPT_HTTPHEADER => $headers,
    CURLOPT_FOLLOWLOCATION => false,
    CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
    CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
    CURLOPT_SSL_VERIFYPEER => true,
    CURLOPT_SSL_VERIFYHOST => 2,
    CURLOPT_CONNECTTIMEOUT => 15,
    CURLOPT_TIMEOUT => 0,
    CURLOPT_RETURNTRANSFER => false,
    CURLOPT_HEADER => false,
    CURLOPT_HEADERFUNCTION => function ($handle, string $line) use (&$status, &$responseHeaders, &$refusedRedirect, &$responseStarted, $blocked): int {
        $length = strlen($line);
        if (preg_match('~^HTTP/\S+\s+(\d{3})~', $line, $match)) {
            $status = (int) $match[1];
            $responseHeaders = [];
            return $length;
        }
        if (rtrim($line, "\r\n") === '') {
            if ($status < 200) return $length; // Interim 100/103 headers.
            if (in_array($status, [301, 302, 303, 307, 308], true)) {
                $refusedRedirect = true;
                return 0; // Abort before sending a redirect body or headers.
            }
            $dynamic = [];
            foreach ($responseHeaders as [$name, $value]) {
                if (strtolower($name) === 'connection') {
                    foreach (explode(',', $value) as $token) $dynamic[strtolower(trim($token))] = true;
                }
            }
            http_response_code($status);
            foreach ($responseHeaders as [$name, $value]) {
                $lower = strtolower($name);
                if (isset($blocked[$lower]) || isset($dynamic[$lower]) || in_array($lower, [
                    'cache-control', 'pragma', 'expires', 'age', 'etag', 'last-modified',
                    'surrogate-control', 'cdn-cache-control', 'cloudflare-cdn-cache-control', 'netlify-cdn-cache-control'
                ], true)) continue;
                header($name . ': ' . $value, false);
            }
            no_cache();
            $responseStarted = true;
            return $length;
        }
        $parts = explode(':', rtrim($line, "\r\n"), 2);
        if (count($parts) === 2 && preg_match('/^[A-Za-z0-9!#$%&\'*+.^_' . chr(96) . '|~-]+$/D', $parts[0])) {
            $value = trim($parts[1], " \t");
            if (!preg_match('/[\x00-\x1f\x7f]/', $value)) $responseHeaders[] = [$parts[0], $value];
        }
        return $length;
    },
    CURLOPT_WRITEFUNCTION => function ($handle, string $chunk) use (&$responseStarted): int {
        if (!$responseStarted || connection_aborted()) return 0;
        echo $chunk;
        flush();
        return connection_aborted() ? 0 : strlen($chunk);
    }
]);
if ($method === 'HEAD') {
    curl_setopt($curl, CURLOPT_NOBODY, true);
} elseif ($method !== 'GET') {
    curl_setopt($curl, CURLOPT_UPLOAD, true);
    curl_setopt($curl, CURLOPT_READFUNCTION, function ($handle, $unused, int $length) use ($input) {
        if (connection_aborted()) return CURL_READFUNC_ABORT;
        $chunk = fread($input, $length);
        return $chunk === false ? CURL_READFUNC_ABORT : $chunk;
    });
    $length = $_SERVER['CONTENT_LENGTH'] ?? '';
    if (is_string($length) && preg_match('/^[0-9]{1,12}$/D', $length)) {
        curl_setopt($curl, CURLOPT_INFILESIZE, (int) $length);
    }
}
$ok = curl_exec($curl);
curl_close($curl);
fclose($input);
if ($refusedRedirect) fail_request(502, 'Upstream redirects are disabled');
if ($ok === false && !$responseStarted) fail_request(502, 'Upstream HTTPS request failed');
// If a stream fails after headers/body have reached the client, no success marker
// is fabricated. The client must verify an actual end-to-end transfer.
`
