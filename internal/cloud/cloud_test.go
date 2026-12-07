package cloud

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

const testKey = "R8C3pW4L9dT1sM7vH2kN6qE5"

func testRequest(provider string) Request {
	req := Request{
		Provider: provider, Upstream: "https://origin.example/xhttp",
		PublicURL: "https://relay.example/relay", Path: "/relay", AuthKey: testKey,
	}
	if provider == "google-apps-script" {
		req.PublicURL = "https://script.google.com/macros/s/DEPLOYMENT_ID/exec"
	}
	return req
}

func unpack(t *testing.T, data []byte) map[string]string {
	t.Helper()
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.Comment, "PRIVATE") {
		t.Fatal("secret archive is not marked private")
	}
	files := make(map[string]string)
	for _, f := range r.File {
		if strings.Contains(f.Name, "..") || strings.HasPrefix(f.Name, "/") || strings.Contains(f.Name, "\\") {
			t.Fatalf("unsafe archive path %q", f.Name)
		}
		if f.Mode().Perm() != 0o600 {
			t.Fatalf("%s has public permissions %o", f.Name, f.Mode().Perm())
		}
		if _, exists := files[f.Name]; exists {
			t.Fatalf("duplicate file %s", f.Name)
		}
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(io.LimitReader(r, 1<<20))
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		if !utf8.Valid(body) {
			t.Fatalf("%s is not UTF-8", f.Name)
		}
		files[f.Name] = string(body)
	}
	return files
}

func buildFiles(t *testing.T, req Request) map[string]string {
	t.Helper()
	data, err := Build(req)
	if err != nil {
		t.Fatal(err)
	}
	return unpack(t, data)
}

func TestPrivateArchives(t *testing.T) {
	sources := map[string]string{
		"cloudflare-workers": "worker.mjs", "vercel": "api/relay.js",
		"netlify-edge": "netlify/edge-functions/relay.js", "php": "relay.php",
		"google-apps-script": "Code.gs",
	}
	for _, provider := range Providers() {
		t.Run(provider.ID, func(t *testing.T) {
			req := testRequest(provider.ID)
			files := buildFiles(t, req)
			if files[sources[provider.ID]] == "" || files["PRIVATE.txt"] == "" {
				t.Fatal("missing deployment source or private marker")
			}
			readme := files["README_FA.md"]
			for _, required := range []string{"خصوصی", "سهمیه", "خاموشی", "تضمین", "TLS", "https://"} {
				if !strings.Contains(readme, required) {
					t.Errorf("README omits %q", required)
				}
			}
			if strings.Contains(readme, testKey) || strings.Contains(files["deployment.json"], testKey) {
				t.Fatal("key unnecessarily copied into guide or metadata")
			}
			var metadata struct {
				Private         bool `json:"private"`
				ContainsAuthKey bool `json:"containsAuthKey"`
			}
			if err := json.Unmarshal([]byte(files["deployment.json"]), &metadata); err != nil {
				t.Fatal(err)
			}
			if !metadata.Private || metadata.ContainsAuthKey != (provider.ID != "google-apps-script") {
				t.Fatal("incorrect secrecy metadata")
			}
			for name, body := range files {
				if strings.HasSuffix(name, ".json") && !json.Valid([]byte(body)) {
					t.Errorf("invalid JSON in %s", name)
				}
				if strings.Contains(body, testKey) && name != sources[provider.ID] {
					t.Errorf("key leaked to unexpected file %s", name)
				}
			}
			if provider.ID == "google-apps-script" {
				if strings.Contains(files["Code.gs"], testKey) || strings.Contains(files["Code.gs"], "JSON.parse") || strings.Contains(files["Code.gs"], "JSON.stringify") {
					t.Fatal("Apps Script must preserve the existing opaque body without injecting another key")
				}
			} else if !strings.Contains(files[sources[provider.ID]], testKey) {
				t.Fatal("HTTP source has no configured authentication key")
			}
		})
	}
}

func TestRejectUnsafeRequests(t *testing.T) {
	tests := []struct {
		name  string
		field string
		value string
	}{
		{"provider injection", "provider", "php\nRewriteRule .* evil"},
		{"http", "upstream", "http://origin.example/xhttp"},
		{"relative URL", "upstream", "//origin.example/xhttp"},
		{"userinfo", "upstream", "https://user:password@origin.example"},
		{"empty userinfo", "upstream", "https://@origin.example"},
		{"newline", "upstream", "https://origin.example/\r\nX-Injected: yes"},
		{"encoded header injection", "upstream", "https://origin.example/%0d%0aInjected"},
		{"URL code injection", "upstream", "https://origin.example/';process.exit(1);//"},
		{"upstream query", "upstream", "https://origin.example/?url=https://evil.example"},
		{"upstream empty query", "upstream", "https://origin.example/?"},
		{"fragment", "upstream", "https://origin.example/#fragment"},
		{"empty fragment", "upstream", "https://origin.example/#"},
		{"localhost", "upstream", "https://localhost/"},
		{"localhost subdomain", "upstream", "https://a.localhost/"},
		{"local DNS", "upstream", "https://router.local/"},
		{"internal DNS", "upstream", "https://origin.internal/"},
		{"bare name", "upstream", "https://origin/"},
		{"trailing dot", "upstream", "https://localhost./"},
		{"loopback", "upstream", "https://127.0.0.1/"},
		{"private 10", "upstream", "https://10.1.2.3/"},
		{"private 172", "upstream", "https://172.16.0.1/"},
		{"private 192", "upstream", "https://192.168.1.1/"},
		{"link local", "upstream", "https://169.254.169.254/"},
		{"unspecified", "upstream", "https://0.0.0.0/"},
		{"carrier NAT", "upstream", "https://100.64.0.1/"},
		{"multicast", "upstream", "https://224.0.0.1/"},
		{"documentation IP", "upstream", "https://192.0.2.1/"},
		{"IPv6 loopback", "upstream", "https://[::1]/"},
		{"IPv6 private", "upstream", "https://[fd00::1]/"},
		{"IPv6 link local", "upstream", "https://[fe80::1]/"},
		{"IPv6 mapped", "upstream", "https://[::ffff:127.0.0.1]/"},
		{"IPv6 zone", "upstream", "https://[fe80::1%25eth0]/"},
		{"legacy dotted", "upstream", "https://127.1/"},
		{"legacy decimal", "upstream", "https://2130706433/"},
		{"legacy hex", "upstream", "https://0x7f000001/"},
		{"legacy octal", "upstream", "https://0177.0.0.1/"},
		{"DNS header injection", "upstream", "https://origin.example\t.evil.example/"},
		{"bad DNS", "upstream", "https://-origin.example/"},
		{"bad port", "upstream", "https://origin.example:65536/"},
		{"zero port", "upstream", "https://origin.example:0/"},
		{"empty port", "upstream", "https://origin.example:/"},
		{"backslash authority", "upstream", "https://origin.example\\@evil.example/"},
		{"escaped upstream path", "upstream", "https://origin.example/xhttp/%2e%2e/admin"},
		{"dot upstream path", "upstream", "https://origin.example/xhttp/../admin"},
		{"long URL", "upstream", "https://origin.example/" + strings.Repeat("a", 2048)},
		{"empty path", "path", ""},
		{"relative path", "path", "relay"},
		{"protocol relative path", "path", "//evil.example"},
		{"dot path", "path", "/relay/../admin"},
		{"current directory", "path", "/relay/./admin"},
		{"encoded dot path", "path", "/relay/%2e%2e/admin"},
		{"query path", "path", "/relay?url=evil"},
		{"fragment path", "path", "/relay#part"},
		{"path header injection", "path", "/relay\r\nX-Header: yes"},
		{"path PHP injection", "path", "/';phpinfo();//"},
		{"path JS injection", "path", "/\";process.exit();//"},
		{"path htaccess injection", "path", "/relay [R=302]\nRewriteRule .* evil"},
		{"path backslash", "path", "/relay\\admin"},
		{"long path", "path", "/" + strings.Repeat("a", 256)},
		{"short key", "authKey", "too-short"},
		{"key header injection", "authKey", testKey + "\r\nX-Header: yes"},
		{"key PHP injection", "authKey", testKey + "';phpinfo();'"},
		{"key JS interpolation", "authKey", testKey + "${process.exit()}"},
		{"key whitespace", "authKey", testKey + " "},
		{"key non-ASCII", "authKey", strings.Repeat("é", 16)},
		{"long key", "authKey", strings.Repeat("a", 257)},
		{"public localhost", "publicUrl", "https://127.0.0.1/relay"},
		{"public userinfo", "publicUrl", "https://user:pass@relay.example/relay"},
		{"public unrelated path", "publicUrl", "https://relay.example/other"},
		{"public injection", "publicUrl", "https://relay.example/\n##injection"},
		{"public query", "publicUrl", "https://relay.example/relay?x=1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := testRequest("php")
			switch tt.field {
			case "provider":
				req.Provider = tt.value
			case "upstream":
				req.Upstream = tt.value
			case "path":
				req.Path = tt.value
			case "authKey":
				req.AuthKey = tt.value
			case "publicUrl":
				req.PublicURL = tt.value
			}
			data, err := Build(req)
			if err == nil || data != nil {
				t.Fatalf("accepted unsafe %s", tt.field)
			}
			if strings.Contains(err.Error(), testKey) {
				t.Fatal("error exposed relay key")
			}
		})
	}
}

func TestDeploymentDoesNotPublishPrivateBundleFiles(t *testing.T) {
	vercel := buildFiles(t, testRequest("vercel"))
	for _, name := range []string{"README_FA.md", "PRIVATE.txt", "deployment.json"} {
		if !strings.Contains("\n"+vercel[".vercelignore"], "\n"+name+"\n") {
			t.Errorf("Vercel deploy does not exclude private bundle file %s", name)
		}
	}
	netlify := buildFiles(t, testRequest("netlify-edge"))
	if !strings.HasPrefix(netlify["netlify.toml"], "[build]\npublish = \"public\"\n") {
		t.Fatal("Netlify must publish the dedicated public directory")
	}
	if netlify["public/index.html"] == "" {
		t.Fatal("Netlify publish directory is absent")
	}
	for name, body := range netlify {
		if strings.HasPrefix(name, "public/") && (strings.Contains(body, testKey) || strings.Contains(body, "origin.example") || strings.Contains(name, "deployment.json")) {
			t.Fatalf("private deployment content exposed as static file %s", name)
		}
	}
}

func TestNormalizeSafeInputs(t *testing.T) {
	for _, upstream := range []string{
		"https://ORIGIN.example:8443/xhttp/",
		"https://8.8.8.8/",
		"https://[2606:4700:4700::1111]:8443/xhttp",
	} {
		req := testRequest("cloudflare-workers")
		req.Upstream, req.Path, req.PublicURL = upstream, "/relay/", ""
		normalized, err := validate(req)
		if err != nil {
			t.Fatal(err)
		}
		if normalized.Path != "/relay" || strings.Contains(normalized.Upstream, "ORIGIN") {
			t.Fatalf("not canonicalized: %+v", normalized)
		}
		buildFiles(t, req)
	}
	req := testRequest("php")
	req.Path, req.PublicURL = "/", "https://relay.example/"
	files := buildFiles(t, req)
	if !strings.Contains(files[".htaccess"], "RewriteRule ^ relay.php [END,QSA]") {
		t.Fatal("missing root-prefix rewrite")
	}
}

func nodePath(t *testing.T) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is not installed; generated JavaScript syntax/runtime checks skipped")
	}
	return node
}

func runNode(t *testing.T, node string, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, node, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("Node check failed: %v\n%s", err, output)
	}
}

func writeTestFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestGeneratedJavaScriptSyntax(t *testing.T) {
	node := nodePath(t)
	for _, provider := range Providers() {
		files := buildFiles(t, testRequest(provider.ID))
		for name, body := range files {
			if !strings.HasSuffix(name, ".js") && !strings.HasSuffix(name, ".mjs") && !strings.HasSuffix(name, ".gs") {
				continue
			}
			t.Run(provider.ID+"/"+name, func(t *testing.T) {
				path := writeTestFile(t, t.TempDir(), "relay.mjs", body)
				runNode(t, node, "--check", path)
			})
		}
	}
}

func TestGeneratedPHPSyntaxWhenAvailable(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Skip("PHP is not installed; generated PHP syntax check skipped")
	}
	files := buildFiles(t, testRequest("php"))
	path := writeTestFile(t, t.TempDir(), "relay.php", files["relay.php"])
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if output, err := exec.CommandContext(ctx, php, "-l", path).CombinedOutput(); err != nil {
		t.Fatalf("PHP syntax check failed: %v\n%s", err, output)
	}
}

func TestGeneratedFetchSecurityAndStreaming(t *testing.T) {
	node := nodePath(t)
	for _, provider := range []string{"cloudflare-workers", "netlify-edge"} {
		t.Run(provider, func(t *testing.T) {
			files := buildFiles(t, testRequest(provider))
			name := "worker.mjs"
			if provider == "netlify-edge" {
				name = "netlify/edge-functions/relay.js"
			}
			dir := t.TempDir()
			module := writeTestFile(t, dir, "relay.mjs", files[name])
			script := writeTestFile(t, dir, "check.mjs", fetchRuntimeTest)
			runNode(t, node, script, module, provider, testKey)
		})
	}
}

func TestGeneratedNodeSecurityAndStreaming(t *testing.T) {
	node := nodePath(t)
	files := buildFiles(t, testRequest("vercel"))
	dir := t.TempDir()
	module := writeTestFile(t, dir, "relay.mjs", files["api/relay.js"])
	script := writeTestFile(t, dir, "check.mjs", nodeRuntimeTest)
	runNode(t, node, script, module, testKey)
}

func TestGeneratedAppsScriptPreservesOpaqueBody(t *testing.T) {
	node := nodePath(t)
	files := buildFiles(t, testRequest("google-apps-script"))
	dir := t.TempDir()
	// An export added only by the test makes Apps Script's doPost callable in
	// Node. UrlFetchApp/ContentService are mocks, not a claim of a live deployment.
	module := writeTestFile(t, dir, "relay.mjs", files["Code.gs"]+"\nexport { doPost };\n")
	script := writeTestFile(t, dir, "check.mjs", appsScriptRuntimeTest)
	runNode(t, node, script, module)
}

const fetchRuntimeTest = `
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
const [, , modulePath, provider, key] = process.argv;
const module = await import(pathToFileURL(modulePath));
const handler = provider === 'cloudflare-workers' ? module.default.fetch : module.default;
let calls = [];
let bodyController;
let mode = 'stream';
let forwardedBody;
globalThis.fetch = async (url, init) => {
  calls.push({url: String(url), init});
  if (init.body) forwardedBody = await new Response(init.body).text();
  if (mode === 'redirect') return new Response('not followed', {status: 302, headers: {location: 'https://evil.example/'}});
  if (mode === 'error') throw new Error('private upstream detail');
  const body = new ReadableStream({start(controller) {
    bodyController = controller;
    controller.enqueue(new TextEncoder().encode('first-'));
    // Only the consumer below will close the stream; buffering would hang.
  }});
  return new Response(body, {status: 201, headers: {
    'content-type': 'application/octet-stream', 'content-length': '9999',
    'connection': 'x-hop, keep-alive', 'x-hop': 'must disappear',
    'x-relay-key': 'upstream-secret', 'cache-control': 'public, max-age=9999',
    'cdn-cache-control': 'public', 'etag': 'private-etag',
    'x-protocol': 'preserve'
  }});
};
const makeRequest = (path, extra = {}) => new Request('https://relay.example' + path, {
  headers: {'x-relay-key': key, 'connection': 'x-remove', 'x-remove': 'hop-value',
    'host': 'evil.example', 'x-forwarded-host': 'evil.example', 'content-length': '999',
    'x-protocol': 'keep', 'accept-encoding': 'gzip'},
  ...extra
});
for (const supplied of ['', 'wrong', 'é'.repeat(key.length)]) {
  const denied = await handler(makeRequest('/relay', {headers: {'x-relay-key': supplied}}));
  assert.equal(denied.status, 401);
  assert.match(denied.headers.get('cache-control'), /no-store/);
}
assert.equal(calls.length, 0);
for (const path of ['/relay-other', '/other', '/relay/%2f%2fevil', '/relay/%2e%2e/admin', '/relay//evil']) {
  assert.equal((await handler(makeRequest(path))).status, 404, path);
}
assert.equal(calls.length, 0);
const query = '?url=https%3A%2F%2Fevil.example%2F&x_padding=abc';
const reply = await handler(makeRequest('/relay/session/1' + query));
assert.equal(reply.status, 201);
assert.equal(calls.length, 1);
assert.equal(calls[0].url, 'https://origin.example/xhttp/session/1' + query);
const sent = calls[0].init;
for (const header of ['host', 'x-relay-key', 'connection', 'x-remove', 'x-forwarded-host', 'content-length']) {
  assert.equal(sent.headers.has(header), false, header);
}
assert.equal(sent.headers.get('x-protocol'), 'keep');
assert.equal(sent.headers.get('accept-encoding'), 'identity');
assert.equal(sent.redirect, 'manual');
assert.equal(sent.cache, 'no-store');
assert.equal(Boolean(sent.cf), provider === 'cloudflare-workers');
for (const header of ['x-hop', 'connection', 'x-relay-key', 'content-length', 'cdn-cache-control', 'etag']) {
  assert.equal(reply.headers.has(header), false, header);
}
assert.equal(reply.headers.get('x-protocol'), 'preserve');
assert.match(reply.headers.get('cache-control'), /no-store/);
bodyController.enqueue(new TextEncoder().encode('second'));
bodyController.close();
assert.equal(await reply.text(), 'first-second');
const payload = '{ "opaque": "unchanged", "data":"AAECAw==" }';
const uploaded = await handler(makeRequest('/relay', {method: 'POST', body: payload}));
assert.equal(forwardedBody, payload);
assert.equal(calls[1].url, 'https://origin.example/xhttp');
bodyController.close();
await uploaded.text();
mode = 'redirect';
const redirect = await handler(makeRequest('/relay'));
assert.equal(redirect.status, 502);
assert.equal(redirect.headers.has('location'), false);
assert.equal(calls.length, 3);
mode = 'error';
const failed = await handler(makeRequest('/relay'));
assert.equal(failed.status, 502);
assert.equal((await failed.text()).includes('private upstream detail'), false);
` + "\n"

const nodeRuntimeTest = `
import assert from 'node:assert/strict';
import https from 'node:https';
import { PassThrough, Readable, Writable } from 'node:stream';
import { pathToFileURL } from 'node:url';
const [, , modulePath, key] = process.argv;
const {default: handler} = await import(pathToFileURL(modulePath));
let calls = [];
let mode = 'ok';
class Result extends Writable {
  constructor() { super(); this.statusCode = 0; this.headers = {}; this.headersSent = false; this.chunks = []; }
  writeHead(status, headers) { this.statusCode = status; this.headers = headers; this.headersSent = true; return this; }
  _write(chunk, encoding, done) { this.chunks.push(Buffer.from(chunk)); done(); }
}
https.request = (url, options, callback) => {
  const upstream = new PassThrough();
  const call = {url: String(url), options, body: []};
  calls.push(call);
  upstream.on('data', chunk => call.body.push(Buffer.from(chunk)));
  upstream.once('finish', () => {
    const response = new PassThrough();
    response.statusCode = mode === 'redirect' ? 307 : 201;
    response.headers = {'content-type': 'application/octet-stream', 'content-length': '9999',
      'connection': 'x-hop', 'x-hop': 'must disappear', 'x-relay-key': 'upstream-secret',
      'cache-control': 'public', 'etag': 'private', 'x-protocol': 'preserve'};
    if (mode === 'redirect') response.headers.location = 'https://evil.example/';
    callback(response);
    if (!response.destroyed) response.end('streamed-response');
  });
  return upstream;
};
function request(path, supplied = key, method = 'GET', body = '') {
  const req = Readable.from(body ? [Buffer.from(body)] : []);
  req.url = path; req.method = method;
  req.headers = {'x-relay-key': supplied, 'host': 'evil.example', 'connection': 'x-remove',
    'x-remove': 'hop-value', 'x-forwarded-for': '127.0.0.1', 'content-length': '123',
    'x-protocol': 'keep'};
  return req;
}
for (const supplied of ['', 'wrong', 'é'.repeat(key.length), [key, key]]) {
  const result = new Result();
  await handler(request('/relay', supplied), result);
  assert.equal(result.statusCode, 401);
  assert.match(result.headers['cache-control'], /no-store/);
}
assert.equal(calls.length, 0);
for (const path of ['/relay-other', '/other', '//evil.example/relay', '/relay/%2e%2e/admin', '/relay/../admin', '/relay//evil', '/relay/\\evil']) {
  const result = new Result();
  await handler(request(path), result);
  assert.equal(result.statusCode, 404, path);
}
assert.equal(calls.length, 0);
const query = '?url=https%3A%2F%2Fevil.example&x_padding=abc';
const result = new Result();
const payload = '{ "opaque": "exact bytes" }';
await handler(request('/relay/session/1' + query, key, 'POST', payload), result);
assert.equal(result.statusCode, 201);
assert.equal(Buffer.concat(result.chunks).toString(), 'streamed-response');
assert.equal(calls[0].url, 'https://origin.example/xhttp/session/1' + query);
assert.equal(Buffer.concat(calls[0].body).toString(), payload);
for (const header of ['host', 'connection', 'content-length', 'x-remove', 'x-relay-key', 'x-forwarded-for']) {
  assert.equal(calls[0].options.headers[header], undefined, header);
}
assert.equal(calls[0].options.headers['x-protocol'], 'keep');
assert.equal(calls[0].options.headers['accept-encoding'], 'identity');
assert.equal(calls[0].options.rejectUnauthorized, true);
for (const header of ['connection', 'x-hop', 'content-length', 'x-relay-key', 'etag']) {
  assert.equal(result.headers[header], undefined, header);
}
assert.equal(result.headers['x-protocol'], 'preserve');
assert.match(result.headers['cache-control'], /no-store/);
mode = 'redirect';
const redirect = new Result();
await handler(request('/relay'), redirect);
assert.equal(redirect.statusCode, 502);
assert.equal(redirect.headers.location, undefined);
assert.equal(calls.length, 2);
`

const appsScriptRuntimeTest = `
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
const {doPost} = await import(pathToFileURL(process.argv[2]));
const calls = [];
let status = 200;
const responseText = '{ "response": "opaque existing protocol" }';
globalThis.UrlFetchApp = {fetch(url, init) {
  calls.push({url, init});
  return {getResponseCode: () => status, getAllHeaders: () => ({'Content-Type': 'application/json'}), getContentText: () => responseText};
}};
globalThis.ContentService = {
  MimeType: {JSON: 'json', TEXT: 'text'},
  createTextOutput(text) { return {text, setMimeType(mime) {this.mime = mime; return this;}}; }
};
const opaque = '{ "nonce" : "original==", "data" : "opaque-envelope==" }\n';
const event = {postData: {contents: opaque, type: 'application/json'},
  parameter: {url: 'https://evil.example'}, queryString: 'url=https://evil.example'};
const result = doPost(event);
assert.equal(calls[0].url, 'https://origin.example/xhttp');
assert.equal(calls[0].init.payload, opaque);
assert.equal(calls[0].init.method, 'post');
assert.equal(calls[0].init.followRedirects, false);
assert.equal(calls[0].init.validateHttpsCertificates, true);
assert.equal(result.text, responseText);
assert.equal(result.mime, 'json');
status = 302;
assert.throws(() => doPost(event), /redirects are disabled/);
assert.throws(() => doPost({}), /POST body required/);
`
