import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as pause } from 'node:timers/promises';
import { root } from '../scripts/lib.mjs';

const temp = await mkdtemp(path.join(os.tmpdir(), 'nikvpn-smoke-'));
const reserved = createServer();
await new Promise(resolve => reserved.listen(0, '127.0.0.1', resolve));
const port = reserved.address().port;
await new Promise(resolve => reserved.close(resolve));
const platform = process.platform === 'win32' ? 'windows' : process.platform;
const exe = path.join(root, `dist/nikvpn-war-${platform}-${process.arch === 'x64' ? 'amd64' : process.arch}${platform === 'windows' ? '.exe' : ''}`);
const child = spawn(exe, ['serve', '--listen', `127.0.0.1:${port}`, '--proxy-listen', '127.0.0.1:0', '--data', temp], { cwd: root, stdio: ['ignore', 'pipe', 'pipe'] });
let logs = '', cookie = '';
child.stdout.on('data', data => { logs += data; });
child.stderr.on('data', data => { logs += data; });
const origin = `http://127.0.0.1:${port}`;
async function request(route, options = {}) {
  const mutation = options.method && !['GET', 'HEAD', 'OPTIONS'].includes(options.method);
  const headers = { ...(mutation ? { 'Content-Type': 'application/json' } : {}), ...(cookie ? { Cookie: cookie } : {}), ...options.headers };
  const response = await fetch(origin + route, { ...options, body: options.body ?? (mutation ? '{}' : undefined), headers });
  const setCookie = response.headers.get('set-cookie');
  if (setCookie) cookie = setCookie.split(';')[0];
  return response;
}
async function json(route, options = {}) {
  const response = await request(route, { ...options, body: options.body ? JSON.stringify(options.body) : undefined });
  const value = await response.json();
  assert.ok(response.ok, `${options.method || 'GET'} ${route}: ${response.status} ${JSON.stringify(value)}`);
  return value;
}
try {
  let ready = false;
  for (let attempt = 0; attempt < 40; attempt++) {
    try { const health = await request('/api/health'); if (health.ok) { ready = true; break; } } catch {}
    if (child.exitCode !== null) throw new Error(`Server exited: ${logs}`);
    await pause(100);
  }
  assert.ok(ready, `Server did not start: ${logs}`);
  const page = await request('/');
  const html = await page.text();
  assert.match(html, /<html[^>]*lang="fa"[^>]*dir="rtl"/);
  assert.match(html, /id="root"/);
  const resources = [...html.matchAll(/(?:src|href)="([^"#]+)"/g)].map(match => match[1]);
  assert.ok(resources.some(resource => resource.endsWith('.js')), 'production JavaScript is embedded');
  for (const resource of resources) {
    assert.ok(resource.startsWith('/') && !resource.startsWith('//'), 'interface resources remain same-origin');
    const response = await request(resource);
    assert.ok(response.ok, `missing embedded resource: ${resource}`);
    assert.ok((await response.arrayBuffer()).byteLength > 0);
  }
  const licenses = await request('/THIRD-PARTY-LICENSES.txt');
  assert.ok(licenses.ok);
  assert.match(await licenses.text(), /SIL OPEN FONT LICENSE/);
  let state = await json('/api/state');
  assert.equal(state.profiles.length, 0, 'first run must not invent profiles');
  assert.ok(state.engines.length >= 12, 'catalog is present');
  const csrf = await request('/api/profiles', { method: 'POST', headers: { Origin: 'https://untrusted.example' }, body: '{}' });
  assert.equal(csrf.status, 403, 'foreign web page cannot mutate local service');
  const imported = await json('/api/profiles/import', { method: 'POST', body: { text: 'vless://f7892240-e0b1-4a90-bca6-16f0d20634f0@example.com:443?security=tls&type=ws&path=%2Fnetwork&sni=example.com#Smoke' } });
  assert.equal(imported.profiles.length, 1);
  const profile = imported.profiles[0];
  const config = await json(`/api/profiles/${profile.id}/config?role=client`);
  assert.ok(config.content.length > 0);
  const node = await json('/api/nodes', { method: 'POST', body: { name: 'Smoke Iran node', host: '127.0.0.1', port: 22, user: 'operator', role: 'iran', notes: 'Local fixture only' } });
  assert.ok(node.id);
  const settings = await json('/api/settings', { method: 'PUT', body: { ...state.settings, theme: 'light', autoFailover: false } });
  assert.equal(settings.theme, 'light');
  const serverProfile = await json('/api/profiles', { method: 'POST', body: { ...profile, id: '', name: 'Smoke server configuration', role: 'server', enabled: false } });
  const bundle = await request(`/api/nodes/${node.id}/bundle`, { method: 'POST', body: JSON.stringify({ profileIds: [serverProfile.id] }) });
  assert.equal(bundle.status, 200, await bundle.clone().text());
  assert.equal(Buffer.from(await bundle.arrayBuffer()).subarray(0, 2).toString(), 'PK');
  await json(`/api/profiles/${serverProfile.id}`, { method: 'DELETE' });
  const providers = await json('/api/cloud/providers');
  assert.ok(providers.length >= 4);
  const relay = await request('/api/cloud/export', { method: 'POST', body: JSON.stringify({ provider: providers[0].id, upstream: 'https://origin.example.com', publicUrl: 'https://relay.example.com', path: '/tunnel', authKey: 'private-smoke-relay-key-456' }) });
  assert.equal(relay.status, 200, await relay.clone().text());
  assert.equal(Buffer.from(await relay.arrayBuffer()).subarray(0, 2).toString(), 'PK');
  const backupResponse = await request('/api/backup', { method: 'POST', body: JSON.stringify({ passphrase: 'smoke-long-private-passphrase' }) });
  assert.ok(backupResponse.ok);
  const backup = Buffer.from(await backupResponse.arrayBuffer());
  assert.ok(backup.length > 48);
  assert.equal(backup.includes(Buffer.from('f7892240-e0b1-4a90-bca6-16f0d20634f0')), false, 'backup is encrypted');
  await json(`/api/profiles/${profile.id}`, { method: 'DELETE' });
  state = await json('/api/state');
  assert.equal(state.profiles.length, 0);
  await json('/api/restore', { method: 'POST', body: { passphrase: 'smoke-long-private-passphrase', data: backup.toString('base64') } });
  state = await json('/api/state');
  assert.equal(state.profiles.length, 1);
  const wrongPassword = await request('/api/restore', { method: 'POST', body: JSON.stringify({ passphrase: 'incorrect-private-passphrase', data: backup.toString('base64') }) });
  assert.ok(!wrongPassword.ok);
  const kit = await request('/api/offline');
  assert.ok(kit.ok);
  const zip = Buffer.from(await kit.arrayBuffer());
  assert.equal(zip.subarray(0, 2).toString(), 'PK');
  const invalid = await request('/api/profiles', { method: 'POST', body: JSON.stringify({ name: 'Bad', engine: 'dnstt', host: 'a', port: -1, localPort: 99999 }) });
  assert.ok(!invalid.ok);
  await json(`/api/nodes/${node.id}`, { method: 'DELETE' });
  console.log('PASS: embedded UI, empty onboarding, catalog, CSRF rejection, URI import, native configs, node CRUD, server/cloud ZIP exports, settings, encrypted backup/restore, wrong-password rejection, offline ZIP, validation.');
} finally {
  child.kill();
  if (child.exitCode === null) await Promise.race([new Promise(resolve => child.once('exit', resolve)), pause(5000)]);
  await rm(temp, { recursive: true, force: true });
}
