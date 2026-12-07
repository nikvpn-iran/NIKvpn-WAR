// Optional integration with actual upstream peers, panel lifecycle and gateway.
// Supplied digests must come from independently verified upstream distributions.
import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import net from 'node:net';
import tls from 'node:tls';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as pause } from 'node:timers/promises';
import { root } from '../scripts/lib.mjs';

const engine = process.env.NATIVE_ENGINE || 'xray';
assert.ok(['xray', 'masterdns'].includes(engine), 'Supported native fixtures: xray, masterdns');
const source = process.env.ENGINE_BINARY || process.env.XRAY_BINARY;
const digest = process.env.ENGINE_SHA256 || process.env.XRAY_SHA256;
const serverSource = process.env.ENGINE_SERVER_BINARY || source;
const serverDigest = process.env.ENGINE_SERVER_SHA256 || digest;
assert.ok(source && /^[a-f0-9]{64}$/i.test(digest || ''), 'Supply ENGINE_BINARY and independently verified ENGINE_SHA256 (XRAY_* aliases also work)');
assert.ok(serverSource && /^[a-f0-9]{64}$/i.test(serverDigest || ''), 'Supply ENGINE_SERVER_BINARY and ENGINE_SERVER_SHA256 when using a separate server binary');
assert.equal(createHash('sha256').update(await readFile(source)).digest('hex'), digest.toLowerCase(), 'Client executable differs from supplied SHA256');
assert.equal(createHash('sha256').update(await readFile(serverSource)).digest('hex'), serverDigest.toLowerCase(), 'Server executable differs from supplied SHA256');
const target = new URL(process.env.NIKVPN_TEST_URL || 'https://example.com/');
assert.equal(target.protocol, 'https:');
assert.ok(!target.username && !target.password, 'test target cannot include credentials');
const temp = await mkdtemp(path.join(os.tmpdir(), 'nikvpn-native-'));
const children = [];
let cookie = '';
let failed = false;
async function freePort() {
  const listener = net.createServer();
  await new Promise(resolve => listener.listen(0, '127.0.0.1', resolve));
  const port = listener.address().port;
  await new Promise(resolve => listener.close(resolve));
  return port;
}
function launch(file, args, cwd) {
  const child = spawn(file, args, { cwd, stdio: ['ignore', 'pipe', 'pipe'] });
  child.output = '';
  child.stdout.on('data', value => { child.output += value; });
  child.stderr.on('data', value => { child.output += value; });
  children.push(child);
  return child;
}
async function waitPort(port, child) {
  for (let i = 0; i < 180; i++) {
    if (child.exitCode !== null) throw new Error(`Process exited: ${child.output}`);
    const ready = await new Promise(resolve => {
      const socket = net.connect({ host: '127.0.0.1', port });
      socket.on('connect', () => { socket.destroy(); resolve(true); });
      socket.on('error', () => resolve(false));
      socket.setTimeout(150, () => { socket.destroy(); resolve(false); });
    });
    if (ready) return;
    await pause(100);
  }
  throw new Error(`Listener did not start on port ${port}`);
}
function throughGateway(port) {
  return new Promise((resolve, reject) => {
    let active;
    const client = net.connect({ host: '127.0.0.1', port });
    active = client;
    const timer = setTimeout(() => { active.destroy(); reject(new Error('Gateway HTTPS transfer timed out')); }, 20000);
    const fail = error => { clearTimeout(timer); active.destroy(); reject(error); };
    client.on('error', fail);
    let header = Buffer.alloc(0);
    const destination = `${target.hostname}:${target.port || 443}`;
    client.on('connect', () => client.write(`CONNECT ${destination} HTTP/1.1\r\nHost: ${destination}\r\n\r\n`));
    function handshake(chunk) {
      header = Buffer.concat([header, chunk]);
      if (header.length > 16384) return fail(new Error('Oversized CONNECT response'));
      const end = header.indexOf('\r\n\r\n');
      if (end < 0) return;
      if (!/^HTTP\/1\.[01] 200 /.test(header.subarray(0, end).toString())) return fail(new Error('Gateway rejected CONNECT'));
      client.removeListener('data', handshake);
      if (header.length > end + 4) client.unshift(header.subarray(end + 4));
      const secure = tls.connect({ socket: client, servername: target.hostname, rejectUnauthorized: true });
      active = secure;
      secure.on('error', fail);
      const chunks = []; let size = 0, verified = false;
      secure.on('secureConnect', () => { verified = secure.authorized; secure.write(`GET ${target.pathname}${target.search} HTTP/1.1\r\nHost: ${target.host}\r\nConnection: close\r\n\r\n`); });
      secure.on('data', data => { size += data.length; if (size > 2 << 20) return fail(new Error('Test response too large')); chunks.push(data); });
      secure.on('end', () => { clearTimeout(timer); if (!verified || !size) return fail(new Error('Proxy stream closed before a verified HTTPS response')); resolve(Buffer.concat(chunks)); });
    }
    client.on('data', handshake);
  });
}

try {
  const panelPort = await freePort(), gatewayPort = await freePort(), exitPort = await freePort(), clientPort = await freePort();
  const platform = process.platform === 'win32' ? 'windows' : process.platform;
  const architecture = process.arch === 'x64' ? 'amd64' : process.arch;
  const exe = path.join(root, `dist/nikvpn-war-${platform}-${architecture}${platform === 'windows' ? '.exe' : ''}`);
  const panel = launch(exe, ['serve', '--listen', `127.0.0.1:${panelPort}`, '--proxy-listen', `127.0.0.1:${gatewayPort}`, '--data', temp], root);
  await waitPort(panelPort, panel);
  const origin = `http://127.0.0.1:${panelPort}`;
  async function api(route, method = 'GET', body) {
    const response = await fetch(origin + route, { method, headers: { Cookie: cookie, ...(method !== 'GET' ? { 'Content-Type': 'application/json' } : {}) }, body: method === 'GET' ? undefined : JSON.stringify(body ?? {}) });
    if (response.headers.has('set-cookie')) cookie = response.headers.get('set-cookie').split(';')[0];
    const result = await response.json();
    assert.ok(response.ok, `${method} ${route}: ${response.status} ${JSON.stringify(result)}`);
    return result;
  }
  await api('/api/state');
  const native = path.join(temp, 'engines', process.platform === 'win32' ? `${engine}.exe` : engine);
  await copyFile(source, native);
  if (process.platform !== 'win32') { const { chmod } = await import('node:fs/promises'); await chmod(native, 0o700); }
  await api('/api/engines/verify', 'POST', { engineId: engine, path: native, sha256: digest });
  let profile;
  if (engine === 'xray') {
    const imported = await api('/api/profiles/import', 'POST', { text: `vless://${randomUUID()}@127.0.0.1:${exitPort}?encryption=none&security=none&type=tcp#Native-Xray-fixture` });
    assert.equal(imported.profiles.length, 1);
    profile = await api(`/api/profiles/${imported.profiles[0].id}`, 'PUT', { ...imported.profiles[0], localPort: clientPort, targetUrl: target.href, enabled: true });
  } else {
    profile = await api('/api/profiles', 'POST', { name: 'Native MasterDnsVPN fixture', engine, role: 'client', host: '127.0.0.1', port: exitPort, localPort: clientPort, domain: 'tunnel.example', secret: randomBytes(24).toString('base64url'), resolvers: [`127.0.0.1:${exitPort}`], targetUrl: target.href, enabled: true });
  }
  const serverConfig = await api(`/api/profiles/${profile.id}/config?role=server`);
  const exitDir = path.join(temp, 'exit');
  await mkdir(exitDir);
  let serverArgs;
  if (engine === 'xray') {
    // The unencrypted VLESS carrier is confined to loopback in this fixture.
    const config = JSON.parse(serverConfig.content);
    for (const inbound of config.inbounds) inbound.listen = '127.0.0.1';
    await writeFile(path.join(exitDir, 'server.json'), JSON.stringify(config), { mode: 0o600 });
    serverArgs = ['run', '-config', 'server.json'];
  } else {
    // A direct local UDP resolver tests the native DNS carrier, not delegation
    // or reachability through an ISP recursive resolver.
    await writeFile(path.join(exitDir, 'server_config.toml'), serverConfig.content.replace('UDP_HOST = "0.0.0.0"', 'UDP_HOST = "127.0.0.1"'), { mode: 0o600 });
    await writeFile(path.join(exitDir, 'encrypt_key.txt'), profile.secret, { mode: 0o600 });
    serverArgs = ['-config', 'server_config.toml'];
  }
  const exit = launch(serverSource, serverArgs, exitDir);
  if (engine === 'xray') await waitPort(exitPort, exit);
  else await new Promise((resolve, reject) => { exit.once('spawn', resolve); exit.once('error', reject); });
  const runtime = await api(`/api/profiles/${profile.id}/start`, 'POST');
  assert.equal(runtime.state, 'running');
  const editWhileRunning = await fetch(origin + `/api/profiles/${profile.id}`, { method: 'PUT', headers: { Cookie: cookie, 'Content-Type': 'application/json' }, body: JSON.stringify({ ...profile, name: 'changed while running' }) });
  assert.equal(editWhileRunning.status, 409, 'running native configuration must remain consistent with its saved definition');
  await waitPort(clientPort, panel);
  const result = await api(`/api/profiles/${profile.id}/probe`, 'POST');
  assert.equal(result.status, 'healthy', JSON.stringify(result));
  assert.equal(result.vantage, 'tunnel');
  await api(`/api/profiles/${profile.id}/activate`, 'POST');
  const delivered = await throughGateway(gatewayPort);
  assert.match(delivered.toString(), /^HTTP\/1\.[01] 200 /);
  assert.ok(delivered.indexOf('\r\n\r\n') > 0 && delivered.length > 100);
  await api(`/api/profiles/${profile.id}/stop`, 'POST');
  console.log(`PASS: actual ${engine} peers, SHA256 registration, generated server/client configs, lifecycle, verified HTTPS probe and gateway HTTPS (${delivered.length} bytes). Local fixture, not Iran field verification.`);
} catch (error) {
  failed = true;
  if (process.env.NATIVE_KEEP_FAILED === '1') await writeFile(path.join(temp, 'diagnostics.log'), JSON.stringify(children.map(child => ({ pid: child.pid, exitCode: child.exitCode, output: child.output.slice(-20000) })), null, 2), { mode: 0o600 });
  throw error;
} finally {
  for (const child of children.reverse()) {
    child.kill();
    if (child.exitCode === null) await Promise.race([new Promise(resolve => child.once('exit', resolve)), pause(5000)]);
  }
  if (failed && process.env.NATIVE_KEEP_FAILED === '1') console.error(`Private native-test diagnostics retained at ${temp}`);
  else await rm(temp, { recursive: true, force: true });
}
