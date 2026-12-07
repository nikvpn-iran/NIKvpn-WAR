import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const windows = process.platform === 'win32';
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const shells = windows ? [
  path.join(process.env.ProgramFiles || 'C:/Program Files', 'Git/bin/bash.exe'),
  path.join(process.env['ProgramFiles(x86)'] || 'C:/Program Files (x86)', 'Git/bin/bash.exe'),
  path.join(process.env.LOCALAPPDATA || '', 'Programs/Git/bin/bash.exe'),
] : ['/bin/sh', '/usr/bin/sh'];
const shell = shells.find(existsSync);
const probe = shell && spawnSync(shell, ['-c', 'command -v unzip; command -v sha256sum || command -v shasum'], { encoding: 'utf8' });
const available = probe && probe.status === 0;
const unzip = available ? probe.stdout.trim().split(/\r?\n/)[0] : '';
const posix = value => windows ? value.replaceAll('\\', '/').replace(/^([A-Za-z]):/, (_, drive) => `/${drive.toLowerCase()}`) : value;
const quote = value => `'${value.replaceAll("'", "'\\''")}'`;
const sha256 = value => createHash('sha256').update(value).digest('hex');
const contents = '#!/bin/sh\nprintf "%s\\n" "$@" > "$FIXTURE/run.log"\n';

// A small real ZIP fixture (stored entries, Unix attributes) exercises Info-ZIP
// instead of teaching an unzip stub to accept the same rules as the installer.
function zip(entries) {
  const local = [], central = [];
  let offset = 0;
  for (const { name, body = '', mode = 0o100644 } of entries) {
    const filename = Buffer.from(name), data = Buffer.from(body);
    let crc = 0xffffffff;
    for (const byte of data) {
      crc ^= byte;
      for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
    crc = (crc ^ 0xffffffff) >>> 0;
    const header = Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50); header.writeUInt16LE(20, 4);
    header.writeUInt16LE(0x5821, 12); header.writeUInt32LE(crc, 14);
    header.writeUInt32LE(data.length, 18); header.writeUInt32LE(data.length, 22);
    header.writeUInt16LE(filename.length, 26);
    local.push(header, filename, data);
    const record = Buffer.alloc(46);
    record.writeUInt32LE(0x02014b50); record.writeUInt16LE(0x0314, 4); record.writeUInt16LE(20, 6);
    record.writeUInt16LE(0x5821, 14); record.writeUInt32LE(crc, 16);
    record.writeUInt32LE(data.length, 20); record.writeUInt32LE(data.length, 24);
    record.writeUInt16LE(filename.length, 28); record.writeUInt32LE((mode * 65536) >>> 0, 38);
    record.writeUInt32LE(offset, 42);
    central.push(record, filename);
    offset += header.length + filename.length + data.length;
  }
  const directory = Buffer.concat(central), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(directory.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...local, directory, end]);
}

function fixture(t, { platform = 'linux', arch = 'amd64', entries: modify, manifest } = {}) {
  const tempRoot = windows && process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'Temp/opencode') : os.tmpdir();
  mkdirSync(tempRoot, { recursive: true });
  const directory = mkdtempSync(path.join(tempRoot, 'nikvpn-install-test-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const bin = path.join(directory, 'bin'), temp = path.join(directory, 'temp'), homeDir = path.join(directory, 'home');
  for (const value of [bin, temp, homeDir]) mkdirSync(value);
  const packageName = `nikvpn-war-${platform}-${arch}`, asset = `${packageName}.zip`;
  const entries = [
    { name: `${packageName}/${packageName}`, body: contents, mode: 0o100755 },
    { name: `${packageName}/SHA256SUMS`, body: `${sha256(contents)}  ${packageName}\n` },
    ...['README.md', 'LICENSE', 'THIRD_PARTY.md', 'THIRD-PARTY-LICENSES.txt', 'docs/API.md', 'docs/images/dashboard.png', 'scripts/install.sh', 'scripts/install.ps1'].map(name => ({ name: `${packageName}/${name}`, body: name })),
    ...(platform === 'linux' ? [{ name: `${packageName}/scripts/install-linux.sh`, body: '#!/bin/sh\necho forbidden > "$FIXTURE/system-install.log"\nexit 99\n', mode: 0o100755 }] : []),
  ];
  const archive = zip(modify ? modify(entries, packageName) : entries);
  writeFileSync(path.join(directory, asset), archive);
  const hashLine = `${sha256(archive)}  ${asset}\n`;
  writeFileSync(path.join(directory, 'SHA256SUMS'), manifest ? manifest(hashLine, asset) : hashLine);
  function stub(name, body) {
    const file = path.join(bin, name);
    writeFileSync(file, `#!/bin/sh\nset -eu\n${body}\n`); chmodSync(file, 0o700);
  }
  stub('uname', 'case "$1" in -s) echo "$TEST_OS" ;; -m) echo "$TEST_ARCH" ;; *) exit 98 ;; esac');
  stub('id', 'echo "${TEST_UID:-1000}"');
  stub('systemctl', 'printf "%s\\n" "$@" >> "$FIXTURE/systemctl.log"; exit 1');
  stub('useradd', 'exit 99');
  stub('unzip', `printf '%s\\n' CALL "$@" >> "$FIXTURE/unzip.log"\nexec ${quote(unzip)} "$@"`);
  stub('curl', `
printf '%s\\n' CALL "$@" >> "$FIXTURE/curl.log"
[ "$1" = -q ] || exit 91
out=; url=; tls=0; redirects=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --proto) [ "$2" = '=https' ] || exit 92; tls=1; shift 2 ;;
    --proto-redir) [ "$2" = '=https' ] || exit 92; redirects=1; shift 2 ;;
    --output) out=$2; shift 2 ;;
    --connect-timeout|--max-time|--max-filesize) shift 2 ;;
    -q|--fail|--silent|--show-error|--location) shift ;;
    https://github.com/nikvpn-iran/nikvpn-war/releases/*) url=$1; shift ;;
    *) exit 93 ;;
  esac
done
[ "$tls" = 1 ] && [ "$redirects" = 1 ] && [ -n "$out" ] && [ -n "$url" ] || exit 94
case "$url" in
  */SHA256SUMS) cp "$FIXTURE/SHA256SUMS" "$out" ;;
  */"$TEST_ASSET") cp "$FIXTURE/$TEST_ASSET" "$out" ;;
  *) exit 95 ;;
esac`);
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.toLowerCase() !== 'path'));
  Object.assign(env, {
    PATH: `${posix(bin)}:${windows ? '/usr/bin:/bin' : process.env.PATH}`,
    HOME: posix(homeDir), XDG_DATA_HOME: posix(path.join(homeDir, 'xdg')),
    TMPDIR: posix(temp), FIXTURE: posix(directory), TEST_ASSET: asset,
    TEST_OS: platform === 'darwin' ? 'Darwin' : 'Linux', TEST_ARCH: arch === 'amd64' ? 'x86_64' : 'aarch64',
  });
  const installDir = path.join(directory, 'portable');
  const readLog = name => existsSync(path.join(directory, name)) ? readFileSync(path.join(directory, name), 'utf8') : '';
  function execute(args = [], extraEnv = {}) {
    // MSYS may rewrite Windows PATH at startup. Set the fixture precedence in sh.
    const bootstrap = `PATH="$FIXTURE/bin:${windows ? '/usr/bin:/bin' : '$PATH'}"; export PATH; exec /bin/sh "$@"`;
    const result = spawnSync(shell, ['-c', bootstrap, 'install-test', posix(path.join(root, 'scripts/install.sh')), ...args], {
      cwd: root, env: { ...env, ...extraEnv }, encoding: 'utf8', timeout: 20000,
    });
    assert.ifError(result.error);
    assert.deepEqual(readdirSync(temp), [], 'private download/extraction directory must be removed on every exit');
    assert.equal(readLog('system-install.log'), '', 'tests must never invoke the bundled system installer');
    return { ...result, output: result.stdout + result.stderr };
  }
  return { directory, env, execute, readLog, installDir, packageName, asset, homeDir };
}

test('universal release installer', { skip: available ? false : 'Needs a POSIX shell (Git Bash on Windows), Info-ZIP unzip and SHA256 tooling' }, async t => {
  for (const platform of ['linux', 'darwin']) for (const arch of ['amd64', 'arm64']) {
    await t.test(`verified portable install: ${platform}/${arch}`, t => {
      const f = fixture(t, { platform, arch });
      const result = f.execute(['--version', 'v0.1.0', '--dir', posix(f.installDir)]);
      assert.equal(result.status, 0, result.output);
      const releases = readdirSync(path.join(f.installDir, 'releases'));
      assert.equal(releases.length, 1);
      assert.equal(readFileSync(path.join(f.installDir, 'releases', releases[0], f.packageName), 'utf8'), contents);
      assert.ok(existsSync(path.join(f.installDir, 'data')));
      assert.match(result.stdout, /serve --listen 127\.0\.0\.1:8787 --data /);
      assert.ok(result.stdout.includes(posix(path.join(f.installDir, 'data'))));
      const curl = f.readLog('curl.log');
      assert.ok(curl.includes(`https://github.com/nikvpn-iran/nikvpn-war/releases/download/v0.1.0/${f.asset}`));
      assert.equal(curl.split('CALL\n').length - 1, 2);
      assert.equal(f.readLog('run.log'), '', 'install must not start the program without --run');
    });
  }

  await t.test('latest defaults to a per-user path and creates no service', t => {
    const f = fixture(t);
    const result = f.execute();
    assert.equal(result.status, 0, result.output);
    assert.ok(existsSync(path.join(f.homeDir, 'xdg/nikvpn-war/data')));
    assert.ok(f.readLog('curl.log').includes(`/releases/latest/download/${f.asset}`));
    assert.equal(f.readLog('systemctl.log'), '');
  });

  await t.test('--run and printed command preserve spaces, apostrophes and shell metacharacters', t => {
    const f = fixture(t);
    const destination = posix(path.join(f.directory, "panel ' $dollar `tick`"));
    const result = f.execute(['--dir', destination, '--run']);
    assert.equal(result.status, 0, result.output);
    const expectedArgs = `serve\n--listen\n127.0.0.1:8787\n--data\n${destination}/data\n`;
    assert.equal(f.readLog('run.log'), expectedArgs);
    const command = result.stdout.split('\n').find(line => line.includes(' serve --listen '));
    const launch = spawnSync(shell, ['-c', command], { env: f.env, encoding: 'utf8', timeout: 10000 });
    assert.equal(launch.status, 0, launch.stderr);
    assert.equal(f.readLog('run.log'), expectedArgs);
  });

  const badManifests = {
    mismatch: (_, asset) => `${'0'.repeat(64)}  ${asset}\n`,
    missing: (_, asset) => `${'0'.repeat(64)}  another-${asset}\n`,
    duplicate: line => line + line,
    malformed: (_, asset) => `not-a-sha256  ${asset}\n`,
    'trailing field': line => line.trimEnd() + ' extra\n',
  };
  for (const [name, manifest] of Object.entries(badManifests)) await t.test(`rejects ${name} checksum before unzip`, t => {
    const f = fixture(t, { manifest });
    const result = f.execute(['--dir', posix(f.installDir)]);
    assert.notEqual(result.status, 0, result.output);
    assert.match(result.output, /SHA256/);
    assert.equal(f.readLog('unzip.log'), '');
    assert.equal(existsSync(f.installDir), false);
  });

  await t.test('accepts a single binary-mode checksum and CRLF manifest', t => {
    const f = fixture(t, { manifest: line => line.replace('  ', ' *').replace('\n', '\r\n') });
    const result = f.execute(['--dir', posix(f.installDir)]);
    assert.equal(result.status, 0, result.output);
  });

  const unsafeEntries = {
    traversal: (entries, name) => [...entries, { name: `${name}/../../escaped`, body: 'no' }],
    absolute: entries => [...entries, { name: '/tmp/nikvpn-escape', body: 'no' }],
    'Windows path': entries => [...entries, { name: 'C:\\escaped', body: 'no' }],
    'unexpected data': (entries, name) => [...entries, { name: `${name}/data/state.enc`, body: 'no' }],
    duplicate: entries => [...entries, entries[0]],
    symlink: entries => entries.map(entry => entry.name.endsWith('/README.md') ? { ...entry, mode: 0o120777, body: '../../outside' } : entry),
    'special permissions': entries => entries.map((entry, i) => i === 0 ? { ...entry, mode: 0o104755 } : entry),
  };
  for (const [name, entries] of Object.entries(unsafeEntries)) await t.test(`rejects ZIP ${name} before extraction`, t => {
    const f = fixture(t, { entries });
    const result = f.execute(['--dir', posix(f.installDir)]);
    assert.notEqual(result.status, 0, result.output);
    assert.ok(f.readLog('unzip.log').includes('-Z1\n'));
    assert.equal(f.readLog('unzip.log').includes('-q\n'), false, 'unsafe archives must never be extracted');
    assert.equal(existsSync(f.installDir), false);
  });

  await t.test('updates leave all existing data and releases intact', t => {
    const f = fixture(t);
    mkdirSync(path.join(f.installDir, 'data'), { recursive: true });
    mkdirSync(path.join(f.installDir, 'releases/old'), { recursive: true });
    const state = path.join(f.installDir, 'data/state.enc'), old = path.join(f.installDir, 'releases/old/keep');
    writeFileSync(state, 'private state'); writeFileSync(old, 'existing program');
    for (const version of ['v0.1.0', 'v0.2.0']) {
      const result = f.execute(['--dir', posix(f.installDir), '--version', version]);
      assert.equal(result.status, 0, result.output);
    }
    assert.equal(readFileSync(state, 'utf8'), 'private state');
    assert.equal(readFileSync(old, 'utf8'), 'existing program');
    assert.equal(readdirSync(path.join(f.installDir, 'releases')).length, 3);
  });

  await t.test('refuses a symlink data directory without changing its target', t => {
    const f = fixture(t), outside = path.join(f.directory, 'outside');
    mkdirSync(f.installDir); mkdirSync(outside); writeFileSync(path.join(outside, 'keep'), 'private');
    try { symlinkSync(outside, path.join(f.installDir, 'data'), windows ? 'junction' : 'dir'); }
    catch (error) { if (error.code === 'EPERM') return t.skip('Host does not allow test symlinks'); throw error; }
    const result = f.execute(['--dir', posix(f.installDir)]);
    assert.notEqual(result.status, 0, result.output);
    assert.deepEqual(readdirSync(outside), ['keep']);
    assert.equal(readFileSync(path.join(outside, 'keep'), 'utf8'), 'private');
  });

  await t.test('unsupported architecture and OS fail before downloads', t => {
    for (const extraEnv of [{ TEST_ARCH: 'riscv64' }, { TEST_OS: 'FreeBSD' }]) {
      const f = fixture(t);
      assert.notEqual(f.execute([], extraEnv).status, 0);
      assert.equal(f.readLog('curl.log'), '');
    }
  });

  await t.test('invalid arguments and tags fail before downloads', t => {
    for (const args of [
      ['--bogus'], ['--version'], ['--dir'], ['--dir', '--run'], ['unexpected'],
      ['--version', '../v0.1.0'], ['--version', 'v0.1.0/other'], ['--version', 'v0.1.0;echo bad'],
      ['--version', 'v0.1.0\nv0.2.0'], ['--version', 'v0.1.0', '--version', 'v0.2.0'],
      ['--system', '--dir', './portable'], ['--system', '--run'],
    ]) {
      const f = fixture(t);
      const result = f.execute(args);
      assert.notEqual(result.status, 0, JSON.stringify(args));
      assert.equal(f.readLog('curl.log'), '', JSON.stringify(args));
    }
  });

  await t.test('system preflight rejects macOS, non-root and unavailable systemd without installing', t => {
    for (const [options, extraEnv] of [
      [{ platform: 'darwin' }, { TEST_UID: '0' }],
      [{}, { TEST_UID: '1000' }],
      [{}, { TEST_UID: '0' }],
    ]) {
      const f = fixture(t, options);
      const result = f.execute(['--system'], extraEnv);
      assert.notEqual(result.status, 0, result.output);
      assert.equal(f.readLog('curl.log'), '');
      assert.equal(existsSync(f.installDir), false);
    }
  });

  await t.test('--help makes no downloads or service calls', t => {
    const f = fixture(t);
    const result = f.execute(['--help']);
    assert.equal(result.status, 0, result.output);
    for (const option of ['--version', '--dir', '--system', '--run']) assert.ok(result.stdout.includes(option));
    assert.equal(f.readLog('curl.log'), '');
    assert.equal(f.readLog('systemctl.log'), '');
  });
});
