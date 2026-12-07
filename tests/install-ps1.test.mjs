import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const installer = fileURLToPath(new URL('../scripts/install.ps1', import.meta.url));
const windows = process.platform === 'win32';
const powershell = windows ? path.join(process.env.SystemRoot || 'C:\\Windows', 'System32/WindowsPowerShell/v1.0/powershell.exe') : 'powershell.exe';
// PowerShell 7 runners can pass incompatible module paths to Windows PowerShell
// 5.1. Let that child shell initialize its own matching system module paths.
const powershellEnv = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.toLowerCase() !== 'psmodulepath'));
const asset = 'nikvpn-war-windows-amd64.zip';
const zipRoot = 'nikvpn-war-windows-amd64';
const ps = value => `'${String(value).replaceAll("'", "''")}'`;
const utf8bom = value => Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(value)]);

// ZIP writer for malicious names/attributes without an external package or tool.
function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
  }
  return (crc ^ 0xffffffff) >>> 0;
}
function zip(entries) {
  const local = [], central = [];
  let offset = 0;
  for (const { name, body = '', attributes = 0, expandedSize } of entries) {
    const filename = Buffer.from(name), bytes = Buffer.from(body), crc = crc32(bytes);
    const header = Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50); header.writeUInt16LE(20, 4); header.writeUInt16LE(0x800, 6);
    header.writeUInt32LE(crc, 14); header.writeUInt32LE(bytes.length, 18); header.writeUInt32LE(expandedSize ?? bytes.length, 22); header.writeUInt16LE(filename.length, 26);
    const directory = Buffer.alloc(46);
    directory.writeUInt32LE(0x02014b50); directory.writeUInt16LE(0x314, 4); directory.writeUInt16LE(20, 6); directory.writeUInt16LE(0x800, 8);
    directory.writeUInt32LE(crc, 16); directory.writeUInt32LE(bytes.length, 20); directory.writeUInt32LE(expandedSize ?? bytes.length, 24); directory.writeUInt16LE(filename.length, 28);
    directory.writeUInt32LE(attributes >>> 0, 38); directory.writeUInt32LE(offset, 42);
    local.push(header, filename, bytes); central.push(directory, filename);
    offset += header.length + filename.length + bytes.length;
  }
  const index = Buffer.concat(central), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(index.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...local, index, end]);
}

function fixture(t) {
  const base = process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'Temp/opencode') : os.tmpdir();
  mkdirSync(base, { recursive: true });
  const directory = mkdtempSync(path.join(base, 'nikvpn-installer-test-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const localData = path.join(directory, "Local Data فارسی [safe] $x` O'Brien");
  const installDir = path.join(directory, "My Apps فارسی [safe] $x` O'Brien", 'nikvpn-war');
  const temp = path.join(directory, 'Private Temp');
  const downloads = path.join(directory, 'fixtures');
  for (const dir of [localData, temp, downloads]) mkdirSync(dir, { recursive: true });
  const calls = path.join(directory, 'downloads.jsonl'), launches = path.join(directory, 'launch.json');
  function release(entries = [], manifest, executable = 'fixture only; never executed') {
    const archive = zip([{ name: `${zipRoot}/nikvpn-war-windows-amd64.exe`, body: executable }, ...entries]);
    writeFileSync(path.join(downloads, asset), archive);
    const hash = createHash('sha256').update(archive).digest('hex');
    writeFileSync(path.join(downloads, 'SHA256SUMS'), manifest ?? `${hash}  ${asset}\n${'a'.repeat(64)}  nikvpn-war-linux-amd64.zip\n`);
    writeFileSync(path.join(downloads, 'release.json'), JSON.stringify({ tag_name: 'v0.1.0' }));
    return hash;
  }
  release();
  function run(args = {}, { architecture = 9, mutate = '', mockDownloads = true, functionOnly = '' } = {}) {
    // Replace only the transport function via its AST. Production has no fixture
    // environment variable, test switch, repository override, or network bypass.
    const wrapper = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$source = [IO.File]::ReadAllText(${ps(installer)})
$ast = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$null, [ref]$null)
function Replace-Function([string]$Name, [string]$Replacement) {
  $node = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true)
  if (-not $node) { throw "Missing installer function $Name" }
  $script:source = $source.Remove($node.Extent.StartOffset, $node.Extent.EndOffset - $node.Extent.StartOffset).Insert($node.Extent.StartOffset, $Replacement)
  $script:ast = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$null, [ref]$null)
}
${mockDownloads ? `Replace-Function 'Save-NikVpnHttps' @'
function Save-NikVpnHttps([string]$Uri, [string]$Destination, [long]$Limit) {
  if ($Uri -cnotmatch '\\Ahttps://(?:api\\.github\\.com/repos/nikvpn-iran/nikvpn-war/releases/latest|github\\.com/nikvpn-iran/nikvpn-war/releases/download/[A-Za-z0-9._-]+/(?:SHA256SUMS|nikvpn-war-windows-amd64\\.zip))\\z') { throw "Unexpected download: $Uri" }
  if ([Net.ServicePointManager]::SecurityProtocol -ne [Net.SecurityProtocolType]::Tls12) { throw 'TLS 1.2 not selected' }
  $acl = Get-Acl -LiteralPath (Split-Path -Parent $Destination)
  if (-not $acl.AreAccessRulesProtected) { throw 'Download directory is not private' }
  $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) { if ($rule.IdentityReference.Value -ne $sid) { throw 'Unexpected download directory access' } }
  Add-Content -LiteralPath ${ps(calls)} -Encoding UTF8 -Value (ConvertTo-Json -Compress @{ uri = $Uri; destination = $Destination; limit = $Limit })
  $name = if ($Uri.EndsWith('/latest')) { 'release.json' } else { ([Uri]$Uri).Segments[-1] }
  Copy-Item -LiteralPath (Join-Path ${ps(downloads)} $name) -Destination $Destination
  ${mutate}
}
'@` : ''}
Replace-Function 'Get-NikVpnArchitecture' 'function Get-NikVpnArchitecture { return ${architecture} }'
function Start-Process {
  param($FilePath, $ArgumentList, $WorkingDirectory)
  [IO.File]::WriteAllText(${ps(launches)}, (ConvertTo-Json -Compress @{ file = $FilePath; arguments = $ArgumentList; cwd = $WorkingDirectory }))
}
try {
  ${functionOnly ? `foreach ($node in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) { . ([scriptblock]::Create($node.Extent.Text)) }; ${functionOnly}` : `$params = @{ ${Object.entries({ InstallDir: installDir, ...args }).filter(([, value]) => value !== undefined).map(([key, value]) => `${ps(key)} = ${typeof value === 'boolean' ? value ? '$true' : '$false' : ps(value)}`).join('; ')} }; & ([scriptblock]::Create($source)) @params`}
  exit 0
} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
`;
    const wrapperPath = path.join(directory, 'run fixture.ps1');
    writeFileSync(wrapperPath, utf8bom(wrapper));
    const result = spawnSync(powershell, ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', wrapperPath], {
      encoding: 'utf8', timeout: 30_000, windowsHide: true,
      env: { ...powershellEnv, LOCALAPPDATA: localData, TEMP: temp, TMP: temp },
    });
    assert.ifError(result.error);
    return { ...result, output: result.stdout + result.stderr };
  }
  return { directory, localData, installDir, temp, calls, launches, downloads, release, run };
}
const contents = file => readFileSync(file, 'utf8').replace(/^\uFEFF/, '');
const downloadCalls = f => existsSync(f.calls) ? contents(f.calls).trim().split(/\r?\n/).filter(Boolean).map(line => JSON.parse(line.replace(/^\uFEFF/, ''))) : [];

test('installer is UTF-8 with BOM for Windows PowerShell 5.1', () => {
  assert.deepEqual([...readFileSync(installer).subarray(0, 3)], [0xef, 0xbb, 0xbf]);
});

test('README download command parses the BOM retained by Invoke-RestMethod in PowerShell 5.1', { skip: !windows }, () => {
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  const command = readme.split(/\r?\n/).find(line => line.startsWith('& ([scriptblock]::Create(') && line.includes('Invoke-RestMethod'));
  assert.ok(command, 'README must contain the runnable Windows install command');
  assert.match(command, / -Run$/);
  const wrapper = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
function Invoke-RestMethod([string]$Uri) {
  if ($Uri -cne 'https://raw.githubusercontent.com/nikvpn-iran/NIKvpn-WAR/main/scripts/install.ps1') { throw 'Unexpected README download URL' }
  return ([string][char]0xFEFF + [IO.File]::ReadAllText(${ps(installer)}))
}
try {
  ${command.replace(/ -Run$/, ' -Help')}
  exit 0
} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
`;
  const result = spawnSync(powershell, ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(wrapper, 'utf16le').toString('base64')], { encoding: 'utf8', timeout: 30_000, windowsHide: true, env: powershellEnv });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /نصب شخصی nikvpn-war/);
});

test('successful pinned and latest installs preserve data, old versions, and quoted launch paths', { skip: !windows }, t => {
  const f = fixture(t), data = path.join(f.localData, 'nikvpn-war/data');
  const captureExe = path.join(f.directory, 'capture.exe'), captured = path.join(f.directory, 'arguments.txt');
  const compile = `Add-Type -TypeDefinition 'using System; using System.IO; using System.Text; public class Capture { public static void Main(string[] args) { File.WriteAllLines(Environment.GetEnvironmentVariable("NIKVPN_INSTALLER_TEST_ARGS"), args, new UTF8Encoding(false)); } }' -OutputAssembly ${ps(captureExe)} -OutputType ConsoleApplication`;
  const compiler = spawnSync(powershell, ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(compile, 'utf16le').toString('base64')], { encoding: 'utf8', timeout: 30_000, windowsHide: true, env: powershellEnv });
  assert.ifError(compiler.error);
  assert.equal(compiler.status, 0, compiler.stdout + compiler.stderr);
  f.release([
    { name: `${zipRoot}/scripts/install.sh`, body: '# packaged shell installer fixture' },
    { name: `${zipRoot}/scripts/install.ps1`, body: '# packaged PowerShell installer fixture' },
    { name: `${zipRoot}/start-windows.cmd`, body: '@rem packaged launcher fixture' },
    { name: `${zipRoot}/docs/OPERATIONS.fa.md`, body: 'راهنمای بسته' },
    { name: `${zipRoot}/SHA256SUMS`, body: 'packaged executable checksums fixture' },
  ], undefined, readFileSync(captureExe));
  mkdirSync(data, { recursive: true });
  const sentinel = Buffer.from('existing encrypted state\0\xff', 'latin1');
  writeFileSync(path.join(data, 'state.enc'), sentinel);
  let result = f.run({ Version: 'v0.1.0', Run: true });
  assert.equal(result.status, 0, result.output);
  assert.match(result.output, /نصب انجام شد: v0\.1\.0/);
  const launcher = path.join(f.installDir, 'start-nikvpn-war.ps1');
  assert.ok(result.output.includes(`powershell.exe -NoProfile -ExecutionPolicy Bypass -File ${ps(launcher)}`), result.output);
  const launcherBytes = readFileSync(launcher);
  assert.deepEqual([...launcherBytes.subarray(0, 3)], [0xef, 0xbb, 0xbf]);
  const script = contents(launcher);
  assert.ok(script.includes(`--data ${ps(data)}`), script);
  assert.match(script, /& \$exe serve --listen '127\.0\.0\.1:8787'/);
  const launch = JSON.parse(contents(f.launches));
  assert.equal(launch.arguments, `-NoProfile -ExecutionPolicy Bypass -File "${launcher}"`);
  assert.equal(launch.cwd, f.installDir);
  const invoked = spawnSync(powershell, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', launcher], {
    encoding: 'utf8', timeout: 30_000, windowsHide: true, cwd: f.temp,
    env: { ...powershellEnv, NIKVPN_INSTALLER_TEST_ARGS: captured },
  });
  assert.ifError(invoked.error);
  assert.equal(invoked.status, 0, invoked.stdout + invoked.stderr);
  assert.deepEqual(contents(captured).trim().split(/\r?\n/), ['serve', '--listen', '127.0.0.1:8787', '--proxy-listen', '127.0.0.1:10870', '--data', data, '--open']);
  const first = contents(path.join(f.installDir, '.nikvpn-war-current')).trim();
  assert.ok(existsSync(path.join(f.installDir, 'versions', first, 'nikvpn-war-windows-amd64.exe')));
  assert.equal(contents(path.join(f.installDir, 'versions', first, 'scripts/install.sh')), '# packaged shell installer fixture');
  assert.equal(contents(path.join(f.installDir, 'versions', first, 'scripts/install.ps1')), '# packaged PowerShell installer fixture');
  writeFileSync(path.join(f.installDir, 'keep-me.txt'), 'unfamiliar file must survive');
  f.release([{ name: `${zipRoot}/README.md`, body: 'updated fixture' }]);
  result = f.run();
  assert.equal(result.status, 0, result.output);
  assert.notEqual(contents(path.join(f.installDir, '.nikvpn-war-current')).trim(), first);
  assert.equal(readdirSync(path.join(f.installDir, 'versions')).length, 2);
  assert.deepEqual(readFileSync(launcher), launcherBytes);
  assert.deepEqual(readFileSync(path.join(data, 'state.enc')), sentinel);
  assert.equal(contents(path.join(f.installDir, 'keep-me.txt')), 'unfamiliar file must survive');
  const calls = downloadCalls(f);
  assert.equal(calls.length, 5);
  assert.match(calls[2].uri, /\/releases\/latest$/);
  assert.ok(calls.every(call => call.destination.startsWith(f.temp + path.sep)));
  assert.deepEqual(readdirSync(f.temp), []);
  assert.equal(existsSync(path.join(f.installDir, '.nikvpn-war-install.lock')), false);
  const current = readFileSync(path.join(f.installDir, '.nikvpn-war-current'));
  writeFileSync(path.join(f.downloads, 'SHA256SUMS'), `${'0'.repeat(64)}  ${asset}\n`);
  result = f.run({ Version: 'v0.2.0' });
  assert.notEqual(result.status, 0, result.output);
  assert.match(result.output, /SHA256 mismatch/);
  assert.deepEqual(readFileSync(path.join(f.installDir, '.nikvpn-war-current')), current);
  assert.deepEqual(readFileSync(path.join(data, 'state.enc')), sentinel);
  assert.equal(readdirSync(path.join(f.installDir, 'versions')).length, 2);
});

test('defaults install under LOCALAPPDATA Programs and help needs no downloads', { skip: !windows }, t => {
  const f = fixture(t);
  let result = f.run({ InstallDir: undefined, Help: true });
  assert.equal(result.status, 0, result.output);
  assert.match(result.output, /PowerShell 5\.1/);
  assert.equal(downloadCalls(f).length, 0);
  result = f.run({ InstallDir: undefined, Version: 'v0.1.0' });
  assert.equal(result.status, 0, result.output);
  assert.ok(existsSync(path.join(f.localData, 'Programs/nikvpn-war/start-nikvpn-war.ps1')));
});

test('invalid arguments and unsupported native architectures stop before downloading', { skip: !windows }, t => {
  const f = fixture(t);
  for (const args of [{ Version: '../v0.1.0' }, { Version: '' }, { InstallDir: '' }, { Bogus: 'value' }, { InstallDir: '\\\\server\\share\\app' }]) {
    const result = f.run(args);
    assert.notEqual(result.status, 0, result.output);
  }
  let result = f.run({}, { architecture: 12 });
  assert.notEqual(result.status, 0, result.output);
  assert.match(result.output, /ARM64.*emulation installation is not implemented/);
  result = f.run({}, { architecture: 0 });
  assert.notEqual(result.status, 0, result.output);
  assert.match(result.output, /native Windows x64/);
  assert.equal(downloadCalls(f).length, 0);
  assert.equal(existsSync(f.installDir), false);
});

test('checksum mismatch and ambiguous manifests never create installation files', { skip: !windows }, t => {
  const f = fixture(t);
  const hash = f.release();
  for (const [manifest, error] of [
    [`${'0'.repeat(64)}  ${asset}\n`, /SHA256 mismatch/],
    [`${hash}  ${asset}\n${hash} *${asset}\n`, /Ambiguous SHA256SUMS/],
    [`${hash}  ${asset.toUpperCase()}\n${hash}  ${asset}\n`, /Ambiguous SHA256SUMS/],
    [`${hash}  nikvpn-war-windows-amd64.exe\n`, /no exact entry/],
    [`${hash}  ../${asset}\n`, /Invalid SHA256SUMS/],
  ]) {
    writeFileSync(path.join(f.downloads, 'SHA256SUMS'), manifest);
    const result = f.run({ Version: 'v0.1.0' });
    assert.notEqual(result.status, 0, result.output);
    assert.match(result.output, error);
    assert.equal(existsSync(f.installDir), false);
    assert.deepEqual(readdirSync(f.temp), []);
  }
});

test('all ZIP entries are validated before extraction, including Windows aliases and links', { skip: !windows }, t => {
  const f = fixture(t);
  for (const entry of [
    { name: `${zipRoot}/../escape.txt` },
    { name: '/absolute.txt' },
    { name: 'C:/absolute.txt' },
    { name: `${zipRoot}\\..\\escape.txt` },
    { name: `${zipRoot}/CON.txt` },
    { name: `${zipRoot}/trailing. /file` },
    { name: `${zipRoot}/file:stream` },
    { name: `${zipRoot}/NIKVPN-WAR-WINDOWS-AMD64.EXE` },
    { name: `${zipRoot}/link`, body: '../../escape', attributes: 0xa1ff0000 },
    { name: `${zipRoot}/junction`, attributes: 0x400 },
    { name: `${zipRoot}/nikvpn-war-windows-amd64.exe/child` },
    { name: `${zipRoot}/huge.bin`, expandedSize: 256 * 1024 * 1024 + 1 },
    { name: `${zipRoot}/${'a'.repeat(181)}` },
  ]) {
    f.release([entry]);
    const result = f.run({ Version: 'v0.1.0' });
    assert.notEqual(result.status, 0, `${entry.name}: ${result.output}`);
    assert.match(result.output, /ZIP/);
    assert.equal(existsSync(f.installDir), false, entry.name);
    assert.equal(existsSync(path.join(f.directory, 'escape.txt')), false);
    assert.deepEqual(readdirSync(f.temp), []);
  }
  f.release(Array.from({ length: 4096 }, (_, index) => ({ name: `${zipRoot}/entry-${index}` })));
  const result = f.run({ Version: 'v0.1.0' });
  assert.notEqual(result.status, 0, result.output);
  assert.match(result.output, /ZIP entry count/);
  assert.equal(existsSync(f.installDir), false);
});

test('unfamiliar installation files and modified launchers are preserved', { skip: !windows }, t => {
  const f = fixture(t);
  mkdirSync(f.installDir, { recursive: true });
  const unfamiliar = path.join(f.installDir, 'personal.txt');
  writeFileSync(unfamiliar, 'do not alter');
  let result = f.run();
  assert.notEqual(result.status, 0, result.output);
  assert.match(result.output, /unfamiliar files/);
  assert.equal(contents(unfamiliar), 'do not alter');
  assert.equal(downloadCalls(f).length, 0);
  // This test owns the fixture; remove only its sentinel to create an empty root.
  rmSync(unfamiliar);
  result = f.run({ Version: 'v0.1.0' });
  assert.equal(result.status, 0, result.output);
  const pointer = readFileSync(path.join(f.installDir, '.nikvpn-war-current'));
  const launcher = path.join(f.installDir, 'start-nikvpn-war.ps1');
  const originalLauncher = readFileSync(launcher);
  writeFileSync(launcher, utf8bom('user modified launcher'));
  result = f.run({ Version: 'v0.2.0' });
  assert.notEqual(result.status, 0, result.output);
  assert.match(result.output, /Launcher was changed/);
  assert.equal(contents(launcher), 'user modified launcher');
  assert.deepEqual(readFileSync(path.join(f.installDir, '.nikvpn-war-current')), pointer);
  assert.equal(readdirSync(path.join(f.installDir, 'versions')).length, 1);
  writeFileSync(launcher, originalLauncher);
  const lock = path.join(f.installDir, '.nikvpn-war-install.lock');
  writeFileSync(lock, 'existing lock belongs to another run');
  result = f.run({ Version: 'v0.2.0' });
  assert.notEqual(result.status, 0, result.output);
  assert.equal(contents(lock), 'existing lock belongs to another run');
  assert.deepEqual(readFileSync(path.join(f.installDir, '.nikvpn-war-current')), pointer);
  assert.equal(readdirSync(path.join(f.installDir, 'versions')).length, 1);
});

test('transport refuses HTTP and untrusted redirects before making a request', { skip: !windows }, t => {
  const f = fixture(t);
  for (const uri of ['http://github.com/nikvpn-iran/nikvpn-war', 'https://example.com/archive.zip', 'https://github.com:8443/archive.zip']) {
    const result = f.run({}, { mockDownloads: false, functionOnly: `Save-NikVpnHttps ${ps(uri)} ${ps(path.join(f.temp, 'never'))} 1024` });
    assert.notEqual(result.status, 0, result.output);
    assert.match(result.output, /HTTPS on a GitHub release host/);
  }
  assert.deepEqual(readdirSync(f.temp), []);
});

test('junctions and installation files changed during download are refused', { skip: !windows }, t => {
  const f = fixture(t), target = path.join(f.directory, 'unrelated');
  mkdirSync(target);
  mkdirSync(path.dirname(f.installDir), { recursive: true });
  symlinkSync(target, f.installDir, 'junction');
  let result = f.run({ Version: 'v0.1.0' });
  assert.notEqual(result.status, 0, result.output);
  assert.match(result.output, /Reparse points/);
  assert.equal(downloadCalls(f).length, 0);
  assert.deepEqual(readdirSync(target), []);
  rmSync(f.installDir);
  result = f.run({ Version: 'v0.1.0' });
  assert.equal(result.status, 0, result.output);
  const pointer = readFileSync(path.join(f.installDir, '.nikvpn-war-current'));
  const launcher = path.join(f.installDir, 'start-nikvpn-war.ps1');
  result = f.run({ Version: 'v0.2.0' }, { mutate: `[IO.File]::WriteAllText(${ps(launcher)}, 'changed during download')` });
  assert.notEqual(result.status, 0, result.output);
  assert.match(result.output, /Launcher was changed/);
  assert.equal(contents(launcher), 'changed during download');
  assert.deepEqual(readFileSync(path.join(f.installDir, '.nikvpn-war-current')), pointer);
  assert.deepEqual(readdirSync(f.temp), []);
});
