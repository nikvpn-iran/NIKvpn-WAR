import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { root, npm, goBinary, run } from './lib.mjs';

const release = process.argv.includes('--release');
if (!existsSync(path.join(root, 'web/node_modules'))) run(npm, ['ci'], { cwd: path.join(root, 'web') });
run(npm, ['run', 'build'], { cwd: path.join(root, 'web') });
rmSync(path.join(root, 'internal/assets/ui'), { recursive: true, force: true });
mkdirSync(path.join(root, 'internal/assets/ui'), { recursive: true });
cpSync(path.join(root, 'web/dist'), path.join(root, 'internal/assets/ui'), { recursive: true });
const notices = ['Bundled software notices. External engine executables are supplied separately.\n'];
for (const dependency of ['react', 'react-dom', 'scheduler', 'lucide-react', '@fontsource/vazirmatn', 'vite']) {
  const directory = path.join(root, 'web/node_modules', dependency);
  const license = ['LICENSE', 'LICENSE.md', 'LICENSE.txt'].find(name => existsSync(path.join(directory, name)));
  if (!license) throw new Error(`Missing upstream license: ${dependency}`);
  notices.push(`\n===== ${dependency} =====\n\n${readFileSync(path.join(directory, license), 'utf8')}\n`);
}
const goRoot = execFileSync(goBinary(), ['env', 'GOROOT'], { encoding: 'utf8' }).trim();
notices.push(`\n===== Go runtime and standard library =====\n\n${readFileSync(path.join(goRoot, 'LICENSE'), 'utf8')}\n`);
const noticePath = path.join(root, 'internal/assets/ui/THIRD-PARTY-LICENSES.txt');
writeFileSync(noticePath, notices.join(''));
mkdirSync(path.join(root, 'dist'), { recursive: true });
const targets = release ? ['windows/amd64', 'linux/amd64', 'linux/arm64', 'darwin/amd64', 'darwin/arm64'] : [`${process.platform === 'win32' ? 'windows' : process.platform}/${process.arch === 'x64' ? 'amd64' : process.arch}`];
for (const target of targets) {
  const [os, arch] = target.split('/');
  const name = `nikvpn-war-${os}-${arch}${os === 'windows' ? '.exe' : ''}`;
  run(goBinary(), ['build', '-trimpath', '-ldflags=-s -w', '-o', `dist/${name}`, './cmd/nikvpn-war'], { env: { ...process.env, CGO_ENABLED: '0', GOOS: os, GOARCH: arch } });
  console.log(`Built dist/${name}`);
}
const writeHashes = () => {
  const hashes = readdirSync(path.join(root, 'dist')).filter(name => /^nikvpn-war-(windows|linux|darwin)-(amd64|arm64)(\.exe|\.zip)?$/.test(name)).sort().map(name => `${createHash('sha256').update(readFileSync(path.join(root, 'dist', name))).digest('hex')}  ${name}`);
  writeFileSync(path.join(root, 'dist/SHA256SUMS'), hashes.join('\n') + '\n');
};
writeHashes();
for (const name of ['README.md', 'LICENSE', 'THIRD_PARTY.md']) if (existsSync(path.join(root, name))) cpSync(path.join(root, name), path.join(root, 'dist', name));
cpSync(noticePath, path.join(root, 'dist/THIRD-PARTY-LICENSES.txt'));
rmSync(path.join(root, 'dist/docs'), { recursive: true, force: true });
for (const doc of ['OPERATIONS.fa.md', 'CAPABILITIES.md', 'SECURITY.md', 'API.md', 'VALIDATION.md', 'images/dashboard.png']) {
  const destination = path.join(root, 'dist/docs', doc);
  mkdirSync(path.dirname(destination), { recursive: true });
  cpSync(path.join(root, 'docs', doc), destination);
}
mkdirSync(path.join(root, 'dist/scripts'), { recursive: true });
cpSync(path.join(root, 'scripts/install-linux.sh'), path.join(root, 'dist/scripts/install-linux.sh'));
for (const installer of ['install.sh', 'install.ps1']) cpSync(path.join(root, 'scripts', installer), path.join(root, 'dist', installer));
cpSync(path.join(root, 'start-windows.cmd'), path.join(root, 'dist/start-windows.cmd'));
run(goBinary(), ['run', './scripts/package.go', ...targets]);
writeHashes();
console.log('All interface files are embedded. Running the executable needs no Node.js or Internet.');
