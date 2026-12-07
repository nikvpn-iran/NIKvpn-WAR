import { existsSync } from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const windows = process.platform === 'win32';
export const npm = windows ? 'npm.cmd' : 'npm';

export function goBinary() {
  if (process.env.GO_BINARY) return process.env.GO_BINARY;
  const portable = path.join(process.env.LOCALAPPDATA || '', 'Temp', 'opencode', 'nikvpn-go', 'go', 'bin', 'go.exe');
  if (windows && existsSync(portable)) return portable;
  return 'go';
}

export function run(command, args, options = {}) {
  const result = spawnSync(command, args, { cwd: root, stdio: 'inherit', env: process.env, shell: windows && command.endsWith('.cmd'), ...options });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`${path.basename(command)} failed (${result.status})`);
}
