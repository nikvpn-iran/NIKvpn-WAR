import { existsSync } from 'node:fs';
import path from 'node:path';
import { root, run } from './lib.mjs';
const name = `nikvpn-war-${process.platform === 'win32' ? 'windows' : process.platform}-${process.arch === 'x64' ? 'amd64' : process.arch}${process.platform === 'win32' ? '.exe' : ''}`;
const file = path.join(root, 'dist', name);
if (!existsSync(file)) throw new Error('Build first: npm run build');
run(file, ['serve', '--data', path.join(root, 'data'), ...process.argv.slice(2)]);
