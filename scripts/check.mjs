import path from 'node:path';
import { root, npm, goBinary, run } from './lib.mjs';
run(goBinary(), ['vet', './...']);
run(goBinary(), ['test', './...', '-count=1', '-timeout=120s']);
run(process.execPath, ['--test', 'tests/install-sh.test.mjs', 'tests/install-ps1.test.mjs']);
run(npm, ['test'], { cwd: path.join(root, 'web') });
run(npm, ['run', 'build'], { cwd: path.join(root, 'web') });
