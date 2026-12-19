import { mkdir, copyFile, rm } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');
const distDir = resolve(rootDir, 'dist');

const STATIC_FILES = ['index.html', 'admin.html'];

await rm(distDir, { recursive: true, force: true });
await mkdir(distDir, { recursive: true });

for (const file of STATIC_FILES) {
  await copyFile(resolve(rootDir, file), resolve(distDir, file));
}

console.log(`Built dist/ with ${STATIC_FILES.join(', ')}`);
