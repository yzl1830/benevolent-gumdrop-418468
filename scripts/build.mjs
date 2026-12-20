import { mkdir, copyFile, rm, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');
const distDir = resolve(rootDir, 'dist');

const STATIC_FILES = ['index.html', 'admin.html', 'bgm.m4a'];

const CF_HEADERS = `/admin
  X-Robots-Tag: noindex, nofollow
  Cache-Control: no-store

/admin.html
  X-Robots-Tag: noindex, nofollow
  Cache-Control: no-store

/index.html
  Cache-Control: public, max-age=0, must-revalidate

/bgm.m4a
  Content-Type: audio/mp4
  Cache-Control: public, max-age=86400
`;

await rm(distDir, { recursive: true, force: true });
await mkdir(distDir, { recursive: true });

for (const file of STATIC_FILES) {
  await copyFile(resolve(rootDir, file), resolve(distDir, file));
}

await writeFile(resolve(distDir, '_headers'), CF_HEADERS, 'utf8');

console.log(`Built dist/ with ${STATIC_FILES.join(', ')}, _headers`);
