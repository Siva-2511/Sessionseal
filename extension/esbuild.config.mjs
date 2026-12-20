import * as esbuild from 'esbuild';
import * as fs from 'node:fs';
import * as path from 'node:path';

const distDir = path.resolve('dist');
fs.mkdirSync(distDir, { recursive: true });
fs.mkdirSync(path.join(distDir, 'icons'), { recursive: true });

await esbuild.build({
  entryPoints: {
    background: 'src/background.ts',
    popup: 'src/popup/popup.ts',
  },
  bundle: true,
  outdir: distDir,
  format: 'esm',
  platform: 'browser',
  target: ['firefox128'],
  sourcemap: true,
  minify: false,
});

// Copy static assets
fs.copyFileSync('manifest.json', path.join(distDir, 'manifest.json'));
fs.copyFileSync('src/popup/popup.html', path.join(distDir, 'popup.html'));
fs.copyFileSync('src/popup/popup.css', path.join(distDir, 'popup.css'));

// Generate minimal valid PNG icons if not present
const minimalPngBase64 =
  'iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAAAHklEQVR42mNk+M9QzwAEjDAGNzUMoD4Y1TCgPhjVMAAANf4C/3h9L8wAAAAASUVORK5CYII=';
for (const size of [16, 32, 48]) {
  const iconPath = path.join(distDir, 'icons', `icon-${size}.png`);
  if (!fs.existsSync(iconPath)) {
    fs.writeFileSync(iconPath, Buffer.from(minimalPngBase64, 'base64'));
  }
}

console.log('SessionSeal extension built to dist/');
