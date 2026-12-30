import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const jsonFiles = [
  'package.json',
  'vercel.json',
  'capacitor.config.json',
  'public/manifest.json',
  'public/.well-known/assetlinks.json',
];
for (const jf of jsonFiles) {
  JSON.parse(fs.readFileSync(jf, 'utf8'));
  console.log('JSON OK:', jf);
}

const jsTargets = [
  ...fs.readdirSync('api').filter((f) => f.endsWith('.js')).map((f) => path.join('api', f)),
  'public/sw.js',
  'public/assets/config.js',
  'public/assets/boot.min.js',
  'public/assets/bg-proc.min.js',
  'public/assets/app.min.js',
  'android-apk/patch-android-webrtc.mjs',
];
for (const f of jsTargets) {
  if (!fs.existsSync(f)) throw new Error(`Missing file: ${f}`);
  execFileSync(process.execPath, ['--check', f], { stdio: 'inherit' });
  console.log('JS OK:', f);
}

const requiredAssets = [
  'public/index.html',
  'public/assets/app.min.css',
  'public/favicon.ico',
  'public/favicon.png',
  'public/omn1-logo.png',
  'public/icon-192.png',
  'public/icon-512.png',
  'public/icon-maskable-512.png',
  'public/apple-touch-icon.png',
];
for (const a of requiredAssets) {
  if (!fs.existsSync(a)) throw new Error(`Missing required asset: ${a}`);
}
console.log('ALL CHECKS PASSED');
