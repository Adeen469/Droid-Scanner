'use strict';
// setup-adb: the ONLY network call this program can ever make, and only when
// the user explicitly runs it and confirms. Hardcoded official Google URL,
// HTTPS only, host allowlist, size cap, zip-slip-safe extraction using only
// Node's standard library. Scanning itself is 100% offline.

const https = require('node:https');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');

const URLS = {
  win32: 'https://dl.google.com/android/repository/platform-tools-latest-windows.zip',
  darwin: 'https://dl.google.com/android/repository/platform-tools-latest-darwin.zip',
  linux: 'https://dl.google.com/android/repository/platform-tools-latest-linux.zip',
};
const ALLOWED_HOSTS = new Set(['dl.google.com', 'dl-ssl.google.com']);
const MAX_BYTES = 120 * 1024 * 1024;

function download(url, redirects = 0) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    if (u.protocol !== 'https:' || !ALLOWED_HOSTS.has(u.hostname)) return reject(new Error('Refusing non-Google / non-HTTPS URL: ' + url));
    if (redirects > 3) return reject(new Error('Too many redirects'));
    https.get(u, { headers: { 'User-Agent': 'DroidScanner/2.0' } }, (res) => {
      if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location) {
        res.resume();
        return resolve(download(new URL(res.headers.location, u).toString(), redirects + 1));
      }
      if (res.statusCode !== 200) { res.resume(); return reject(new Error('Google server ne HTTP ' + res.statusCode + ' diya')); }
      const chunks = []; let total = 0;
      res.on('data', (c) => {
        total += c.length;
        if (total > MAX_BYTES) { res.destroy(); reject(new Error('Download size cap se bada hai — rok diya')); return; }
        chunks.push(c);
        process.stdout.write(`\r  Download ho raha hai: ${(total / 1024 / 1024).toFixed(1)} MB`);
      });
      res.on('end', () => { process.stdout.write('\n'); resolve(Buffer.concat(chunks)); });
    }).on('error', reject);
  });
}

// Minimal, safe ZIP reader (store + deflate). Rejects absolute paths, "..",
// drive letters and anything that would land outside the target folder.
function extractZip(buf, destDir) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= 0 && i > buf.length - 66000; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('Ye valid ZIP nahi hai');
  const count = buf.readUInt16LE(eocd + 10);
  let off = buf.readUInt32LE(eocd + 16);
  const written = [];
  fs.mkdirSync(destDir, { recursive: true });
  const root = path.resolve(destDir);
  for (let n = 0; n < count; n++) {
    if (buf.readUInt32LE(off) !== 0x02014b50) throw new Error('ZIP central directory kharab hai');
    const method = buf.readUInt16LE(off + 10);
    const compSize = buf.readUInt32LE(off + 20);
    const nameLen = buf.readUInt16LE(off + 28);
    const extraLen = buf.readUInt16LE(off + 30);
    const commentLen = buf.readUInt16LE(off + 32);
    const extAttrs = buf.readUInt32LE(off + 38);
    const localOff = buf.readUInt32LE(off + 42);
    const name = buf.toString('utf8', off + 46, off + 46 + nameLen);
    off += 46 + nameLen + extraLen + commentLen;
    if (name.endsWith('/')) continue;
    if (/^[a-zA-Z]:/.test(name) || name.startsWith('/') || name.startsWith('\\') || name.split(/[\\/]/).includes('..'))
      throw new Error('Unsafe path ZIP me mila, extraction rok di: ' + name);
    const target = path.resolve(root, name);
    if (!target.startsWith(root + path.sep)) throw new Error('Zip-slip attempt rok diya: ' + name);
    if (buf.readUInt32LE(localOff) !== 0x04034b50) throw new Error('ZIP local header kharab hai');
    const lNameLen = buf.readUInt16LE(localOff + 26);
    const lExtraLen = buf.readUInt16LE(localOff + 28);
    const dataStart = localOff + 30 + lNameLen + lExtraLen;
    const data = buf.subarray(dataStart, dataStart + compSize);
    let content;
    if (method === 0) content = data;
    else if (method === 8) content = zlib.inflateRawSync(data, { maxOutputLength: 200 * 1024 * 1024 });
    else throw new Error('Unsupported ZIP compression method ' + method);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content);
    const unixMode = (extAttrs >>> 16) & 0o777;
    if (process.platform !== 'win32' && unixMode) { try { fs.chmodSync(target, unixMode); } catch { /* ignore */ } }
    written.push(target);
  }
  return written;
}

async function setupAdb(rootDir) {
  const url = URLS[process.platform];
  if (!url) throw new Error('Is OS ke liye platform-tools URL nahi hai: ' + process.platform);
  console.log('  Source (hardcoded, official Google): ' + url);
  const buf = await download(url);
  const toolsDir = path.join(rootDir, 'tools');
  const files = extractZip(buf, toolsDir);
  const exe = process.platform === 'win32' ? 'adb.exe' : 'adb';
  const adbPath = path.join(toolsDir, 'platform-tools', exe);
  if (!fs.existsSync(adbPath)) throw new Error('Extract ho gaya lekin adb nahi mila: ' + adbPath);
  if (process.platform !== 'win32') { try { fs.chmodSync(adbPath, 0o755); } catch { /* ignore */ } }
  console.log(`  ${files.length} files extract hue -> ${toolsDir}`);
  return adbPath;
}

module.exports = { setupAdb, extractZip, URLS };
