'use strict';
// Shared helpers. Everything coming from the phone is UNTRUSTED input:
// it is validated before reuse in any command and escaped before HTML.

const SERIAL_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const PACKAGE_RE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$/;
// Paths we are willing to put inside a device shell command (e.g. sha256sum).
// Anything with spaces, quotes or shell metacharacters is skipped, never escaped-and-hoped.
// Spaces are fine because the path is always single-quoted; quotes, $, backticks,
// ; | & < > and newlines are NOT in this class, so quoting cannot be escaped.
// v2: internal storage, SD card / USB-OTG / other profiles under /storage,
// and /data/local/tmp. Deliberately NOT /data/data: root-mode private files
// are metadata-only, so no per-file command (hash etc.) ever targets them.
// Hindi/Unicode/emoji naam bhi chalenge (शादी-वीडियो.mp4, 📸 photo.jpg) aur
// [1080p] jaise brackets bhi — path hamesha single-quoted jaata hai. Band sirf
// wo hain jo quote tod sakte ya shell ko kuch karwa sakte hain: ' " $ ` ; | & < > \ newline
const SAFE_DEVICE_PATH_RE = /^\/(?:sdcard|storage|data\/local\/tmp)\/[\p{L}\p{M}\p{N}\p{Extended_Pictographic}\u200D\uFE0F._\-/()+@, \[\]{}#%~!=:]+$/u;

function isValidSerial(s) {
  return typeof s === 'string' && SERIAL_RE.test(s) && !s.includes('..');
}
function isValidPackage(p) {
  return typeof p === 'string' && p.length <= 255 && PACKAGE_RE.test(p);
}
function isSafeDevicePath(p) {
  return typeof p === 'string' && p.length <= 512 && SAFE_DEVICE_PATH_RE.test(p) && !p.includes('..');
}

// /sdcard, /storage/emulated/0, /storage/self/primary (and old /mnt aliases)
// are the SAME place. Canonicalising before dedupe stops a file being
// reported as its own duplicate.
function canonicalDevicePath(p) {
  let x = String(p || '').trim();
  x = x.replace(/^\/storage\/emulated\/0(?=\/|$)/, '/sdcard')
    .replace(/^\/storage\/self\/primary(?=\/|$)/, '/sdcard')
    .replace(/^\/mnt\/sdcard(?=\/|$)/, '/sdcard')
    .replace(/^\/mnt\/user\/0\/primary(?=\/|$)/, '/sdcard')
    .replace(/^\/data\/media\/0(?=\/|$)/, '/sdcard');
  return x;
}

// USB serials are plain ids; Wi-Fi ADB shows IP:port or an mDNS tls name.
function connectionType(serial) {
  const s = String(serial || '');
  return (/^\d{1,3}(\.\d{1,3}){3}:\d{1,5}$/.test(s) || s.includes('_adb-tls') || /\.local:?\d*$/.test(s)) ? 'Wi-Fi' : 'USB';
}

function escapeHtml(v) {
  return String(v == null ? '' : v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function maskIdentifier(v) {
  const s = String(v == null ? '' : v);
  if (s.length <= 4) return s ? '****' : '';
  return s.slice(0, 2) + '***' + s.slice(-2);
}

// Parse `getprop` output: [ro.product.model]: [Pixel 8]
function parseProps(text) {
  const props = {};
  for (const line of String(text || '').split(/\r?\n/)) {
    const m = line.match(/^\[([^\]]+)\]: \[(.*)\]$/);
    if (m) props[m[1]] = m[2];
  }
  return props;
}

// Parse `adb devices -l`
function parseDevices(text) {
  const devices = [];
  for (const line of String(text || '').split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith('List of devices') || t.startsWith('*')) continue;
    const parts = t.split(/\s+/);
    if (parts.length < 2) continue;
    const serial = parts[0];
    const state = parts[1];
    if (!isValidSerial(serial)) continue; // never trust a weird serial
    const meta = {};
    for (const p of parts.slice(2)) {
      const i = p.indexOf(':');
      if (i > 0) meta[p.slice(0, i)] = p.slice(i + 1);
    }
    devices.push({
      serial,
      state, // device | unauthorized | offline | recovery | sideload ...
      model: (meta.model || '').replace(/_/g, ' '),
      product: meta.product || '',
      device: meta.device || '',
      transportId: meta.transport_id || '',
      usb: meta.usb || '',
      connection: connectionType(serial), // 'USB' | 'Wi-Fi'
    });
  }
  return devices;
}

// Parse `pm list packages -f -i` lines:
// package:/data/app/~~x/com.foo-y/base.apk=com.foo  installer=com.android.vending
// and plainer variants from old Android: package:com.foo
function parsePackageList(text) {
  const out = [];
  for (const line of String(text || '').split(/\r?\n/)) {
    const t = line.trim();
    if (!t.startsWith('package:')) continue;
    let rest = t.slice('package:'.length);
    let installer = null;
    const im = rest.match(/\s+installer=(\S+)\s*$/);
    if (im) { installer = im[1] === 'null' ? null : im[1]; rest = rest.slice(0, im.index).trim(); }
    let apkPath = null;
    let name = rest;
    const eq = rest.lastIndexOf('=');
    if (eq > 0 && rest.startsWith('/')) { apkPath = rest.slice(0, eq); name = rest.slice(eq + 1); }
    if (!isValidPackage(name)) continue;
    out.push({ name, apkPath, installer: installer && isValidPackage(installer) ? installer : (installer ? 'unknown' : null) });
  }
  return out;
}

function humanBytes(n) {
  if (n == null || !isFinite(n)) return 'unknown';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0; let v = Number(n);
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return (i === 0 ? v : v.toFixed(v >= 100 ? 0 : 1)) + ' ' + units[i];
}

function clamp(n, lo, hi) { return Math.max(lo, Math.min(hi, n)); }

function nowStamp(d = new Date()) {
  const p = (x) => String(x).padStart(2, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

module.exports = {
  isValidSerial, isValidPackage, isSafeDevicePath, canonicalDevicePath, connectionType,
  escapeHtml, maskIdentifier,
  parseProps, parseDevices, parsePackageList, humanBytes, clamp, nowStamp,
};
