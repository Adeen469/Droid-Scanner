'use strict';
// Wireless (non-wired) connection — Wi-Fi ADB.
//
// Bluetooth kyun nahi: Android ke ADB me Bluetooth transport hai hi nahi.
// Bluetooth sirf file bhejna / headphones jaisi cheezon ke liye hai — phone
// ka shell, apps, hardware, system jaankari us se mil hi nahi sakti, kisi bhi
// tool ko nahi. Isliye hum jhootha "Bluetooth scan" nahi dikhate; asal
// non-wired raasta Wi-Fi hai, aur scan bilkul USB jaisa chalta hai (thoda slow).
//
// Security:
//  * IP:port strict validation — injection ka koi raasta nahi, aur adb hamesha
//    argument array se chalta hai (PC shell kabhi nahi).
//  * Pairing code sirf prompt se aata hai, kabhi store/log nahi hota
//    (audit log me ****** dikhta hai).
//  * Connection verbs alag allowlist me hain (adb.js); scan code un tak
//    pahunch hi nahi sakta. `tcpip` (purana Android) phone ka adb mode badalta
//    hai, isliye CLI pehle warn + confirm karta hai aur `wifi off` wapas karta hai.
//  * Last wireless device sirf is PC par ek chhoti local file me yaad rehta hai.

const fs = require('node:fs');
const path = require('node:path');
const { isValidSerial } = require('./util');

// "192.168.1.5:37123" -> {ip, port, target} ya null. Sirf IPv4:port, kuch aur nahi.
function parseHostPort(v) {
  const m = String(v == null ? '' : v).trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3}):(\d{1,5})$/);
  if (!m) return null;
  const octets = m.slice(1, 5).map(Number);
  const port = Number(m[5]);
  if (octets.some((o) => o > 255) || port < 1 || port > 65535) return null;
  if (m.slice(1, 5).some((o) => o.length > 1 && o.startsWith('0'))) return null; // 010 = octal confusion
  const ip = octets.join('.');
  return { ip, port, target: `${ip}:${port}` };
}

// Pairing code phone par 6 digit ka hota hai.
function isValidPairingCode(v) { return /^\d{6}$/.test(String(v == null ? '' : v).trim()); }

function configPath(rootDir) { return path.join(rootDir, '.droid-scanner-local.json'); }
// Rename se pehle (Phone Inspector zamana) ye file is naam se banti thi.
// Sirf PADHNE ke liye fallback hai, taaki yaad kiya hua Wi-Fi phone na khoye;
// naya save hamesha nayi file me hota hai.
function oldConfigPath(rootDir) { return path.join(rootDir, '.phone-inspector-local.json'); }

function loadLocalConfig(rootDir) {
  for (const file of [configPath(rootDir), oldConfigPath(rootDir)]) {
    try {
      const c = JSON.parse(fs.readFileSync(file, 'utf8'));
      // File kharab/edited ho to bharosa mat karo — target dubara validate.
      if (c && c.lastWifi && parseHostPort(c.lastWifi.target)) return { lastWifi: { target: parseHostPort(c.lastWifi.target).target, savedAt: String(c.lastWifi.savedAt || '') } };
    } catch { /* pehli baar hai, ya file nahi hai — agli try karo */ }
  }
  return {};
}

function saveLastWifi(rootDir, target) {
  const t = parseHostPort(target);
  if (!t) return false;
  try {
    fs.writeFileSync(configPath(rootDir), JSON.stringify({
      note: 'Sirf is PC par. Last Wi-Fi phone ka local IP:port, quick reconnect ke liye. Koi code/password/cloud nahi. Delete kar do to bhool jayega.',
      lastWifi: { target: t.target, savedAt: new Date().toISOString() },
    }, null, 2) + '\n');
    return true;
  } catch { return false; }
}

// adb connect "connected to X" / "already connected to X" par hi success hai;
// exit code aksar fail par bhi 0 hota hai, isliye output padhna padta hai.
function connectSucceeded(output) {
  return /^(already )?connected to /im.test(String(output || '')) && !/failed|cannot|unable|refused/i.test(String(output || ''));
}
function pairSucceeded(output) {
  return /successfully paired/i.test(String(output || ''));
}

async function wifiPair(adb, target, code) {
  const t = parseHostPort(target);
  if (!t) throw new Error('IP:port sahi nahi hai (aise chahiye: 192.168.1.5:37123)');
  if (!isValidPairingCode(code)) throw new Error('Pairing code 6 digit ka hota hai');
  const r = await adb.run(['pair', t.target, String(code).trim()],
    { connection: true, timeoutMs: 30000, auditRedact: [2], auditMask: [1] });
  return { ok: pairSucceeded(r.output), output: (r.output || r.stderr || '').trim(), target: t.target };
}

async function wifiConnect(adb, target) {
  const t = parseHostPort(target);
  if (!t) throw new Error('IP:port sahi nahi hai (aise chahiye: 192.168.1.5:42345)');
  const r = await adb.run(['connect', t.target], { connection: true, timeoutMs: 30000, auditMask: [1] });
  return { ok: connectSucceeded(r.output), output: (r.output || r.stderr || '').trim(), target: t.target };
}

async function wifiDisconnect(adb, target) {
  const t = parseHostPort(target);
  if (!t) return { ok: false, output: '' };
  const r = await adb.run(['disconnect', t.target], { connection: true, timeoutMs: 15000, auditMask: [1] });
  return { ok: true, output: (r.output || '').trim() };
}

// Purana Android (<11): USB se ek baar `adb tcpip`, phir cable hata sakte ho.
// Ye phone ka adb listening mode badalta hai — CLI is se pehle warn+confirm
// karta hai, aur wifiOff() use USB mode par wapas le aata hai.
async function wifiEnableTcpip(adb, serial, port = 5555) {
  if (!isValidSerial(serial)) throw new Error('Invalid serial refused');
  if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error('Port 1024-65535 me hona chahiye');
  const r = await adb.run(['-s', serial, 'tcpip', String(port)], { connection: true, timeoutMs: 20000 });
  return { ok: /restarting in tcp mode/i.test(r.output || '') || r.ok, output: (r.output || r.stderr || '').trim(), port };
}

async function wifiOff(adb, serial) {
  if (!isValidSerial(serial)) throw new Error('Invalid serial refused');
  const r = await adb.run(['-s', serial, 'usb'], { connection: true, timeoutMs: 20000 });
  return { ok: /restarting in usb mode/i.test(r.output || '') || r.ok, output: (r.output || r.stderr || '').trim() };
}

// Phone ka apna Wi-Fi IP (read-only shell, fixed commands). wlan0 aam hai,
// kuch OEM par naam alag hota hai isliye fallback bhi.
async function phoneWifiIp(adb, serial) {
  for (const cmd of ['ip -f inet addr show wlan0', 'ip addr show wlan0', 'ifconfig wlan0']) {
    const r = await adb.shell(serial, cmd, { timeoutMs: 10000 });
    if (!r.ok || !r.output) continue;
    const m = r.output.match(/\binet (?:addr:)?(\d{1,3}(?:\.\d{1,3}){3})\b/);
    if (m && parseHostPort(m[1] + ':5555') && !m[1].startsWith('127.')) return m[1];
  }
  return null;
}

module.exports = {
  parseHostPort, isValidPairingCode, loadLocalConfig, saveLastWifi, configPath, oldConfigPath,
  connectSucceeded, pairSucceeded, wifiPair, wifiConnect, wifiDisconnect,
  wifiEnableTcpip, wifiOff, phoneWifiIp,
};
