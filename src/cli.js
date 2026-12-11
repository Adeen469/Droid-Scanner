#!/usr/bin/env node
'use strict';
// Droid Scanner — Android phone ka read-only deep inspection USB ya Wi-Fi se.
// No website, no Docker, no npm dependencies, no admin rights, 100% offline scan.

const fs = require('node:fs');
const path = require('node:path');
const readline = require('node:readline');
const { Adb, findAdb } = require('./adb');
const { Scanner } = require('./scan');
const { saveReports } = require('./report');
const { setupAdb, URLS } = require('./setup-adb');
const { isValidSerial, maskIdentifier, humanBytes } = require('./util');
const { Progress } = require('./progress');
const { createGuide } = require('./guide');
const { parseHostPort, loadLocalConfig, saveLastWifi, wifiPair, wifiConnect,
  wifiDisconnect, wifiEnableTcpip, wifiOff, phoneWifiIp } = require('./wifi');

const ROOT = path.join(__dirname, '..');
const VERSION = require('../package.json').version;

const HELP = `
DROID SCANNER v${VERSION} — Android phone inspection USB ya Wi-Fi se (read-only, offline)

  droid-scanner                     Interactive: pehle poochhega wired ya wireless,
                                    step-by-step guide karega, connection bante hi
                                    deep scan KHUD chalu kar dega (--menu = pehle menu)
  droid-scanner --wired|--wireless  Wahi, lekin pehla sawaal skip
  droid-scanner devices             Connected devices dikhao   (--watch = lagataar dekho)
  droid-scanner doctor              PC par sab theek hai? (Node, ADB, device)
  droid-scanner setup-adb           Official Google ADB download karo (sirf tumhare "yes" par)
  droid-scanner scan                DEEP SCAN sab kuch: hardware, apps/malware, security,
                                    files, duplicates, background activity, battery, network
  droid-scanner scan --quick        Jaldi wala scan (kam files, kam apps detail)
  droid-scanner hardware            Sirf hardware (CPU/RAM/storage/battery/sensors/camera/NFC...)
  droid-scanner apps                Sirf apps + malware heuristics
  droid-scanner security            Sirf system security (lock/proxy/DNS/certificate/VPN/root)
  droid-scanner files               Sirf suspicious files (APK/script/hidden)
  droid-scanner duplicates          Duplicate files 3 category me: exact (content same,
                                    naam chahe alag), similar naam, similar content
                                    (--min-size 1MB, --similar = chunk check zyada files par)
  droid-scanner wifi                BINA CABLE scan: Wi-Fi pair/connect ke steps
  droid-scanner wifi pair <IP:port> Android 11+ wireless debugging se pair karo
  droid-scanner wifi connect <IP:port> / reconnect / enable (purana Android) / off
  droid-scanner activity            Background me kya chal raha hai, kitni der se,
                                    sabse zyada use/CPU/RAM/storage/network
  droid-scanner battery             Battery q consume ho rahi hai — ranked wajah + fix

Options:
  --root                 SIRF pehle-se-rooted phone par: /data/data ka bhi
                         path/size (content kabhi nahi). Tool root nahi karta
  --similar              Similar-content (chunk) check zyada files par
  --max-files <n>        File listing cap badhao (default 60000)
  --quiet                Sirf section lines (per-file live display band, tez)
                         (--progress=summary bhi wahi hai)
  --no-color             Rang band (NO_COLOR env bhi chalta hai)
  --serial <id>          Ek se zyada phone lage hon to ye wala chuno
  --out <folder>         Report kahan bane (default: .\\reports)
  --min-size 500KB|2MB   Duplicates ke liye minimum file size (default 100KB)
  --show-identifiers     Serial/proxy/DNS bina mask ke dikhao (default: masked)
  --adb <path>           Apna adb.exe ka path do
  --help                 Ye help

Terminal par live scan dikhega, green me — jo ho gaya upar, jo ho raha hai neeche:
    scanned: /sdcard/Download/a.txt  [1/8500]  (secured)
    scanned: /sdcard/Download/kyc.apk  [2/8500]  (infected) scam-style APK
    scanned app: com.whatsapp  [4/120]  (secured)
    scanning: /sdcard/DCIM/c.jpg  [3/8500]
  (secured) = is scan me koi risk nahi mila (100% guarantee nahi),
  (suspicious) peela = khud dekho, (infected) laal = turant action.

Security, short me:
  * READ-ONLY: phone par kuch install/delete/change NAHI hota. Har command audit log me.
  * OFFLINE: scan ke time zero internet. Ek baar ADB setup ho gaya (setup-adb, ya
    doosre PC se platform-tools copy kar lo) to uske baad hamesha offline chalega.
    Wi-Fi scan me sirf ghar ke network par phone se baat hoti hai, internet nahi chahiye.
  * BLUETOOTH se scan possible nahi (Android ADB me aisa raasta hi nahi) — Wi-Fi use karo.
  * PERMISSIONS: internal + SD card + USB-OTG + profiles + MediaStore scan hota hai.
    App-private data bina root ke Android kisi ko nahi deta — report me saaf likha aata hai.
  * Photos/messages/contacts/call logs kabhi padhe ya copy nahi hote. Sirf naam/size/hash.
  * IMEI/phone number/Wi-Fi naam collect hi nahi hote. Serial masked rehta hai.
  * Sirf apna ya permission wala phone scan karo. Phone par "Allow" dabana hi consent hai.
`;

const VALUE_OPTS = { '--serial': 'serial', '--out': 'out', '--adb': 'adb', '--min-size': 'minSize', '--max-files': 'maxFiles', '--port': 'port' };
function parseArgs(argv) {
  const opts = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--deep') opts.mode = 'deep';
    else if (a === '--quick') opts.mode = 'quick';
    else if (a === '--show-identifiers') opts.showIdentifiers = true;
    else if (a === '--watch') opts.watch = true;
    else if (a === '--yes' || a === '-y') opts.yes = true;
    else if (a === '--no-wait') opts.noWait = true;
    else if (a === '--help' || a === '-h') opts.help = true;
    else if (a === '--root') opts.root = true;
    else if (a === '--quiet') opts.quiet = true;
    else if (a === '--wired') opts.connectMode = 'wired';
    else if (a === '--wireless') opts.connectMode = 'wireless';
    else if (a === '--menu') opts.menu = true;
    else if (a === '--no-color') opts.noColor = true;
    else if (a.startsWith('--progress=')) {
      const v = a.slice('--progress='.length);
      if (!['full', 'summary'].includes(v)) { console.error('--progress=full ya --progress=summary do'); process.exit(2); }
      opts.quiet = v === 'summary';
    }
    else if (a === '--similar') opts.similar = true;
    else if (VALUE_OPTS[a]) {
      const v = argv[++i];
      if (v == null || v.startsWith('--')) { console.error(a + ' ke baad value chahiye (jaise ' + a + ' <value>)'); process.exit(2); }
      opts[VALUE_OPTS[a]] = v;
    }
    else if (a.startsWith('--')) { console.error('Anjaan option: ' + a + '\n' + HELP); process.exit(2); }
    else opts._.push(a);
  }
  if (opts.minSize) {
    const m = String(opts.minSize).match(/^(\d+(?:\.\d+)?)\s*(KB|MB|GB|B)?$/i);
    if (!m) { console.error('--min-size aise do: 500KB ya 2MB'); process.exit(2); }
    const mult = { B: 1, KB: 1024, MB: 1024 ** 2, GB: 1024 ** 3 }[(m[2] || 'B').toUpperCase()];
    opts.minSizeBytes = Math.round(parseFloat(m[1]) * mult);
  }
  if (opts.maxFiles != null) {
    opts.maxFiles = parseInt(opts.maxFiles, 10);
    if (!Number.isInteger(opts.maxFiles) || opts.maxFiles < 1000 || opts.maxFiles > 500000) {
      console.error('--max-files 1000 se 500000 ke beech ka number do (jaise 120000)'); process.exit(2);
    }
  }
  if (opts.port != null) {
    opts.port = parseInt(opts.port, 10);
    if (!Number.isInteger(opts.port) || opts.port < 1024 || opts.port > 65535) {
      console.error('--port 1024-65535 me hona chahiye'); process.exit(2);
    }
  }
  if (opts.serial && !isValidSerial(opts.serial)) {
    console.error('Ye serial valid nahi lag raha — safety ke liye rok diya. "droid-scanner devices" se sahi serial dekho.');
    process.exit(2);
  }
  return opts;
}

let _rl = null;
const _lineQueue = [], _lineWaiters = [];
let _stdinClosed = false;
function ask(question) {
  if (process.stdin.isTTY) {
    if (!_rl) _rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    return new Promise((res) => _rl.question(question, (a) => res(String(a || '').trim())));
  }
  // Pipe/file se input: saari lines pehle aa jaati hain. Queue na ho to doosra
  // sawaal "readline was closed" par gir jaata hai (asli bug, test ne pakda).
  if (!_rl) {
    _rl = readline.createInterface({ input: process.stdin });
    _rl.on('line', (l) => { const w = _lineWaiters.shift(); if (w) w(l.trim()); else _lineQueue.push(l.trim()); });
    _rl.on('close', () => { _stdinClosed = true; while (_lineWaiters.length) _lineWaiters.shift()(''); });
  }
  process.stdout.write(question);
  if (_lineQueue.length) return Promise.resolve(_lineQueue.shift());
  if (_stdinClosed) return Promise.resolve('');
  return new Promise((res) => _lineWaiters.push(res));
}

function requireAdb(opts) {
  const found = findAdb(opts.adb);
  if (!found) {
    console.log(`
ADB nahi mila is PC par. ADB Google ka official tool hai jisse PC phone se baat karta hai.

Ek command se ho jayega (sirf official Google se, is folder ke andar tools\\ me):

    droid-scanner setup-adb

Internet bilkul nahi hai to doosre PC se "platform-tools" folder pen-drive se
laa kar isi folder ke andar rakh do (tools\\platform-tools\\adb.exe) — tool khud
dhoondh lega. Uske baad sab kuch hamesha offline chalega.
Ya --adb "C:\\platform-tools\\adb.exe" de do.`);
    process.exit(1);
  }
  return found;
}

function showDevices(devices, opts) {
  if (!devices.length) {
    console.log(`
Koi device nahi dikha. Ye check karo:
  1. USB cable DATA wali ho (kuch cable sirf charging wali hoti hain) aur phone unlock ho.
  2. USB debugging ON karo:
     Settings > About phone > "Build number" par 7 baar tap karo
     (Samsung: About phone > Software information > Build number)
     Phir Settings > Developer options > USB debugging ON.
     Purana Android: Settings > Developer options wahi milega, ya About phone me Build number.
  3. Cable nikaal kar dubara lagao. Phone par "Allow USB debugging?" aaye to Allow dabao.
  4. Windows par phone ka USB driver chahiye ho sakta hai (Samsung/Xiaomi/etc ka official driver).`);
    return;
  }
  devices.forEach((d, i) => {
    const state = d.state === 'device' ? 'READY ✅'
      : d.state === 'unauthorized' ? 'PHONE PAR "ALLOW" DABAO ⚠️'
      : d.state === 'offline' ? 'OFFLINE (cable dubara lagao)' : d.state.toUpperCase();
    console.log(`  ${i + 1}. ${d.model || 'Android phone'}  ${d.connection || 'USB'}  serial ${opts.showIdentifiers ? d.serial : maskIdentifier(d.serial)}  [${state}]`);
  });
  if (devices.some((d) => d.state === 'unauthorized'))
    console.log('\n  Phone unlock karo — screen par "Allow USB debugging?" hoga. "Always allow from this computer" tick karke Allow dabao.');
}

async function pickDevice(adb, opts, { wait = false } = {}) {
  for (;;) {
    const { devices, error } = await adb.devices();
    if (error) { console.error('ADB error: ' + error); process.exit(1); }
    let ready = devices.filter((d) => d.state === 'device');
    if (opts.serial) {
      const d = devices.find((x) => x.serial === opts.serial);
      if (!d) { console.error('Wo serial wala device connected nahi hai.'); showDevices(devices, opts); process.exit(1); }
      if (d.state !== 'device') { showDevices([d], opts); process.exit(1); }
      return d;
    }
    if (ready.length === 1) return ready[0];
    if (ready.length > 1) {
      console.log('\nEk se zyada phone lage hain:');
      showDevices(ready, opts);
      if (!process.stdin.isTTY) { console.error('\n--serial <id> de kar batao kaunsa phone.'); process.exit(1); }
      const ans = await ask('Kaunsa number? ');
      const d = ready[parseInt(ans, 10) - 1];
      if (d) return d;
      console.log('Galat number.');
      continue;
    }
    showDevices(devices, opts);
    if (!wait) {
      console.log('\n  Sabse asaan: sirf "droid-scanner" chalao — wired/wireless poochh kar step-by-step guide karega aur connection bante hi scan chalu kar dega.');
      process.exit(1);
    }
    console.log('\n  Device ka intezaar kar raha hu... USB lagao (Ctrl+C = band)\n');
    await new Promise((r) => setTimeout(r, 2500));
  }
}

const WIFI_HELP = `
WIRELESS (bina cable) — Wi-Fi se scan, bilkul USB jaisa (thoda slow)

  droid-scanner wifi pair 192.168.1.5:37123     Android 11+: pehli baar pair karo
  droid-scanner wifi connect 192.168.1.5:42345  Pair ke baad / dubara connect
  droid-scanner wifi reconnect                  Last wala phone yaad hai, usi se jodo
  droid-scanner wifi enable                     Purana Android (<11): USB se ek baar
                                                wireless ON, phir cable hata sakte ho
  droid-scanner wifi off                        Wireless band, phone wapas USB mode par
  droid-scanner wifi status                     Kaun connected hai, USB ya Wi-Fi

Android 11+ steps:
  1. Phone aur PC ek hi Wi-Fi par hon (sirf apne GHAR ka Wi-Fi — cafe/office ka nahi).
  2. Phone: Settings > Developer options > Wireless debugging ON.
  3. "Pair device with pairing code" dabao — IP:port aur 6-digit code dikhega.
  4. PC par:  droid-scanner wifi pair <wo IP:port>    (code poochhega, code kabhi save nahi hota)
  5. Phone ki Wireless debugging wali main screen par doosra IP:port hoga
     ("IP address & Port") — tool poochhega, wo de do. Bas, ab cable nahi chahiye.
  6. Kaam ke baad Wireless debugging OFF kar do.

Purana Android (<11) me wireless debugging hota hi nahi. "wifi enable" USB se
ek baar phone ka ADB network par kholta hai (port 5555) — ye us Wi-Fi par
kisi ko bhi phone ka shell de sakta hai, isliye sirf ghar ke Wi-Fi par, aur
kaam hote hi "droid-scanner wifi off" zaroor chalao. Phone restart se bhi band ho jaata hai.

BLUETOOTH kyun nahi? Android ke ADB me Bluetooth ka raasta hai hi nahi.
Bluetooth sirf file bhejna/headphones ke liye hai — apps, hardware, system,
background activity us se kisi tool ko nahi mil sakti. Isliye jhootha
"Bluetooth scan" nahi banaya; asal non-wired raasta Wi-Fi hai.
`;

async function confirm(question, opts) {
  if (opts.yes) return true;
  const ans = (await ask(question)).toLowerCase();
  return ['yes', 'y', 'haan', 'ha'].includes(ans);
}

async function wifiCommand(adb, opts) {
  const sub = opts._[1];
  const arg = opts._[2];
  if (!sub || sub === 'help') { console.log(WIFI_HELP); return; }

  if (sub === 'status') {
    const { devices } = await adb.devices();
    console.log('\nConnected devices:');
    showDevices(devices, opts);
    const last = loadLocalConfig(ROOT).lastWifi;
    if (last) console.log(`\nLast Wi-Fi phone (sirf is PC par yaad hai): ${opts.showIdentifiers ? last.target : maskIdentifier(last.target)} — "droid-scanner wifi reconnect"`);
    return;
  }

  if (sub === 'pair' || sub === 'connect' || sub === 'reconnect') {
    console.log('Sirf apne ghar ke Wi-Fi par karo. Kaam ke baad phone me Wireless debugging OFF kar dena.\n');
    let connectTarget = null;
    if (sub === 'pair') {
      const target = arg || await ask('Phone par dikha pairing IP:port (jaise 192.168.1.5:37123): ');
      if (!parseHostPort(target)) { console.error('Ye IP:port sahi nahi lag raha — safety ke liye rok diya. Phone ki screen se exact likho, jaise 192.168.1.5:37123'); process.exit(2); }
      const code = await ask('6-digit pairing code (save/log nahi hoga): ');
      const r = await wifiPair(adb, target, code);
      console.log('  ' + (r.output || '(koi jawab nahi)'));
      if (!r.ok) { console.log('\nPair nahi hua. Code jaldi expire hota hai — phone par dubara "Pair device with pairing code" kholo aur naye IP:port + code se try karo. Dono ek hi Wi-Fi par hon.'); return; }
      console.log('\n✅ Pair ho gaya. Ab phone ki Wireless debugging main screen par "IP address & Port" dekho (ye pairing wale se ALAG hota hai).');
      connectTarget = await ask('Wo IP:port likho (khali chhoda to baad me "wifi connect" se): ');
      if (!connectTarget) return;
    } else if (sub === 'connect') {
      connectTarget = arg || await ask('Phone ka IP:port (Wireless debugging screen wala): ');
    } else {
      const last = loadLocalConfig(ROOT).lastWifi;
      if (!last) { console.log('Koi last Wi-Fi phone yaad nahi hai. Pehle "droid-scanner wifi pair ..." ya "wifi connect ..." karo.'); return; }
      connectTarget = last.target;
      console.log('Last phone se jod raha hu (port badal gaya ho to phone ki screen se naya IP:port le kar "wifi connect" karo)...');
    }
    if (!parseHostPort(connectTarget)) { console.error('Ye IP:port sahi nahi lag raha — safety ke liye rok diya.'); process.exit(2); }
    const r = await wifiConnect(adb, connectTarget);
    console.log('  ' + (r.output || '(koi jawab nahi)'));
    if (!r.ok) {
      console.log('\nConnect nahi hua. Check karo: dono ek hi Wi-Fi, Wireless debugging ON, IP:port phone ki ABHI wali screen se (port har baar badalta hai), aur pair pehle hua ho.');
      return;
    }
    saveLastWifi(ROOT, r.target);
    const { devices } = await adb.devices();
    console.log('\n✅ Wi-Fi se connected. Ab cable ke bina scan chalega (USB se thoda slow hoga):');
    showDevices(devices, opts);
    console.log('\n  droid-scanner scan');
    return;
  }

  if (sub === 'enable') {
    const device = await pickDevice(adb, opts, { wait: false });
    if (device.connection === 'Wi-Fi') { console.log('Ye phone pehle se Wi-Fi par hai.'); return; }
    const port = opts.port || 5555;
    console.log(`
⚠️  SAMAJH LO PEHLE: ye phone ka ADB port ${port} network par khol dega.
    Us Wi-Fi par jo bhi hai, wo bina password phone ka shell le sakta hai.
    Sirf apne ghar ke Wi-Fi par karo, aur kaam hote hi chalao:  droid-scanner wifi off
    (Android 11+ hai to ye mat karo — "wifi pair" zyada safe hai.)`);
    if (!(await confirm('Phir bhi wireless ON karu? (yes/no) ', opts))) { console.log('Theek hai, kuch nahi kiya.'); return; }
    const ip = await phoneWifiIp(adb, device.serial);
    const r = await wifiEnableTcpip(adb, device.serial, port);
    console.log('  ' + (r.output || 'tcpip mode'));
    if (!ip) {
      console.log(`\nPhone ka Wi-Fi IP khud nahi mila. Phone me Settings > About phone > Status > IP address dekho, phir:\n  droid-scanner wifi connect <IP>:${port}`);
      return;
    }
    await new Promise((res) => setTimeout(res, 1500));
    const c = await wifiConnect(adb, `${ip}:${port}`);
    console.log('  ' + (c.output || ''));
    if (c.ok) {
      saveLastWifi(ROOT, c.target);
      console.log('\n✅ Wi-Fi se connected. Ab USB cable hata sakte ho.\n  droid-scanner scan\n\nKaam ke baad ZAROOR:  droid-scanner wifi off');
    } else console.log(`\nConnect nahi hua. Thodi der ruk kar try karo:  droid-scanner wifi connect ${ip}:${port}`);
    return;
  }

  if (sub === 'off') {
    const device = await pickDevice(adb, opts, { wait: false });
    const r = await wifiOff(adb, device.serial);
    console.log('  ' + (r.output || 'USB mode'));
    if (device.connection === 'Wi-Fi') await wifiDisconnect(adb, device.serial);
    console.log('\n✅ Phone wapas USB mode par. Phone me Wireless debugging / USB debugging bhi OFF kar do to best.');
    return;
  }

  console.error('Anjaan wifi command: ' + sub + '\n' + WIFI_HELP);
  process.exit(2);
}

async function runScan(adb, device, opts, sections, dupOpts) {
  if (opts.root) {
    console.log(`
⚠️  ROOT MODE: ye sirf tab kaam karega jab phone PEHLE SE rooted ho aur Magisk
    shell ko permission de. Ye tool phone ko root nahi karega, exploit nahi chalayega.
    /data/data se sirf path/size/date aayega — chats, database, tokens ka content
    kabhi nahi, hash tak nahi. Phir bhi report me app-private path honge, report
    kisi ko bhejne se pehle soch lena.`);
    if (!(await confirm('Root mode ke saath scan karu? (yes/no) ', opts))) { console.log('Scan band kar diya. Bina --root ke normal scan chalao.'); return null; }
  }
  console.log(`\nScan shuru: ${device.model || 'Android phone'} (${device.connection || 'USB'}, ${opts.showIdentifiers ? device.serial : maskIdentifier(device.serial)})`);
  console.log('Read-only + offline. Phone par kuch change nahi hoga, koi file PC par copy nahi hogi.');
  console.log('Deep scan me kuch minute lag sakte hain (apps + files + hashing phone par hota hai).\n');
  const progress = new Progress({ quiet: !!opts.quiet, color: opts.noColor ? false : undefined });
  const scanner = new Scanner(adb, device, {
    mode: opts.mode || 'deep', showIdentifiers: opts.showIdentifiers,
    root: !!opts.root, maxFiles: opts.maxFiles,
    progress,
    onProgress: (label) => progress.phase(label),
  });
  scanner._dupOpts = dupOpts || { minSize: opts.minSizeBytes };
  const result = await scanner.run(sections);
  progress.clear();
  const outDir = opts.out ? path.resolve(opts.out) : path.join(ROOT, 'reports');
  const files = saveReports(result, outDir);

  console.log('\n' + '='.repeat(70));
  console.log(`VERDICT: ${result.verdict}   Score: ${result.overallScore}/100`);
  console.log(result.verdictLine);
  console.log('Categories: ' + Object.entries(result.categoryScores).map(([k, v]) => `${k} ${v}`).join(' | '));
  const important = result.findings.filter((f) => ['critical', 'high', 'medium'].includes(f.severity));
  if (important.length) {
    console.log('\nSabse zaroori findings:');
    important.slice(0, 12).forEach((f) => console.log(`  [${f.severity.toUpperCase()}] ${f.title}`));
    if (important.length > 12) console.log(`  … aur ${important.length - 12} report me`);
  }
  const dup = result.sections.duplicates;
  if (dup && dup.groups.length) {
    console.log(`\nDuplicates: ${dup.groups.length} group, ${dup.totalWastedHuman} waste. Sabse bada:`);
    dup.groups.slice(0, 3).forEach((g) => console.log(`  ${g.names[0]} × ${g.count} (${g.sizeHuman} each, waste ${g.wastedHuman})`));
  }
  if (dup) console.log(`Similar naam: ${(dup.similarNames || []).length} group | Similar content: ${((dup.similarContent || {}).pairs || []).length} jodi${(dup.similarContent || {}).skipped ? ' (check skip tha — duplicates --similar)' : ''}`);
  const acc = result.sections.access;
  if (acc) console.log(`Access: ${acc.totalFilesSeen} files dekhi — ` +
    acc.areasScanned.filter((x) => x.files).map((x) => `${x.path} ${x.files}`).join(' | ') +
    `\n        Band: ${acc.rootMode.active ? 'keystore/lock data (root mode ON tha)' : '/data/data app-private (bina root Android kisi ko nahi deta)'} — poora sach report ke Access section me`);
  const fc = (result.sections.files || {}).statusCounts;
  const ac = (result.sections.apps || {}).statusCounts;
  if (fc || ac) {
    console.log('\nStatus summary:');
    if (ac) console.log(`  Apps : ${ac.secured} (secured) | ${ac.suspicious} (suspicious) | ${ac.infected} (infected)`);
    if (fc) console.log(`  Files: ${fc.secured} (secured) | ${fc.suspicious} (suspicious) | ${fc.infected} (infected)`);
    console.log('  (secured) = is scan me risk nahi mila, 100% guarantee nahi. (infected) wale pehle dekho.');
  }
  const act = result.sections.activity;
  if (act && act.batteryCauses.length) {
    console.log('\nBattery drain ki main wajah:');
    act.batteryCauses.slice(0, 3).forEach((c, i) => console.log(`  ${i + 1}. ${c.cause} — ${c.evidence.slice(0, 140)}`));
  }
  if (act && act.topUsage.length) console.log(`\nSabse zyada use: ${act.topUsage[0].package} (${act.topUsage[0].foregroundTime})`);
  console.log('\nReport ban gaya:');
  console.log('  HTML (browser me kholo): ' + files.html);
  console.log('  TXT : ' + files.txt);
  console.log('  JSON: ' + files.json);
  console.log('  Audit log (har read-only command): ' + files.audit);
  console.log('\nKaam ho gaya ho to USB/wireless debugging band kar do: Settings > Developer options.');
  return { result, files };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const cmd = opts._[0];
  process.on('SIGINT', () => { console.log('\nBand kar diya. Phone par kuch change nahi hua tha (read-only tha).'); process.exit(130); });

  if (opts.help || cmd === 'help') { console.log(HELP); return; }

  if (cmd === 'setup-adb') {
    console.log('ADB setup — ye is program ka EKLAUTA network step hai, aur sirf tumhare kehne par.');
    console.log('Official Google platform-tools aayega: ' + (URLS[process.platform] || '(is OS ke liye nahi)'));
    console.log('Isi folder ke tools\\ me rahega. Admin rights nahi chahiye, system me kuch install nahi hoga.');
    if (!opts.yes) {
      const ans = (await ask('Download karu? (yes/no) ')).toLowerCase();
      if (!['yes', 'y', 'haan', 'ha'].includes(ans)) { console.log('Theek hai, kuch download nahi kiya.'); return; }
    }
    const adbPath = await setupAdb(ROOT);
    const adb = new Adb(adbPath, opts);
    console.log('ADB ready: ' + ((await adb.version()) || adbPath));
    console.log('\nAb phone USB se lagao aur chalao:  droid-scanner');
    return;
  }

  if (cmd === 'doctor') {
    console.log('Droid Scanner v' + VERSION);
    console.log('  Node   : ' + process.version + (parseInt(process.versions.node, 10) >= 18 ? ' (ok)' : ' — 18+ chahiye'));
    console.log('  OS     : ' + process.platform + ' ' + process.arch);
    console.log('  Folder : ' + ROOT);
    console.log('  Deps   : zero npm dependencies (sirf Node standard library)');
    const found = findAdb(opts.adb);
    if (!found) {
      console.log('  ADB    : NAHI MILA — chalao: droid-scanner setup-adb');
      console.log('  Offline ready: NAHI — ek baar ADB chahiye. Internet se setup-adb, ya doosre PC se');
      console.log('           platform-tools folder laa kar tools\\ ke andar rakh do. Uske baad hamesha offline.');
      return;
    }
    const adb = new Adb(found.path, opts);
    console.log('  ADB    : ' + found.path + ' (' + found.source + ')');
    console.log('           ' + ((await adb.version()) || 'version nahi aaya — adb kharab ho sakta hai'));
    console.log('  Offline ready: HAAN ✅ — scan me internet bilkul nahi chahiye (Wi-Fi scan me bhi sirf ghar ka network)');
    const last = loadLocalConfig(ROOT).lastWifi;
    if (last) console.log('  Last Wi-Fi phone: ' + (opts.showIdentifiers ? last.target : maskIdentifier(last.target)) + '  (droid-scanner wifi reconnect)');
    const { devices } = await adb.devices();
    console.log('  Devices: ' + devices.length);
    showDevices(devices, opts);
    return;
  }

  const found = requireAdb(opts);
  const adb = new Adb(found.path, opts);

  if (cmd === 'devices') {
    do {
      const { devices, error } = await adb.devices();
      if (error) { console.error('ADB error: ' + error); process.exit(1); }
      console.log('\nConnected devices (' + new Date().toLocaleTimeString() + '):');
      showDevices(devices, opts);
      if (!opts.watch) break;
      await new Promise((r) => setTimeout(r, 2500));
    } while (true);
    return;
  }

  if (cmd === 'wifi') { await wifiCommand(adb, opts); return; }

  const SECTION_MAP = {
    hardware: ['hardware'], apps: ['apps'], security: ['apps', 'security'],
    files: ['files'], duplicates: ['duplicates'],
    activity: ['hardware', 'apps', 'activity'], battery: ['hardware', 'apps', 'activity'],
  };

  if (cmd === 'scan' || SECTION_MAP[cmd]) {
    const device = await pickDevice(adb, opts, { wait: false });
    const dupOpts = { minSize: opts.minSizeBytes, full: cmd === 'duplicates',
      similar: cmd === 'duplicates' ? !!opts.similar : (opts.similar ? true : undefined),
      similarFull: !!opts.similar };
    await runScan(adb, device, opts, cmd === 'scan' ? undefined : SECTION_MAP[cmd], dupOpts);
    return;
  }

  if (cmd) { console.error('Anjaan command: ' + cmd + '\n' + HELP); process.exit(2); }

  // Interactive: pehle wired/wireless, phir guide, connection bante hi scan.
  console.log(HELP.split('\n').slice(0, 3).join('\n'));
  const guide = createGuide({
    adb, ask, opts, rootDir: ROOT,
    eof: () => _stdinClosed && !_lineQueue.length,
  });
  const device = opts.serial ? await pickDevice(adb, opts, { wait: false })
    : await guide.connectInteractive(opts.connectMode);
  if (!device) { console.log('Band kar diya. Phone par kuch change nahi hua.'); return; }
  console.log(`\n✅ Connected: ${device.model || 'Android phone'} (${device.connection || 'USB'}, serial ${opts.showIdentifiers ? device.serial : maskIdentifier(device.serial)})`);
  if (!opts.menu) {
    console.log('Deep scan chalu kar raha hu — sab kuch: hardware, apps, security, files,');
    console.log('duplicates, background, battery. Rokna ho to Ctrl+C. Scan ke baad menu milega,');
    console.log('aur sirf ek cheez chahiye ho to seedha command hai (droid-scanner duplicates wagera).');
    await runScan(adb, device, { ...opts, mode: 'deep' }, undefined, { minSize: opts.minSizeBytes });
  }
  for (;;) {
    console.log(`
  Ab kya karu?
  1. Deep scan dobara (sab kuch)   5. Duplicate files (3 category)
  2. Quick scan                    6. Background activity + usage
  3. Hardware check                7. Battery q consume ho rahi hai
  4. Apps + malware + security     8. Suspicious files
  0. Band karo`);
    const ans = await ask('Number chuno: ');
    if (ans === '0' || ans.toLowerCase() === 'q' || (ans === '' && _stdinClosed)) break;
    const plan = {
      1: [undefined, 'deep'], 2: [undefined, 'quick'], 3: [['hardware'], 'deep'],
      4: [['apps', 'security'], 'deep'], 5: [['duplicates'], 'deep'],
      6: [['hardware', 'apps', 'activity'], 'deep'], 7: [['hardware', 'apps', 'activity'], 'deep'],
      8: [['files'], 'deep'],
    }[ans];
    if (!plan) { console.log('0-8 me se number do.'); continue; }
    await runScan(adb, device, { ...opts, mode: plan[1] }, plan[0],
      { minSize: opts.minSizeBytes, full: ans === '5', similar: ans === '5' ? true : undefined, similarFull: ans === '5' });
  }
  console.log('Bye. USB/wireless debugging band karna mat bhoolna: Settings > Developer options.');
}

main().finally(() => { if (_rl) _rl.close(); }).catch((err) => {
  // User ko seedhi bhasha, stack trace nahi. Technical detail local log me,
  // taaki bug report karna ho to bheja ja sake (usme phone ka data nahi hota).
  let logNote = '';
  try {
    const logPath = path.join(ROOT, 'droid-scanner-error.log');
    fs.appendFileSync(logPath, `\n[${new Date().toISOString()}] v${VERSION} ${process.platform} node ${process.version}\n${(err && err.stack) || err}\n`);
    logNote = '\nTechnical detail is local file me likh di hai (phone ka data nahi hai isme): ' + logPath;
  } catch { /* log na bane to bhi user ko message to mile */ }
  console.error('\nKuch gadbad ho gayi: ' + String((err && err.message) || err).split('\n')[0]);
  console.error('Ghabrao mat — phone par kuch change nahi hua, tool read-only hai, koi data nahi gaya.');
  console.error('Ab ye try karo: 1) droid-scanner doctor   2) cable/Wi-Fi dubara jodo, phone unlock rakho   3) wahi command dubara chalao.' + logNote);
  process.exit(1);
});
