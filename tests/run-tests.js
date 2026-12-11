#!/usr/bin/env node
'use strict';
// Full test suite against a mock ADB. No real phone, no network.
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { Adb, assertReadOnlyShell, assertRootReadOnly } = require('../src/adb');
const { parseHostPort, isValidPairingCode, connectSucceeded, loadLocalConfig, saveLastWifi, configPath, oldConfigPath } = require('../src/wifi');
const { normalizeStem, editDistance, chunkOffsets, chunkSimilarity } = require('../src/duplicates');
const { classifyApp, classifyFile } = require('../src/status');
const { Progress } = require('../src/progress');
const { createGuide } = require('../src/guide');
const { Scanner, parseAndroidElapsed, formatDuration } = require('../src/scan');
const { renderHtml, renderText } = require('../src/report');
const { extractZip } = require('../src/setup-adb');
const { isValidSerial, isValidPackage, isSafeDevicePath, canonicalDevicePath, connectionType, escapeHtml, maskIdentifier, parseDevices, parsePackageList } = require('../src/util');

const MOCK = path.join(__dirname, 'mock-adb.js');
fs.chmodSync(MOCK, 0o755);
let passed = 0, failed = 0;
async function test(name, fn) {
  try { await fn(); passed++; console.log('  ok  ' + name); }
  catch (e) { failed++; console.log('FAIL  ' + name + '\n      ' + (e.message || e)); }
}
function scannerFor(scenario, opts = {}) {
  process.env.MOCK_ADB_SCENARIO = scenario;
  delete process.env.MOCK_ADB_NOHASH; delete process.env.MOCK_ADB_V2;
  delete process.env.MOCK_ADB_ROOT; delete process.env.MOCK_ADB_MANY;
  const adb = new Adb(MOCK, opts);
  const device = { serial: scenario === 'old' ? '0123456789ABCDEF' : 'R5CX123ABC99', model: 'Mock', state: 'device' };
  return { adb, scanner: new Scanner(adb, device, { mode: 'deep', ...opts }) };
}
function cli(args, env = {}, input) {
  try {
    const stdout = execFileSync(process.execPath, [path.join(__dirname, '..', 'src', 'cli.js'), ...args],
      { encoding: 'utf8', env: { ...process.env, ...env }, timeout: 120000, input });
    return { code: 0, stdout };
  } catch (e) { return { code: e.status, stdout: (e.stdout || '') + (e.stderr || '') }; }
}
// Tiny ZIP writer (store only) for zip-slip test
function makeZip(entries) {
  const locals = [], centrals = []; let offset = 0;
  for (const [name, content] of entries) {
    const n = Buffer.from(name), d = Buffer.from(content);
    const l = Buffer.alloc(30); l.writeUInt32LE(0x04034b50, 0); l.writeUInt16LE(20, 4);
    l.writeUInt32LE(d.length, 18); l.writeUInt32LE(d.length, 22); l.writeUInt16LE(n.length, 26);
    locals.push(l, n, d);
    const c = Buffer.alloc(46); c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 6);
    c.writeUInt32LE(d.length, 20); c.writeUInt32LE(d.length, 24); c.writeUInt16LE(n.length, 28);
    c.writeUInt32LE(offset, 42); centrals.push(c, n);
    offset += 30 + n.length + d.length;
  }
  const central = Buffer.concat(centrals);
  const e = Buffer.alloc(22); e.writeUInt32LE(0x06054b50, 0);
  e.writeUInt16LE(entries.length, 8); e.writeUInt16LE(entries.length, 10);
  e.writeUInt32LE(central.length, 12); e.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, central, e]);
}

(async () => {
  console.log('Unit + security guards');
  await test('serial allowlist accepts real serials, rejects injection', () => {
    assert(isValidSerial('R5CX123ABC99')); assert(isValidSerial('192.168.1.5:5555'));
    for (const bad of ['x; rm -rf /', '$(whoami)', '-s', 'a b', 'a|b', 'a`b`', '../etc', 'a\nb', '']) assert(!isValidSerial(bad), bad);
  });
  await test('package + device path allowlists', () => {
    assert(isValidPackage('com.whatsapp')); assert(!isValidPackage('com.x;reboot')); assert(!isValidPackage('single'));
    assert(isSafeDevicePath('/sdcard/Download/VID 2026 (1).mp4'));
    for (const bad of ["/sdcard/x'; rm -rf / #", '/sdcard/$(id).apk', '/sdcard/a|b', '/etc/passwd', '/sdcard/../data/x']) assert(!isSafeDevicePath(bad), bad);
  });
  await test('read-only guard refuses mutating device commands', () => {
    for (const bad of ['rm /sdcard/x', 'pm install /sdcard/x.apk', 'pm uninstall com.x', 'settings put global x 1',
      'reboot', 'chmod 777 /data', 'cat /proc/x > /sdcard/y', 'am force-stop com.x', 'dd if=/dev/zero of=/data/x'])
      assert.throws(() => assertReadOnlyShell(bad), /read-only/, bad);
    assert(assertReadOnlyShell('find /sdcard -type f 2>/dev/null | head -n 10'));
    assert(assertReadOnlyShell('dumpsys package com.whatsapp'));
  });
  await test('adb verb allowlist refuses install/push/pull/reboot', async () => {
    const adb = new Adb(MOCK, {});
    for (const verb of ['install', 'uninstall', 'push', 'pull', 'reboot', 'root', 'remount'])
      await assert.rejects(() => adb.run([verb, 'x']), /allowlist/);
  });
  await test('HTML escaping + masking + parsers', () => {
    assert.strictEqual(escapeHtml('<script>alert("x")</script>'), '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;');
    assert.strictEqual(maskIdentifier('R5CX123ABC99'), 'R5***99');
    assert.strictEqual(parseDevices('List of devices attached\nABC123\tdevice model:Pixel_8 product:x\nBAD;SERIAL\tdevice\n').length, 1);
    const p = parsePackageList('package:/data/app/a/base.apk=com.x.y  installer=null\npackage:com.old.app');
    assert.strictEqual(p[0].name, 'com.x.y'); assert.strictEqual(p[0].installer, null); assert.strictEqual(p[1].name, 'com.old.app');
  });
  await test('duration parsing (Android elapsed)', () => {
    assert.strictEqual(parseAndroidElapsed('-2h15m0s0ms'), 8100000);
    assert.strictEqual(formatDuration(8100000), '2 ghante 15 min');
    assert.strictEqual(parseAndroidElapsed('garbage'), null);
  });
  await test('zip extraction works and zip-slip is refused', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ds-zip-'));
    extractZip(makeZip([['platform-tools/adb', 'fake-adb']]), dir);
    assert.strictEqual(fs.readFileSync(path.join(dir, 'platform-tools', 'adb'), 'utf8'), 'fake-adb');
    assert.throws(() => extractZip(makeZip([['../evil.txt', 'x']]), dir), /Unsafe|Zip-slip/);
    assert.throws(() => extractZip(makeZip([['/abs.txt', 'x']]), dir), /Unsafe|Zip-slip/);
  });
  await test('zero npm dependencies', () => {
    const pkg = require('../package.json');
    assert(!pkg.dependencies && !pkg.devDependencies);
    for (const f of fs.readdirSync(path.join(__dirname, '..', 'src'))) {
      const src = fs.readFileSync(path.join(__dirname, '..', 'src', f), 'utf8');
      for (const m of src.matchAll(/require\('([^']+)'\)/g))
        assert(m[1].startsWith('node:') || m[1].startsWith('.'), f + ' requires ' + m[1]);
      assert(!/shell:\s*true/.test(src), f + ' must never use shell:true');
    }
  });

  console.log('\nModern malicious phone (deep scan)');
  const log = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ds-')), 'adb.log');
  process.env.MOCK_ADB_LOG = log;
  const { scanner } = scannerFor('malicious');
  const r = await scanner.run();
  delete process.env.MOCK_ADB_LOG;

  await test('identity: unlocked bootloader + ADB-over-WiFi caught', () => {
    assert.strictEqual(r.sections.identity.androidVersion, '14');
    assert(r.findings.some((f) => /Bootloader unlocked/.test(f.title)));
    assert(r.findings.some((f) => f.severity === 'critical' && /ADB over Wi-Fi/.test(f.title)));
    assert(r.findings.some((f) => /SELinux: Enforcing/.test(f.title)));
  });
  await test('hardware: CPU/RAM/storage/battery/sensors/cameras/features', () => {
    const h = r.sections.hardware;
    assert.strictEqual(h.cpu.cores, 8); assert(h.ram.totalBytes > 10 * 1024 ** 3);
    assert.strictEqual(h.battery.levelPercent, 64); assert.strictEqual(h.battery.cycleCount, 412);
    assert(h.sensors.present.includes('gyroscope')); assert.strictEqual(h.cameras.count, 4);
    assert.strictEqual(h.features.nfc, true); assert.strictEqual(h.features.fingerprint, true);
    assert.strictEqual(h.display.refreshHz, 120);
    assert(r.findings.some((f) => f.severity === 'untested' && /Physical hardware/.test(f.title)), 'physical tests must be honest Untested');
  });
  await test('malware: KYC trojan combo is critical, Magisk flagged, WhatsApp clean', () => {
    const apps = r.sections.apps.thirdParty;
    const bad = apps.find((a) => a.name === 'com.sbi.kyc.update');
    assert(bad.riskScore >= 75, 'risk ' + bad.riskScore);
    assert(bad.riskReasons.some((x) => /DANGER COMBO/.test(x)));
    assert(bad.isAccessibility && bad.isDeviceAdmin && bad.isNotificationListener && bad.overlayGranted);
    assert(apps.find((a) => a.name === 'com.topjohnwu.magisk').riskScore >= 35);
    assert(apps.find((a) => a.name === 'com.whatsapp').riskScore < 25);
    assert.strictEqual(r.verdict, 'HIGH RISK');
  });
  await test('files: scam APK + double extension + on-device hash', () => {
    assert(r.findings.some((f) => f.severity === 'critical' && /double-extension/i.test(f.title)));
    assert(r.findings.some((f) => /scam-style/.test(f.title)));
    assert(r.sections.files.suspicious.some((x) => x.path.includes('SBI-KYC') && x.hash && x.hash.length === 64));
  });
  await test('duplicates: hash-confirmed groups, wasted space, same-size-different-content NOT duplicate', () => {
    const d = r.sections.duplicates;
    assert.strictEqual(d.confirmed, true);
    assert.strictEqual(d.groups.length, 2, JSON.stringify(d.groups.map((g) => g.names)));
    const vid = d.groups[0];
    assert.strictEqual(vid.count, 3); assert.strictEqual(vid.sizeBytes, 52428800);
    assert.strictEqual(vid.wastedBytes, 104857600);
    assert(vid.paths.includes('/sdcard/WhatsApp/Media/WhatsApp Video/VID_2026.mp4'));
    assert(!d.groups.some((g) => g.paths.some((p) => p.includes('report-'))), 'different hash must not be a duplicate');
    assert(!d.groups.some((g) => g.paths.some((p) => p.includes('tiny'))), 'tiny files skipped');
    assert.strictEqual(d.totalWastedBytes, 104857600 + 2400000);
  });
  await test('background: services with durations, wakelocks, jobs, foreground app', () => {
    const a = r.sections.activity;
    assert.strictEqual(a.foregroundApp, 'com.instagram.android');
    const wa = a.backgroundServices.find((s) => s.package === 'com.whatsapp');
    assert(/2 din/.test(wa.runningFor), wa.runningFor);
    assert(a.wakelocks.some((w) => w.package === 'com.instagram.android' && /2 ghante/.test(w.heldFor)));
    assert(a.scheduledJobs[0].jobs >= 14);
    assert(a.alwaysOn.accessibility.includes('com.sbi.kyc.update'));
  });
  await test('usage: top screen time / CPU / RAM / storage / network ranked', () => {
    const a = r.sections.activity;
    assert.strictEqual(a.topUsage[0].package, 'com.instagram.android');
    assert(/5 ghante/.test(a.topUsage[0].foregroundTime), a.topUsage[0].foregroundTime);
    assert.strictEqual(a.topCpu[0].process, 'com.instagram.android'); assert.strictEqual(a.topCpu[0].cpuPercent, 32);
    assert.strictEqual(a.topRam[0].process, 'com.instagram.android');
    assert.strictEqual(a.topStorage[0].package, 'com.whatsapp');
    assert.strictEqual(a.topNetwork[0].package, 'com.instagram.android');
  });
  await test('battery: ranked causes with evidence, Instagram first, estimates labelled', () => {
    const a = r.sections.activity;
    assert.strictEqual(a.batterystats.perApp[0].package, 'com.instagram.android');
    assert.strictEqual(a.batterystats.perApp[0].estimatedMah, 820);
    assert.strictEqual(a.batteryCauses[0].cause, 'com.instagram.android');
    assert(/wakelock/.test(a.batteryCauses[0].evidence) && /CPU/.test(a.batteryCauses[0].evidence));
    assert(a.batteryCauses.some((c) => /brightness/i.test(c.cause)));
    assert(a.batteryCauses.every((c) => c.fix && c.evidence));
    assert(/estimate/i.test(renderText(r)));
  });
  await test('network: open 5555 critical, no remote IPs in report', () => {
    assert(r.findings.some((f) => f.severity === 'critical' && /5555/.test(f.title)));
    assert(!/ESTABLISHED.*\d+\.\d+\.\d+\.\d+/.test(renderText(r)));
  });
  await test('privacy: serial masked everywhere, IMEI never collected', () => {
    const all = renderText(r) + renderHtml(r) + JSON.stringify(r);
    assert(!all.includes('R5CX123ABC99'), 'raw serial leaked');
    assert(all.includes('R5***99'));
    assert(!/imei/i.test(JSON.stringify(r.sections.identity)));
  });
  await test('mock received ONLY read-only commands', () => {
    const calls = fs.readFileSync(log, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    assert(calls.length > 40, calls.length + ' calls');
    for (const c of calls) {
      const s = c.join(' ');
      assert(!/\b(install|uninstall|push|pull|reboot|root|remount)\b/.test(c[0] + ' ' + (c[2] || '')), s);
      const shell = c[c.indexOf('shell') + 1] || '';
      if (shell) assertReadOnlyShell(shell); // throws if any mutating verb slipped in
      // Ek hi content command jaayaz hai: MediaStore files ki metadata (path/size).
      const mediaStoreOk = /^content query --uri content:\/\/media\/external\/file --projection _data:_size:date_modified/.test(shell);
      assert(mediaStoreOk || !/content (query|insert|update|delete)|contacts|sms\/|call_log|getprop ro\.serialno|service call iphonesubinfo/i.test(shell), 'personal data command: ' + shell);
    }
  });
  await test('HTML: malicious device strings escaped, no external resources', () => {
    const evil = JSON.parse(JSON.stringify(r));
    evil.device.model = '<script>alert(1)</script>';
    evil.findings[0].title = '"><img src=x onerror=alert(2)>';
    const html = renderHtml(evil);
    assert(!html.includes('<script>alert')); assert(!html.includes('<img src=x'));
    assert(html.includes('&lt;script&gt;'));
    assert(!/https?:\/\//.test(html), 'report must be fully offline');
  });
  await test('report text shows duplicate name/size/path/waste + battery wajah', () => {
    const t = renderText(r);
    for (const s of ['DUPLICATE FILES', 'VID_2026.mp4', '52428800 bytes', 'TOTAL WASTED',
      '/sdcard/Download/VID_2026 (1).mp4', 'BATTERY Q CONSUME HO RAHI HAI', 'com.instagram.android',
      'Background me kya chal raha hai', 'Sabse zyada use hone wale apps']) assert(t.includes(s), 'missing: ' + s);
  });

  console.log('\nFallbacks');
  await test('no hash tool: possible duplicates, honestly unconfirmed', async () => {
    const { scanner: s } = scannerFor('malicious');
    process.env.MOCK_ADB_NOHASH = '1';
    const res = await s.run(['duplicates']);
    delete process.env.MOCK_ADB_NOHASH;
    assert.strictEqual(res.sections.duplicates.confirmed, false);
    assert(/POSSIBLE/.test(res.sections.duplicates.method));
    assert(res.findings.some((f) => f.severity === 'untested' && /Hash-confirmed/.test(f.title)));
  });
  await test('old Android 6: no crash, honest Untested + reasons', async () => {
    const { scanner: s } = scannerFor('old');
    const res = await s.run();
    assert.strictEqual(res.sections.identity.androidVersion, '6.0.1');
    assert(res.findings.some((f) => /Very old Android/.test(f.title)));
    assert(res.findings.some((f) => /Security patch \d+ months old/.test(f.title)));
    const untested = res.findings.filter((f) => f.severity === 'untested');
    assert(untested.length >= 8, untested.length + ' untested');
    assert(untested.every((f) => /Reason: .+/.test(f.evidence)), 'har Untested ke saath reason');
    assert(untested.some((f) => f.category === 'Duplicates'));
    assert(untested.some((f) => f.category === 'Background & battery'));
    assert(res.sections.hardware.cpu.cores === 2);
  });

  console.log('\nCLI end-to-end (mock)');
  await test('--help lists every command', () => {
    const { code, stdout } = cli(['--help']);
    assert.strictEqual(code, 0);
    for (const c of ['devices', 'doctor', 'setup-adb', 'scan', 'hardware', 'apps', 'security', 'files', 'duplicates', 'activity', 'battery'])
      assert(stdout.includes('droid-scanner ' + c), c);
    assert(/^DROID SCANNER v/m.test(stdout), 'banner naya naam');
    assert(!/Phone Inspector|phone-scan/i.test(stdout), 'help me purana naam nahi');
    assert.strictEqual(require('../package.json').name, 'droid-scanner');
  });
  await test('doctor + devices with mock', () => {
    const d = cli(['doctor', '--adb', MOCK], { MOCK_ADB_SCENARIO: 'malicious' });
    assert(/ADB/.test(d.stdout) && /READY/.test(d.stdout), d.stdout);
    assert(!d.stdout.includes('R5CX123ABC99'));
  });
  await test('unauthorized device: Allow dabao guidance', () => {
    const d = cli(['devices', '--adb', MOCK], { MOCK_ADB_SCENARIO: 'unauthorized' });
    assert(/ALLOW/.test(d.stdout), d.stdout);
  });
  await test('no device: USB debugging steps', () => {
    const d = cli(['devices', '--adb', MOCK], { MOCK_ADB_SCENARIO: 'none' });
    assert(/Build number/.test(d.stdout) && /USB debugging/.test(d.stdout));
  });
  await test('serial injection rejected by CLI', () => {
    const d = cli(['scan', '--adb', MOCK, '--serial', 'x; rm -rf /'], { MOCK_ADB_SCENARIO: 'malicious' });
    assert.strictEqual(d.code, 2);
  });
  await test('full CLI deep scan writes HTML/TXT/JSON/audit', () => {
    const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ds-out-'));
    const d = cli(['scan', '--adb', MOCK, '--out', outDir], { MOCK_ADB_SCENARIO: 'malicious' });
    assert.strictEqual(d.code, 0, d.stdout.slice(-800));
    assert(/VERDICT: HIGH RISK/.test(d.stdout));
    assert(/Duplicates:/.test(d.stdout) && /Battery drain ki main wajah/.test(d.stdout));
    const files = fs.readdirSync(outDir);
    assert.strictEqual(files.length, 4, files.join(','));
    const audit = fs.readFileSync(path.join(outDir, files.find((f) => f.endsWith('-audit.txt'))), 'utf8');
    assert(/read-only/.test(audit) && !audit.includes('R5CX123ABC99'));
    assert(files.every((f) => f.startsWith('droid-scanner-report-')), 'report file naam naya: ' + files.join(','));
    const txt = fs.readFileSync(path.join(outDir, files.find((f) => f.endsWith('.txt') && !f.endsWith('-audit.txt'))), 'utf8');
    const html = fs.readFileSync(path.join(outDir, files.find((f) => f.endsWith('.html'))), 'utf8');
    assert(/DROID SCANNER v/.test(txt) && /<title>Droid Scanner/.test(html), 'report titles naye naam ke');
    assert(!/Phone Inspector/i.test(txt + html), 'report me purana naam nahi');
    const json = JSON.parse(fs.readFileSync(path.join(outDir, files.find((f) => f.endsWith('.json'))), 'utf8'));
    assert.strictEqual(json.tool, 'Droid Scanner');
  });
  await test('duplicates + battery commands standalone', () => {
    const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ds-out2-'));
    const d = cli(['duplicates', '--adb', MOCK, '--out', outDir, '--min-size', '1MB'], { MOCK_ADB_SCENARIO: 'malicious' });
    assert.strictEqual(d.code, 0, d.stdout.slice(-500));
    const b = cli(['battery', '--adb', MOCK, '--out', outDir], { MOCK_ADB_SCENARIO: 'malicious' });
    assert.strictEqual(b.code, 0, b.stdout.slice(-500));
    assert(/Battery drain/.test(b.stdout));
  });


  console.log('\nV2 units: storage paths, guards, wifi, duplicates, status, progress');
  await test('safe paths: Hindi/emoji/brackets/SD card haan, quotes/injection/private nahi', () => {
    for (const p of ['/sdcard/DCIM/शादी-वीडियो.mp4', '/sdcard/Download/📸 photo.jpg', '/sdcard/Movies/movie [1080p].mkv',
      '/storage/1234-ABCD/Backup/x.mp4', '/storage/emulated/10/Download/a.pdf', '/data/local/tmp/a.apk'])
      assert(isSafeDevicePath(p), p);
    for (const p of ["/sdcard/Download/it's.mp4", '/sdcard/a;rm.mp4', '/sdcard/$(id).mp4', '/sdcard/a|b.mp4',
      '/data/data/com.whatsapp/databases/msgstore.db', '/etc/passwd', '/storage/../data/x'])
      assert(!isSafeDevicePath(p), p);
    assert.strictEqual(canonicalDevicePath('/storage/emulated/0/DCIM/a.jpg'), '/sdcard/DCIM/a.jpg');
    assert.strictEqual(canonicalDevicePath('/storage/self/primary/x'), '/sdcard/x');
    assert.strictEqual(canonicalDevicePath('/storage/emulated/10/x'), '/storage/emulated/10/x');
    assert.strictEqual(connectionType('192.168.1.5:42345'), 'Wi-Fi');
    assert.strictEqual(connectionType('adb-R5CX-abc._adb-tls-connect._tcp'), 'Wi-Fi');
    assert.strictEqual(connectionType('R5CX123ABC99'), 'USB');
  });
  await test('guard: "install/rm" naam wali file theek, dd/su/content-delete hamesha band', () => {
    assert(assertReadOnlyShell("sha256sum '/sdcard/how to install app.mp4' '/sdcard/my rm file.mp4' 2>/dev/null"));
    assert(assertReadOnlyShell("tail -c +1 '/sdcard/a.mp4' 2>/dev/null | head -c 65536 | sha256sum"));
    assert(assertReadOnlyShell('content query --uri content://media/external/file --projection _data:_size 2>/dev/null | head -n 10'));
    for (const bad of ['dd if=/sdcard/a of=/sdcard/b', 'dd if=/sdcard/a bs=65536 count=1', "su -c 'id'", 'su',
      'content delete --uri content://media/external/file', 'content insert --uri x', "rm '/sdcard/x'",
      "sha256sum '/sdcard/x'; rm /sdcard/y", 'find /sdcard -delete', 'pm clear com.whatsapp'])
      assert.throws(() => assertReadOnlyShell(bad), /read-only/, bad);
  });
  await test('root guard: sirf exact read-only listing, database padhna bhi band', () => {
    assert(assertRootReadOnly('id'));
    assert(assertRootReadOnly('find /data/data -type f -exec ls -ln {} + 2>/dev/null | head -n 20000'));
    for (const bad of ['rm /data/data/x', 'cat /data/data/com.whatsapp/databases/msgstore.db', 'dd if=/data/data/x',
      'find /data -type f', 'ls /data/data', 'sqlite3 /data/data/x.db', 'find /data/data -type f -exec rm {} +',
      "find /data/data -type f 2>/dev/null | head -n 10; id"])
      assert.throws(() => assertRootReadOnly(bad), /Refusing/, bad);
  });
  await test('connection verbs alag allowlist me: scan path se connect/tcpip nahi', async () => {
    const adb = new Adb(MOCK, {});
    for (const verb of ['connect', 'pair', 'disconnect', 'tcpip', 'usb'])
      await assert.rejects(() => adb.run([verb, '192.168.1.5:5555']), /read-only allowlist/, verb);
    await assert.rejects(() => adb.run(['install', 'x.apk'], { connection: true }), /connection allowlist/);
    await assert.rejects(() => adb.run(['shell', 'id'], { connection: true }), /connection allowlist/);
  });
  await test('wifi IP:port validation: injection/galat sab reject', () => {
    assert.deepStrictEqual(parseHostPort('192.168.1.5:37123').target, '192.168.1.5:37123');
    for (const bad of ['192.168.1.5', '192.168.1.5:0', '192.168.1.5:99999', '999.1.1.1:5555', '010.0.0.1:5555',
      '192.168.1.5:5555; rm -rf /', '$(whoami):5555', 'phone.local:5555', '192.168.1.5:5555 extra', '', null,
      '192.168.1.5:-1', '1.2.3.4:5555\nreboot'])
      assert.strictEqual(parseHostPort(bad), null, String(bad));
    assert(isValidPairingCode('123456')); assert(!isValidPairingCode('12345')); assert(!isValidPairingCode('12345a'));
    assert(connectSucceeded('connected to 192.168.1.5:5555'));
    assert(!connectSucceeded('failed to connect to 192.168.1.5:5555'));
    assert(!connectSucceeded('cannot connect to x: Connection refused'));
  });
  await test('duplicate helpers: naam normalise (IMG_1001 safe), edit distance, chunks', () => {
    assert.strictEqual(normalizeStem('VID_2026 (1).mp4'), normalizeStem('VID_2026.mp4'));
    assert.strictEqual(normalizeStem('VID_2026 - Copy.mp4'), normalizeStem('VID_2026.mp4'));
    assert.strictEqual(normalizeStem('Copy of Invoice.pdf'), 'invoice');
    assert.strictEqual(normalizeStem('photo_1.jpg'), 'photo');
    assert.notStrictEqual(normalizeStem('IMG_1001.jpg'), normalizeStem('IMG_1002.jpg'));
    assert(/2026/.test(normalizeStem('photo_2026-12-11_10-30-00.jpg')), 'Telegram date nahi katni chahiye');
    assert.strictEqual(editDistance('contract final', 'contract finl', 2), 1);
    assert(editDistance('holiday', 'bilkul alag', 2) > 2);
    assert.deepStrictEqual(chunkOffsets(20000000), chunkOffsets(19000000));
    const a = new Map([[0, 'a'], [1, 'b'], [2, 'c'], [3, 'd']]);
    assert.strictEqual(chunkSimilarity(a, new Map([[0, 'a'], [1, 'b'], [2, 'c'], [3, 'X']])).percent, 75);
    assert.strictEqual(chunkSimilarity(a, new Map([[0, 'a']])), null);
  });
  await test('status thresholds: secured / suspicious / infected imaandaari se', () => {
    assert.strictEqual(classifyApp({ riskScore: 0 }), 'secured');
    assert.strictEqual(classifyApp({ riskScore: 20, sideloaded: true }), 'suspicious');
    assert.strictEqual(classifyApp({ riskScore: 35 }), 'suspicious');
    assert.strictEqual(classifyApp({ riskScore: 70, sideloaded: true }), 'suspicious'); // Magisk-jaisa
    assert.strictEqual(classifyApp({ riskScore: 100 }), 'infected');
    assert.strictEqual(classifyApp({ riskScore: 40, indicator: { severity: 'critical' } }), 'infected');
    assert.strictEqual(classifyFile([], false), 'secured');
    assert.strictEqual(classifyFile(['APK file'], true), 'suspicious');
    assert.strictEqual(classifyFile(['DOUBLE EXTENSION (photo ban kar)'], true), 'infected');
    assert.strictEqual(classifyFile(['scam-style naam (KYC)'], true), 'infected');
  });
  await test('progress: TTY par green + in-place + (status) rang, pipe/NO_COLOR par saaf', () => {
    const fake = () => { const s = { out: '', columns: 80, write(x) { s.out += x; } }; return s; };
    let st = fake();
    const tty = new Progress({ stream: st, isTTY: true, color: true });
    tty.begin('/sdcard/Download/a.txt', { counter: '1/3' });
    assert(st.out.includes('\r\x1b[2K') && st.out.includes('\x1b[1;92m') && st.out.includes('scanning: /sdcard/Download/a.txt  [1/3]'));
    assert(!st.out.includes('(secured)'), 'verdict scanning line par nahi');
    tty.end('(secured)', 'ok');
    tty.begin('/sdcard/Download/kyc.apk', { counter: '2/3' }); tty.end('(infected) scam', 'bad');
    tty.begin('com.whatsapp', { verb: 'scanning app', doneVerb: 'scanned app' }); tty.end('(suspicious)', 'warn');
    assert(st.out.includes('\x1b[32m') && st.out.includes('scanned: /sdcard/Download/a.txt  [1/3]'));
    assert(st.out.includes('\x1b[1;91m(infected)') && st.out.includes('\x1b[33m(suspicious)'));
    assert(st.out.includes('scanned app: com.whatsapp'));
    st = fake();
    const pipe = new Progress({ stream: st, isTTY: false });
    pipe.begin('/sdcard/x.jpg', { counter: '1/1' }); pipe.end('(secured)', 'ok');
    assert.strictEqual(st.out, 'scanned: /sdcard/x.jpg  [1/1]  (secured)\n');
    st = fake();
    process.env.NO_COLOR = '1';
    const nc = new Progress({ stream: st, isTTY: true });
    delete process.env.NO_COLOR;
    nc.begin('/sdcard/x.jpg'); nc.end('(secured)', 'ok');
    assert(!/\x1b\[(32|1;9)/.test(st.out), 'NO_COLOR par rang nahi');
    st = fake();
    const q = new Progress({ stream: st, isTTY: true, quiet: true });
    q.begin('/sdcard/x.jpg'); q.end('(secured)', 'ok'); q.phase('Files');
    assert(!st.out.includes('scanned:') && st.out.includes('Files'));
    // Lamba Unicode path: live line kate, scanned line poori, emoji na toote
    st = fake(); st.columns = 40;
    const narrow = new Progress({ stream: st, isTTY: true, color: false, width: 40 });
    const long = '/sdcard/Download/' + '📸शादी-'.repeat(20) + 'video.mp4';
    narrow.begin(long);
    assert(st.out.includes('…') && !st.out.includes('\uFFFD'));
    narrow.end('(secured)', 'ok');
    assert(st.out.includes('scanned: ' + long));
  });
  await test('offline: scan code me network module hi nahi (sirf setup-adb)', () => {
    const dir = path.join(__dirname, '..', 'src');
    for (const f of fs.readdirSync(dir)) {
      const src = fs.readFileSync(path.join(dir, f), 'utf8');
      if (f !== 'setup-adb.js') {
        assert(!/node:(https?|net|dns|tls|dgram)/.test(src), f + ' network module use kar raha hai');
        assert(!/\bfetch\s*\(/.test(src), f + ' fetch use kar raha hai');
      }
    }
  });

  console.log('\nV2 scan: SD card + profile + MediaStore + 3 duplicate category + status');
  const v2log = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ds-v2-')), 'adb.log');
  process.env.MOCK_ADB_LOG = v2log;
  const { scanner: v2s } = scannerFor('malicious');
  process.env.MOCK_ADB_V2 = '1';
  const v2 = await v2s.run(['apps', 'files', 'duplicates']);
  delete process.env.MOCK_ADB_LOG; delete process.env.MOCK_ADB_V2;

  await test('storage: internal + SD card + profile + tmp + MediaStore, alias dedupe', () => {
    const a = v2.sections.access;
    const paths = a.areasScanned.map((x) => x.path);
    for (const p of ['/sdcard', '/storage/1234-ABCD', '/storage/emulated/10', '/data/local/tmp']) assert(paths.includes(p), p);
    assert.strictEqual(a.areasScanned.find((x) => x.path === '/storage/1234-ABCD').label, 'SD card');
    assert(a.aliasesSkipped.some((x) => x.includes('/storage/emulated/0')));
    assert(a.aliasOverlapRemoved >= 1, 'MediaStore alias wahi file thi');
    assert.strictEqual(a.mediaStore.status, 'scanned'); assert(a.mediaStore.extraFiles >= 1);
    assert(a.importantSubAreas.some((x) => x.path === '/sdcard/Android/data' && x.files >= 1));
    assert(a.areasBlocked.some((x) => /\/data\/data/.test(x.path) && /sandbox/i.test(x.reason)));
    assert(a.areasBlocked.every((x) => x.reason.length > 30));
    assert.strictEqual(a.rootMode.active, false);
    const vid = v2.sections.duplicates.groups.find((g) => g.sizeBytes === 52428800);
    assert.strictEqual(vid.count, 4, 'alias apni hi duplicate nahi bani: ' + vid.paths.join(','));
    const calls = fs.readFileSync(v2log, 'utf8');
    assert(!calls.includes('su -c'), 'root mode default OFF');
    assert(!calls.includes('find /storage/emulated/0'), 'alias root scan hi nahi hua');
  });
  await test('exact duplicates: naam alag (birthday-final) + Hindi naam, SD card tak', () => {
    const d = v2.sections.duplicates;
    const vid = d.groups.find((g) => g.sizeBytes === 52428800);
    assert(vid.differentNames && vid.paths.includes('/storage/1234-ABCD/Backup/birthday-final.mp4'));
    const hindi = d.groups.find((g) => g.paths.some((p) => p.includes('शादी')));
    assert(hindi && hindi.count === 2, JSON.stringify(d.groups.map((g) => g.names)));
    assert(!d.groups.some((g) => g.paths.some((p) => p.includes('install app'))), 'same size, alag content');
    assert(!d.groups.some((g) => g.paths.some((p) => p.includes('khali'))), '0-byte skip');
  });
  await test('similar naam: same/alag label, spelling-galti, IMG_1002 noise nahi', () => {
    const g = v2.sections.duplicates.similarNames;
    const invoice = g.find((x) => x.names.includes('Invoice.pdf'));
    assert(invoice && invoice.contentStatus === 'different-content', JSON.stringify(g.map((x) => [x.names, x.contentStatus])));
    assert(/Bina khole delete MAT/.test(invoice.suggestion));
    const img = g.find((x) => x.names.includes('IMG_1001.jpg'));
    assert(img && img.contentStatus === 'same-content');
    assert(!img.files.some((f) => f.path.includes('IMG_1002')), 'agli photo duplicate group me nahi');
    assert(g.some((x) => x.names.includes('contract-final.pdf') && x.names.includes('contract-finl.pdf')));
    assert(g.every((x) => x.files.every((f) => f.path && f.sizeBytes)));
  });
  await test('similar content: trip 80%, anjaan files nahi, recompress limit saaf', () => {
    const sc = v2.sections.duplicates.similarContent;
    assert.strictEqual(sc.pairs.length, 1, JSON.stringify(sc.pairs));
    assert.strictEqual(sc.pairs[0].similarityPercent, 80);
    assert(sc.pairs[0].a.path.includes('trip') && sc.pairs[0].b.path.includes('trip'));
    assert(/resize\/recompress/.test(sc.note) && /privacy/.test(sc.note));
    const t = renderText(v2);
    for (const s of ['PERMISSIONS / ACCESS', '1. EXACT DUPLICATES', '2. SIMILAR NAAM', '3. SIMILAR CONTENT',
      'birthday-final.mp4', '80% same', '(infected)', '(secured)', '100% guarantee NAHI'])
      assert(t.includes(s), 'report me missing: ' + s);
    assert(renderHtml(v2).includes('Permissions / Access'));
  });
  await test('status asli scan me: trojan infected, WhatsApp secured, counts', () => {
    const apps = v2.sections.apps.thirdParty;
    assert.strictEqual(apps.find((a) => a.name === 'com.sbi.kyc.update').status, 'infected');
    assert.strictEqual(apps.find((a) => a.name === 'com.whatsapp').status, 'secured');
    assert.strictEqual(apps.find((a) => a.name === 'com.topjohnwu.magisk').status, 'suspicious');
    const f = v2.sections.files;
    assert(f.suspicious.find((x) => x.path.includes('family-photo')).status === 'infected');
    assert(f.suspicious.find((x) => x.path.includes('SBI-KYC')).status === 'infected');
    assert(f.suspicious.find((x) => x.path.includes('old-app')).status === 'suspicious');
    assert(f.statusCounts.secured > 10 && f.statusCounts.infected >= 2 && f.statusCounts.suspicious >= 2);
    assert(v2.sections.apps.statusCounts.infected >= 1);
  });
  await test('root mode denied: phone rooted nahi to saaf bolta hai, scan aage', async () => {
    const { scanner: s } = scannerFor('malicious', { root: true });
    const res = await s.run(['files']);
    assert.strictEqual(res.sections.access.rootMode.active, false);
    assert(res.findings.some((x) => x.severity === 'untested' && /Root mode/.test(x.title) && /root nahi karta/.test(x.evidence)));
    assert(res.sections.files.totalFiles > 10, 'normal scan phir bhi hua');
  });
  await test('root mode active: sirf metadata, private hash/duplicates me kabhi nahi', async () => {
    const log = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ds-root-')), 'adb.log');
    process.env.MOCK_ADB_LOG = log;
    const { scanner: s } = scannerFor('malicious', { root: true });
    process.env.MOCK_ADB_V2 = '1'; process.env.MOCK_ADB_ROOT = '1';
    const res = await s.run(['files', 'duplicates']);
    delete process.env.MOCK_ADB_LOG; delete process.env.MOCK_ADB_V2; delete process.env.MOCK_ADB_ROOT;
    assert.strictEqual(res.sections.access.rootMode.active, true);
    assert.strictEqual(res.sections.access.rootMode.files, 4);
    assert(!res.sections.access.areasBlocked.some((x) => /^\/data\/data \(/.test(x.path)));
    assert(!JSON.stringify(res.sections.duplicates).includes('/data/data/'), 'private file duplicates me nahi');
    const calls = fs.readFileSync(log, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    const suCalls = calls.map((c) => c[c.indexOf('shell') + 1] || '').filter((x) => x.startsWith('su -c'));
    assert(suCalls.length >= 2 && suCalls.every((x) => /^su -c '(id|find \/data\/data -type f)/.test(x)), suCalls.join(' | '));
    assert(!calls.some((c) => /sha256sum.*\/data\/data|cat \/data\/data/.test(c.join(' '))), 'private content/hash kabhi nahi');
  });

  console.log('\nHardening: disconnect, garbage, hazaaron files, gayab file, timeout');
  await test('beech scan me disconnect: partial report, crash/hang nahi', async () => {
    const { scanner: s } = scannerFor('disconnect');
    const res = await s.run();
    assert(res.verdict && res.findings.length);
    assert(res.findings.filter((f) => f.severity === 'untested').length >= 5);
    assert(renderText(res).includes('VERDICT') || renderText(res).includes('Verdict'));
    assert(renderHtml(res).includes('<!DOCTYPE html>'));
  });
  await test('garbage/malformed OEM output: crash nahi, report banta hai', async () => {
    const { scanner: s } = scannerFor('garbage');
    const res = await s.run();
    assert.strictEqual(res.sections.identity.model, 'Garbage Phone');
    assert(renderText(res).length > 500 && renderHtml(res).includes('Garbage Phone'));
    JSON.parse(JSON.stringify(res));
  });
  await test('5000 files: tez, similar-naam noise nahi, caps saaf', async () => {
    const { scanner: s } = scannerFor('malicious');
    process.env.MOCK_ADB_MANY = '5000';
    s._dupOpts = { similar: false };
    const t0 = Date.now();
    const res = await s.run(['files', 'duplicates']);
    delete process.env.MOCK_ADB_MANY;
    assert(res.sections.access.totalFilesSeen >= 5000, res.sections.access.totalFilesSeen);
    assert.strictEqual(res.sections.duplicates.similarNames.length, 0, 'IMG_1000..5999 noise group nahi bane');
    assert(Date.now() - t0 < 90000, 'bahut slow: ' + (Date.now() - t0) + 'ms');
    assert.strictEqual(res.sections.files.statusCounts.infected, 0);
  });
  await test('file scan ke beech gayab + adb timeout: dono saaf handle', async () => {
    const { scanner: s, adb } = scannerFor('malicious');
    const { hashes } = await s.hashFiles(['/sdcard/gayab.mp4', '/sdcard/DCIM/Camera/IMG_1001.jpg'], 'sha256sum', 'test');
    assert(!hashes['/sdcard/gayab.mp4'] && hashes['/sdcard/DCIM/Camera/IMG_1001.jpg']);
    const r = await adb.shell('R5CX123ABC99', 'dumpsys hangtest', { timeoutMs: 600 });
    assert.strictEqual(r.ok, false); assert(/timed out/.test(r.reason), r.reason);
  });
  await test('Ctrl+C: saaf band, phone par kuch nahi hua wala message', async () => {
    const { spawn } = require('node:child_process');
    const child = spawn(process.execPath,
      [path.join(__dirname, '..', 'src', 'cli.js'), 'devices', '--watch', '--adb', MOCK],
      { env: { ...process.env, MOCK_ADB_SCENARIO: 'malicious' } });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    await new Promise((res) => setTimeout(res, 1200));
    child.kill('SIGINT');
    const code = await new Promise((res) => child.on('exit', (c) => res(c)));
    assert.strictEqual(code, 130, 'exit ' + code + ' out: ' + out.slice(-200));
    assert(/read-only/.test(out));
  });

  console.log('\nV2 CLI: wifi, live display, doctor, errors');
  const localCfg = path.join(__dirname, '..', '.droid-scanner-local.json');
  const cleanLocal = () => { try { fs.unlinkSync(localCfg); } catch { /* nahi thi */ } };
  await test('help + doctor: wifi/root/similar/quiet, Bluetooth sach, offline ready', () => {
    const h = cli(['--help']);
    for (const s of ['droid-scanner wifi', '--root', '--similar', '--quiet', '--no-color', 'BLUETOOTH', '(infected)', 'scanning:'])
      assert(h.stdout.includes(s), s);
    const d = cli(['doctor', '--adb', MOCK], { MOCK_ADB_SCENARIO: 'malicious' });
    assert(/Offline ready: HAAN/.test(d.stdout), d.stdout);
    const w = cli(['wifi', '--adb', MOCK], { MOCK_ADB_SCENARIO: 'malicious' });
    assert(/BLUETOOTH kyun nahi/.test(w.stdout) && /Wireless debugging/.test(w.stdout) && /wifi off/.test(w.stdout));
  });
  await test('wifi pair + connect: code save/log nahi, last phone yaad', () => {
    cleanLocal();
    const d = cli(['wifi', 'pair', '192.168.1.5:37123', '--adb', MOCK],
      { MOCK_ADB_SCENARIO: 'wifi' }, '123456\n192.168.1.5:42345\n');
    assert.strictEqual(d.code, 0, d.stdout);
    assert(/Pair ho gaya/.test(d.stdout) && /Wi-Fi se connected/.test(d.stdout), d.stdout);
    const cfg = fs.readFileSync(localCfg, 'utf8');
    assert(cfg.includes('192.168.1.5:42345') && !cfg.includes('123456'), 'pairing code config me nahi');
    const r = cli(['wifi', 'reconnect', '--adb', MOCK], { MOCK_ADB_SCENARIO: 'wifi' });
    assert(/Wi-Fi se connected/.test(r.stdout), r.stdout);
    cleanLocal();
  });
  await test('wifi galat/injection IP reject, enable+off (purana Android)', () => {
    cleanLocal();
    const bad = cli(['wifi', 'connect', '192.168.1.5:5555; rm -rf /', '--adb', MOCK], { MOCK_ADB_SCENARIO: 'malicious' });
    assert.strictEqual(bad.code, 2, bad.stdout);
    const en = cli(['wifi', 'enable', '--yes', '--adb', MOCK], { MOCK_ADB_SCENARIO: 'malicious' });
    assert.strictEqual(en.code, 0, en.stdout);
    assert(/SAMAJH LO PEHLE/.test(en.stdout) && /Wi-Fi se connected/.test(en.stdout) && /wifi off/.test(en.stdout), en.stdout);
    const off = cli(['wifi', 'off', '--adb', MOCK], { MOCK_ADB_SCENARIO: 'malicious' });
    assert(/wapas USB mode/.test(off.stdout), off.stdout);
    cleanLocal();
  });
  await test('devices: USB vs Wi-Fi type, do phone par --serial maangta hai', () => {
    const d = cli(['devices', '--adb', MOCK], { MOCK_ADB_SCENARIO: 'wifi' });
    assert(/Wi-Fi/.test(d.stdout) && /USB/.test(d.stdout), d.stdout);
    assert(!d.stdout.includes('192.168.1.5:42345'), 'IP masked default');
    const s = cli(['scan', '--adb', MOCK], { MOCK_ADB_SCENARIO: 'wifi' });
    assert.strictEqual(s.code, 1); assert(/--serial/.test(s.stdout));
  });
  await test('live display CLI: scanned path + (status), apps, summary, pipe me rang nahi', () => {
    const outDir = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ds-live-')), 'gehra', 'reports');
    const d = cli(['scan', '--adb', MOCK, '--out', outDir], { MOCK_ADB_SCENARIO: 'malicious', MOCK_ADB_V2: '1' });
    assert.strictEqual(d.code, 0, d.stdout.slice(-600));
    assert(/scanned: \/sdcard\/DCIM\/Camera\/IMG_1001\.jpg\s+\[\d+\/\d+\]\s+\(secured\)/.test(d.stdout), 'file line');
    assert(/scanned: \/sdcard\/WhatsApp\/Media\/family-photo\.jpg\.apk.*\(infected\)/.test(d.stdout), 'infected line');
    assert(/scanned app: com\.whatsapp\s+\[\d+\/\d+\]\s+\(secured\)/.test(d.stdout), 'app line');
    assert(/scanned app: com\.sbi\.kyc\.update.*\(infected\)/.test(d.stdout));
    assert(/hashed: /.test(d.stdout) && /similar content/.test(d.stdout));
    assert(/Status summary:/.test(d.stdout) && /\(infected\)/.test(d.stdout));
    assert(!/\x1b\[/.test(d.stdout), 'pipe me ANSI nahi');
    assert.strictEqual(fs.readdirSync(outDir).length, 4, 'nested report dir khud bana');
    const q = cli(['files', '--quiet', '--adb', MOCK, '--out', outDir], { MOCK_ADB_SCENARIO: 'malicious' });
    assert.strictEqual(q.code, 0, q.stdout.slice(-400));
    assert(!/^scanned: \//m.test(q.stdout), 'quiet me per-file lines nahi');
  });
  await test('duplicates --similar + root CLI (--yes), friendly error bina stack', () => {
    const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ds-v2cli-'));
    const d = cli(['duplicates', '--similar', '--adb', MOCK, '--out', outDir], { MOCK_ADB_SCENARIO: 'malicious', MOCK_ADB_V2: '1' });
    assert.strictEqual(d.code, 0, d.stdout.slice(-500));
    assert(/Similar content: 1 jodi/.test(d.stdout), d.stdout.slice(-800));
    const r = cli(['files', '--root', '--yes', '--adb', MOCK, '--out', outDir], { MOCK_ADB_SCENARIO: 'malicious' });
    assert.strictEqual(r.code, 0, r.stdout.slice(-500));
    assert(/ROOT MODE/.test(r.stdout));
    // Anjaan error: output folder ek file ke neeche
    const blocker = path.join(outDir, 'file-hai');
    fs.writeFileSync(blocker, 'x');
    const e = cli(['hardware', '--quiet', '--adb', MOCK, '--out', path.join(blocker, 'reports')], { MOCK_ADB_SCENARIO: 'malicious' });
    assert.strictEqual(e.code, 1, e.stdout);
    assert(/Kuch gadbad ho gayi/.test(e.stdout) && /read-only/.test(e.stdout) && /doctor/.test(e.stdout));
    assert(!/^\s+at .*\(.*:\d+:\d+\)/m.test(e.stdout), 'user ko stack trace nahi');
    try { fs.unlinkSync(path.join(__dirname, '..', 'droid-scanner-error.log')); } catch { /* ok */ }
    const missing = cli(['scan', '--serial'], {});
    assert.strictEqual(missing.code, 2);
  });


  console.log('\nInteractive guide: wired/wireless, step-by-step, auto scan');
  const fakeGuide = (deviceStates, answers, extra = {}) => {
    const logs = [];
    let i = 0;
    const adb = {
      devices: async () => ({ devices: deviceStates[Math.min(i++, deviceStates.length - 1)] }),
      run: extra.run || (async () => ({ ok: true, output: '' })),
      shell: async () => ({ ok: true, output: 'inet 192.168.1.5/24' }),
    };
    const queue = [...answers];
    const g = createGuide({
      adb, rootDir: fs.mkdtempSync(path.join(os.tmpdir(), 'ds-guide-')),
      ask: async () => (queue.length ? queue.shift() : ''),
      log: (s) => logs.push(String(s)), sleep: async () => {},
      pollsBeforeHelp: extra.pollsBeforeHelp || 10, eof: () => !queue.length,
    });
    return { g, logs: () => logs.join('\n') };
  };
  const USB = { serial: 'R5CX123ABC99', model: 'SM S918B', state: 'device', connection: 'USB' };
  await test('guide wired: koi nahi -> unauthorized (ALLOW bolo) -> ready', async () => {
    const { g, logs } = fakeGuide([[], [{ ...USB, state: 'unauthorized' }], [USB]], ['galat', '1']);
    const d = await g.connectInteractive();
    assert.strictEqual(d.serial, USB.serial);
    const t = logs();
    assert(/Phone kaise connect karna hai/.test(t) && /1 ya 2 dabao/.test(t), 'galat input par dubara poochha');
    assert(/Build number.*7 baar/.test(t) && /DATA wali USB cable/.test(t));
    assert(/ALLOW dabao/.test(t) && /Phone mil gaya aur permission/.test(t));
  });
  await test('guide wired atka to troubleshooting + wireless switch, EOF par latakta nahi', async () => {
    const a = fakeGuide([[]], ['w'], { pollsBeforeHelp: 2 });
    assert.strictEqual(await a.g.wiredGuide(), 'wireless');
    assert(/DATA wali hai\?/.test(a.logs()) && /USB driver/.test(a.logs()));
    const b = fakeGuide([[]], [], { pollsBeforeHelp: 2 });
    assert.strictEqual(await b.g.wiredGuide(), null);
    const c = fakeGuide([[{ ...USB, state: 'offline' }], [USB]], []);
    assert.strictEqual((await c.g.wiredGuide()).serial, USB.serial);
    assert(/OFFLINE hai/.test(c.logs()));
  });
  await test('guide wireless: galat IP/code par re-prompt, code expire par naya, phir connected', async () => {
    let pairTries = 0;
    const wifiDev = { serial: '192.168.1.5:42345', model: 'SM S918B', state: 'device', connection: 'Wi-Fi' };
    const { g, logs } = fakeGuide([[wifiDev]],
      ['2', '1', 'ye-ip-nahi-hai', '192.168.1.5:37123', '123', '000000',
       '192.168.1.5:37124', '123456', '192.168.1.5:42345'],
      { run: async (args) => {
          if (args[0] === 'pair') return { ok: true, output: (++pairTries === 1 ? 'Failed: Wrong password' : 'Successfully paired to ' + args[1]) };
          if (args[0] === 'connect') return { ok: true, output: 'connected to ' + args[1] };
          return { ok: true, output: '' };
        } });
    const d = await g.connectInteractive();
    assert.strictEqual(d.connection, 'Wi-Fi');
    const t = logs();
    assert(/Wireless debugging ON/.test(t) && /IP:port sahi nahi/.test(t) && /6 digit ka hota hai/.test(t));
    assert(/code expire/.test(t) && /Pair ho gaya/.test(t) && /ALAG hota hai/.test(t));
    assert(!t.includes('123456'), 'pairing code screen/log me nahi');
  });
  await test('guide navigation: wireless se peeche, phir band; do phone to choose', async () => {
    const a = fakeGuide([[]], ['2', 'b', 'q']);
    assert.strictEqual(await a.g.connectInteractive(), null);
    assert((a.logs().match(/Phone kaise connect/g) || []).length === 2, 'peeche ja kar phir poochha');
    const doosra = { serial: 'ABC123456', model: 'Doosra Phone', state: 'device', connection: 'USB' };
    const b = fakeGuide([[USB, doosra]], ['9', '2']);
    assert.strictEqual((await b.g.wiredGuide()).model, 'Doosra Phone');
  });
  await test('CLI interactive: 1 dabao -> guide -> deep scan KHUD chalu -> menu', () => {
    const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ds-auto-'));
    const d = cli(['--adb', MOCK, '--out', outDir], { MOCK_ADB_SCENARIO: 'malicious' }, 'x\n1\n0\n');
    assert.strictEqual(d.code, 0, d.stdout.slice(-700));
    assert(/Phone kaise connect karna hai/.test(d.stdout));
    assert(/Connected: .*\(USB/.test(d.stdout));
    assert(/Deep scan chalu kar raha hu/.test(d.stdout), 'connection bante hi scan');
    assert(/scanned app: com\.whatsapp/.test(d.stdout) && /VERDICT: HIGH RISK/.test(d.stdout));
    assert(/Ab kya karu/.test(d.stdout) && /debugging band karna/.test(d.stdout));
  });
  await test('CLI --wireless --menu: guide se connect, auto scan nahi, direct command prompt nahi karta', () => {
    cleanLocal();
    const d = cli(['--wireless', '--menu', '--adb', MOCK], { MOCK_ADB_SCENARIO: 'wifi' },
      '2\n192.168.1.5:42345\n0\n');
    assert.strictEqual(d.code, 0, d.stdout.slice(-700));
    assert(/WIRELESS \(Wi-Fi\)/.test(d.stdout) && /Connected: .*\(Wi-Fi/.test(d.stdout), d.stdout.slice(-700));
    assert(!/Deep scan chalu/.test(d.stdout) && /Ab kya karu/.test(d.stdout));
    cleanLocal();
    const none = cli(['scan', '--adb', MOCK], { MOCK_ADB_SCENARIO: 'none' });
    assert.strictEqual(none.code, 1);
    assert(/sirf "droid-scanner" chalao/.test(none.stdout), 'direct command guide ki taraf ishara kare, prompt na thopay');
    assert(!/Number dabao \(1\/2\)/.test(none.stdout));
  });

  console.log('\nRename: Droid Scanner');
  await test('launchers naye naam ke, purana phone-scan alias ab bhi chalta hai, purani config fallback', () => {
    const root = path.join(__dirname, '..');
    for (const f of ['droid-scanner.cmd', 'droid-scanner', 'phone-scan.cmd', 'phone-scan'])
      assert(fs.existsSync(path.join(root, f)), f + ' hai');
    assert(/src\\cli\.js/.test(fs.readFileSync(path.join(root, 'droid-scanner.cmd'), 'utf8')));
    assert(/droid-scanner\.cmd/.test(fs.readFileSync(path.join(root, 'phone-scan.cmd'), 'utf8')), 'purana .cmd naye ko chalata hai');
    // Asli launchers chala kar dekho (Windows .cmd yahan nahi chal sakta, shell wale chalte hain)
    for (const f of ['droid-scanner', 'phone-scan']) {
      const out = execFileSync(path.join(root, f), ['--help'], { encoding: 'utf8', timeout: 30000 });
      assert(/DROID SCANNER v/.test(out), f + ' -> Droid Scanner');
    }
    // Purani config (rename se pehle ki) ab bhi padhi jaati hai; nayi save nayi file me
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ds-cfg-'));
    fs.writeFileSync(oldConfigPath(dir), JSON.stringify({ lastWifi: { target: '192.168.1.5:42345', savedAt: 'x' } }));
    assert.strictEqual(loadLocalConfig(dir).lastWifi.target, '192.168.1.5:42345', 'purani config se phone yaad raha');
    assert(saveLastWifi(dir, '192.168.1.9:5555'));
    assert(fs.existsSync(configPath(dir)), 'nayi config file bani');
    assert.strictEqual(loadLocalConfig(dir).lastWifi.target, '192.168.1.9:5555', 'nayi config jeet-ti hai');
    assert(/\.droid-scanner-local\.json$/.test(configPath(dir)) && /\.phone-inspector-local\.json$/.test(oldConfigPath(dir)));
  });

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
