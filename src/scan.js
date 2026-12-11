'use strict';
// Scan engine. Every device command in this file is a FIXED read-only string.
// The only substitutions are allowlist-validated package names and
// allowlist-validated storage paths (see util.js). Any command may fail on
// some Android version / OEM skin: failures become "Untested (reason)",
// never a crash and never a fake pass.

const { isValidPackage, isSafeDevicePath, canonicalDevicePath, parseProps, parsePackageList, maskIdentifier, humanBytes, clamp } = require('./util');
const { splitName, normalizeStem, editDistance, chunkOffsets, chunkSimilarity, CHUNK_BYTES } = require('./duplicates');
const { classifyApp, classifyFile, statusSeverity, countStatuses, STATUS_LEGEND } = require('./status');

const CATEGORIES = ['Device', 'Hardware', 'Apps & malware', 'System security', 'Files', 'Duplicates', 'Background & battery', 'Runtime & network'];
const SEVERITY_DEDUCT = { critical: 25, high: 12, medium: 6, low: 2, info: 0, untested: 0 };

const TRUSTED_INSTALLERS = new Set([
  'com.android.vending', 'com.google.android.packageinstaller', 'com.android.packageinstaller',
  'com.sec.android.app.samsungapps', 'com.samsung.android.galaxyapps', 'com.amazon.venezia',
  'com.huawei.appmarket', 'com.xiaomi.market', 'com.oppo.market', 'com.vivo.appstore',
  'com.heytap.market', 'com.bbk.appstore', 'org.fdroid.fdroid', 'com.aurora.store',
  'com.microsoft.amp.apps.bingsearch', 'com.google.android.apps.restore',
]);
// Package installer showing up as the installer usually means a manual APK tap,
// so treat these two as "manual / unknown" rather than a store.
const MANUAL_INSTALLERS = new Set(['com.google.android.packageinstaller', 'com.android.packageinstaller']);

// Small curated indicator list. HEURISTIC ONLY: a match means "look at this",
// not "proven virus". Root tools are legitimate for tinkerers and a red flag
// on a phone that was never meant to be rooted.
const RISK_INDICATORS = [
  { re: /magisk/i, kind: 'root tool (Magisk)', severity: 'high' },
  { re: /lsposed|edxposed|xposed/i, kind: 'hooking framework (Xposed/LSPosed)', severity: 'high' },
  { re: /(^|\.)frida(\.|$)|frida-?server/i, kind: 'instrumentation tool (Frida)', severity: 'high' },
  { re: /supersu|kingroot|kingoroot|rootmaster|towelroot/i, kind: 'one-click root tool', severity: 'high' },
  { re: /mspy|flexispy|hoverwatch|spyzie|cocospy|eyezy|spyic|minspy|xnspy|thetruthspy|spycell|spyhuman|highstermobile|phonespector|mobistealth/i, kind: 'known commercial spyware / stalkerware name', severity: 'critical' },
  { re: /keylog|spy ?cam|hiddencamera|callrecorder\.hidden|stealth/i, kind: 'spyware-sounding name', severity: 'medium' },
  { re: /luckypatcher|gameguardian|cheatengine|freedom\.iap|lucky\.patcher/i, kind: 'cracking / cheat tool (often bundled with malware)', severity: 'medium' },
  { re: /mod ?apk|hacked|nulled|cracked/i, kind: 'modded/cracked app name', severity: 'medium' },
];

const DANGEROUS_PERMISSIONS = [
  'READ_SMS', 'RECEIVE_SMS', 'SEND_SMS', 'READ_CALL_LOG', 'PROCESS_OUTGOING_CALLS',
  'RECORD_AUDIO', 'CAMERA', 'ACCESS_FINE_LOCATION', 'ACCESS_BACKGROUND_LOCATION',
  'READ_CONTACTS', 'READ_EXTERNAL_STORAGE', 'MANAGE_EXTERNAL_STORAGE', 'QUERY_ALL_PACKAGES',
  'SYSTEM_ALERT_WINDOW', 'REQUEST_INSTALL_PACKAGES', 'BIND_ACCESSIBILITY_SERVICE',
  'BIND_NOTIFICATION_LISTENER_SERVICE', 'BIND_DEVICE_ADMIN', 'READ_PHONE_STATE',
  'CALL_PHONE', 'GET_ACCOUNTS', 'BODY_SENSORS', 'USE_BIOMETRIC', 'SCHEDULE_EXACT_ALARM',
  'RECEIVE_BOOT_COMPLETED', 'DISABLE_KEYGUARD', 'WRITE_SETTINGS', 'ACCESS_MEDIA_LOCATION',
];

class Scanner {
  constructor(adb, device, opts = {}) {
    this.adb = adb;
    this.device = device; // {serial, model, state}
    this.serial = device.serial;
    this.deep = opts.mode !== 'quick';
    this.mode = opts.mode || 'deep';
    this.showIdentifiers = !!opts.showIdentifiers;
    this.rootMode = !!opts.root; // sirf --root par, aur phone pehle se rooted ho tabhi
    this.maxFiles = opts.maxFiles || null;
    this.onProgress = opts.onProgress || (() => {});
    this.progress = opts.progress || null; // live green terminal lines (progress.js)
    this.now = opts.now || new Date();
    this.findings = [];
    this.props = {};
    this.sections = {};
    this.caps = [];
  }

  add(category, severity, title, evidence, fix) {
    this.findings.push({ category, severity, title, evidence: evidence || '', fix: fix || '' });
  }
  untested(category, title, reason) {
    this.add(category, 'untested', title, 'Reason: ' + (reason || 'not available on this Android version / device'), '');
  }
  sh(cmd, opts) { return this.adb.shell(this.serial, cmd, opts); }
  // Live display: scanning: <cheez> -> scanned: <cheez> (green, upar jaati hai)
  _item(text, opts) { if (this.progress) this.progress.begin(text, opts); }
  _itemDone(tag, severity) { if (this.progress) this.progress.end(tag, severity); }

  // Try command variants (Android versions differ); first non-empty success wins.
  async shFirst(cmds, opts) {
    let last = { ok: false, output: '', reason: 'no command variant worked' };
    for (const c of cmds) {
      const r = await this.sh(c, opts);
      if (r.ok && r.output.trim()) return { ...r, command: c };
      last = r.ok ? { ...r, ok: false, reason: 'command returned nothing on this Android version' } : r;
    }
    return last;
  }

  async setting(namespace, key) {
    // namespace/key are fixed literals from this file, never user/device input.
    const r = await this.sh(`settings get ${namespace} ${key}`, { timeoutMs: 8000 });
    if (!r.ok) return null;
    const v = r.output.trim().split('\n')[0].trim();
    return (v === 'null' || v === '') ? null : v;
  }

  // ------------------------------------------------------------- identity
  async scanIdentity() {
    this.onProgress('Device identity & boot state');
    this._item('device / model, Android version, patch, bootloader, SELinux');
    const r = await this.sh('getprop', { timeoutMs: 15000 });
    if (!r.ok) {
      this.untested('Device', 'Device identity', r.reason || 'getprop failed');
      this.sections.identity = {};
      return;
    }
    const p = (this.props = parseProps(r.output));
    const g = (...keys) => { for (const k of keys) if (p[k]) return p[k]; return ''; };

    const selinuxR = await this.sh('getenforce', { timeoutMs: 8000 });
    const uptimeR = await this.sh('cat /proc/uptime', { timeoutMs: 8000 });
    const uptimeSec = uptimeR.ok ? parseFloat(uptimeR.output) : null;

    const d = {
      brand: g('ro.product.brand', 'ro.product.manufacturer'),
      manufacturer: g('ro.product.manufacturer'),
      model: g('ro.product.model') || this.device.model || '',
      deviceCodename: g('ro.product.device'),
      androidVersion: g('ro.build.version.release'),
      apiLevel: g('ro.build.version.sdk'),
      securityPatch: g('ro.build.version.security_patch'),
      buildId: g('ro.build.id', 'ro.build.display.id'),
      fingerprint: g('ro.build.fingerprint'),
      buildType: g('ro.build.type'),
      buildTags: g('ro.build.tags'),
      abi: g('ro.product.cpu.abi', 'ro.product.cpu.abilist'),
      abiList: g('ro.product.cpu.abilist'),
      soc: g('ro.soc.model', 'ro.board.platform', 'ro.hardware'),
      socManufacturer: g('ro.soc.manufacturer'),
      bootloader: g('ro.bootloader', 'ro.boot.bootloader'),
      baseband: g('gsm.version.baseband'),
      verifiedBootState: g('ro.boot.verifiedbootstate'),
      vbmetaDeviceState: g('ro.boot.vbmeta.device_state'),
      flashLocked: g('ro.boot.flash.locked'),
      encryption: g('ro.crypto.state'),
      encryptionType: g('ro.crypto.type'),
      selinux: selinuxR.ok ? selinuxR.output.trim().split('\n')[0] : '',
      uptimeHours: uptimeSec ? Math.round(uptimeSec / 360) / 10 : null,
      serial: this.showIdentifiers ? this.serial : maskIdentifier(this.serial),
      // IMEI / phone number / Wi-Fi name are NEVER collected by this tool.
    };
    this.sections.identity = d;

    const api = parseInt(d.apiLevel, 10);
    if (api && api < 26) this.add('Device', 'high', `Very old Android (${d.androidVersion || 'API ' + api})`,
      'Android below 8.0 no longer receives security fixes from almost any maker.',
      'Is phone par banking / UPI / main email mat rakho. Agar possible hai to newer phone par shift karo.');
    else if (api && api < 31) this.add('Device', 'medium', `Old Android (${d.androidVersion || 'API ' + api})`,
      'Most makers have stopped security updates for this version.',
      'Settings > System update check karo; update nahi hai to sensitive apps (banking/UPI) is par avoid karo.');

    if (d.securityPatch) {
      const patch = new Date(d.securityPatch + 'T00:00:00Z');
      if (!isNaN(patch)) {
        const months = Math.floor((this.now - patch) / (30.44 * 864e5));
        d.securityPatchAgeMonths = months;
        if (months > 12) this.add('Device', 'high', `Security patch ${months} months old (${d.securityPatch})`,
          'Known Android vulnerabilities fixed since then are still open on this phone.',
          'Settings > System update chalao. Maker ne updates band kar diye hain to banking/UPI is phone se hatao.');
        else if (months > 4) this.add('Device', 'medium', `Security patch ${months} months old (${d.securityPatch})`,
          'Newer monthly fixes exist.', 'Settings > System update check karo.');
        else this.add('Device', 'info', `Security patch is recent (${d.securityPatch})`, '', '');
      }
    } else this.untested('Device', 'Security patch level', 'phone does not report ro.build.version.security_patch (common on very old Android)');

    const vb = (d.verifiedBootState || '').toLowerCase();
    if (vb === 'orange') this.add('Device', 'high', 'Bootloader unlocked (verified boot: orange)',
      'Anyone with the phone in hand can flash modified software; many banking apps will refuse to run.',
      'Agar tumne khud unlock nahi kiya, ye serious hai — data backup lo, stock firmware + bootloader lock kisi trusted service centre se karwao. Khud kiya tha to risk samajh ke rakho.');
    else if (vb === 'red') this.add('Device', 'critical', 'Verified boot FAILED (red)',
      'The boot software does not match its signature.', 'Is phone ko trusted mat maano. Backup lo aur official stock firmware re-flash karwao.');
    else if (vb === 'yellow') this.add('Device', 'medium', 'Custom verified-boot key (yellow)',
      'A user-installed signing key is in use (custom ROM).', 'Khud custom ROM lagaya tha to theek; nahi to investigate karo.');
    else if (vb === 'green') this.add('Device', 'info', 'Verified boot: green (stock, locked chain)', '', '');
    else if (d.vbmetaDeviceState) this.add('Device', d.vbmetaDeviceState === 'unlocked' ? 'high' : 'info',
      `Bootloader device state: ${d.vbmetaDeviceState}`, '', d.vbmetaDeviceState === 'unlocked' ? 'Unlocked bootloader = physical-access risk. Upar wala advice follow karo.' : '');
    else this.untested('Device', 'Verified boot / bootloader lock state', 'this Android version/OEM does not expose verified-boot properties over ADB');

    if (/permissive/i.test(d.selinux)) this.add('Device', 'critical', 'SELinux is PERMISSIVE',
      'Android\'s main sandbox enforcement is switched off — typical of rooting or a tampered ROM.',
      'Normal stock phone par ye kabhi nahi hona chahiye. Stock firmware re-flash strongly recommended.');
    else if (/enforcing/i.test(d.selinux)) this.add('Device', 'info', 'SELinux: Enforcing', '', '');
    else this.untested('Device', 'SELinux mode', selinuxR.reason || 'getenforce not available');

    if (d.encryption && d.encryption !== 'encrypted') this.add('Device', 'high', `Storage encryption: ${d.encryption}`,
      'Data may be readable if the phone is lost.', 'Settings > Security me encryption / lock screen on karo.');
    if (/test-keys/.test(d.buildTags)) this.add('Device', 'medium', 'Build signed with test-keys',
      'Not an official maker build (custom ROM / engineering build).', 'Khud lagaya tha to theek; second-hand phone hai to stock firmware better hai.');
    if (d.buildType && d.buildType !== 'user') this.add('Device', 'medium', `Build type is "${d.buildType}" (not "user")`,
      'Debug/engineering builds expose extra attack surface.', 'Daily-use phone par official "user" build hi rakho.');
  }

  // ------------------------------------------------------------- hardware
  async scanHardware() {
    this.onProgress('Hardware: CPU, RAM, storage, battery, display, sensors, cameras');
    const h = { detected: {}, note: 'Detected/responding via Android system services. Physical tests (photo quality, mic, speaker, touch) need a person holding the phone — marked Untested, never faked.' };
    this.sections.hardware = h;

    this._item('hardware / CPU');
    const cpu = await this.sh('cat /proc/cpuinfo');
    if (cpu.ok) {
      const cores = (cpu.output.match(/^processor\s*:/gm) || []).length;
      const hw = (cpu.output.match(/^Hardware\s*:\s*(.+)$/m) || [])[1] || '';
      const model = (cpu.output.match(/^model name\s*:\s*(.+)$/m) || [])[1] || '';
      const freq = await this.sh('cat /sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq', { timeoutMs: 8000 });
      h.cpu = { cores: cores || null, hardware: hw.trim(), model: model.trim(), soc: (this.sections.identity || {}).soc || '',
        maxFreqMHz: freq.ok && parseInt(freq.output, 10) ? Math.round(parseInt(freq.output, 10) / 1000) : null };
      h.detected.cpu = cores > 0;
    } else this.untested('Hardware', 'CPU details', cpu.reason);

    this._item('hardware / RAM');
    const mem = await this.sh('cat /proc/meminfo');
    if (mem.ok) {
      const kb = (k) => { const m = mem.output.match(new RegExp('^' + k + ':\\s*(\\d+) kB', 'm')); return m ? parseInt(m[1], 10) * 1024 : null; };
      h.ram = { totalBytes: kb('MemTotal'), availableBytes: kb('MemAvailable') || kb('MemFree'), swapTotalBytes: kb('SwapTotal') };
      h.detected.ram = !!h.ram.totalBytes;
      if (h.ram.totalBytes && h.ram.totalBytes < 2.5 * 1024 ** 3)
        this.add('Hardware', 'low', `Low RAM (${humanBytes(h.ram.totalBytes)})`, 'Modern apps will feel slow and get killed in background.', 'Lite apps use karo, background apps kam rakho.');
    } else this.untested('Hardware', 'RAM', mem.reason);

    this._item('hardware / storage partitions');
    const df = await this.shFirst(['df -k', 'df']);
    if (df.ok) {
      h.storage = [];
      for (const line of df.output.split('\n').slice(1)) {
        const parts = line.trim().split(/\s+/);
        if (parts.length < 6) continue;
        const total = parseInt(parts[1], 10), used = parseInt(parts[2], 10), avail = parseInt(parts[3], 10);
        const mount = parts[parts.length - 1];
        if (!isFinite(total) || !mount.startsWith('/')) continue;
        const mult = df.command === 'df -k' ? 1024 : 1024; // toybox df also reports 1K blocks
        if (/^\/(data|sdcard|storage|system|vendor|product)/.test(mount) || mount === '/')
          h.storage.push({ mount, totalBytes: total * mult, usedBytes: used * mult, freeBytes: avail * mult });
      }
      h.detected.storage = h.storage.length > 0;
      const data = h.storage.find((s) => s.mount === '/data') || h.storage[0];
      if (data && data.totalBytes && data.freeBytes / data.totalBytes < 0.08)
        this.add('Hardware', 'medium', `Storage almost full (${humanBytes(data.freeBytes)} free of ${humanBytes(data.totalBytes)})`,
          'Full storage = slow phone, failed updates, camera errors.', 'Duplicates report dekho (droid-scanner duplicates), bade videos/WhatsApp media saaf karo. Tool khud kuch delete nahi karta.');
    } else this.untested('Hardware', 'Storage partitions', df.reason);

    this._item('hardware / battery');
    const bat = await this.sh('dumpsys battery');
    if (bat.ok) {
      const num = (k) => { const m = bat.output.match(new RegExp('^\\s*' + k + ':\\s*(-?\\d+)', 'm')); return m ? parseInt(m[1], 10) : null; };
      const bool = (k) => { const m = bat.output.match(new RegExp('^\\s*' + k + ':\\s*(true|false)', 'm')); return m ? m[1] === 'true' : null; };
      const cycles = await this.sh('cat /sys/class/power_supply/battery/cycle_count', { timeoutMs: 8000 });
      const healthMap = { 1: 'unknown', 2: 'good', 3: 'overheat', 4: 'dead', 5: 'over voltage', 6: 'unspecified failure', 7: 'cold' };
      const statusMap = { 1: 'unknown', 2: 'charging', 3: 'discharging', 4: 'not charging', 5: 'full' };
      h.battery = {
        levelPercent: num('level'), health: healthMap[num('health')] || '', status: statusMap[num('status')] || '',
        temperatureC: num('temperature') != null ? num('temperature') / 10 : null,
        voltageMV: num('voltage'), acPowered: bool('AC powered'), usbPowered: bool('USB powered'),
        cycleCount: cycles.ok && /^\d+/.test(cycles.output.trim()) ? parseInt(cycles.output, 10) : null,
        technology: ((bat.output.match(/^\s*technology:\s*(.+)$/m) || [])[1] || '').trim(),
      };
      h.detected.battery = h.battery.levelPercent != null;
      if (h.battery.health && !['good', 'unknown'].includes(h.battery.health))
        this.add('Hardware', 'high', `Battery health reported: ${h.battery.health}`, '', 'Battery service centre se check karwao; phuli hui battery ho to phone use mat karo.');
      if (h.battery.temperatureC != null && h.battery.temperatureC >= 45)
        this.add('Hardware', 'medium', `Battery hot right now (${h.battery.temperatureC}°C)`, 'Heat = fast battery ageing; koi app CPU kha raha ho sakta hai.', 'Battery section me top CPU apps dekho, cover hatao, charging ke time heavy use avoid karo.');
      if (h.battery.cycleCount != null && h.battery.cycleCount >= 800)
        this.add('Hardware', 'low', `Battery cycle count high (${h.battery.cycleCount})`, '800+ cycles ke baad backup noticeably kam hota hai.', 'Battery replacement consider karo agar backup kharab hai.');
    } else this.untested('Hardware', 'Battery', bat.reason);

    this._item('hardware / display');
    const size = await this.sh('wm size', { timeoutMs: 8000 });
    const dens = await this.sh('wm density', { timeoutMs: 8000 });
    const disp = await this.sh('dumpsys display', { timeoutMs: 15000 });
    h.display = {
      resolution: size.ok ? ((size.output.match(/(\d+x\d+)/) || [])[1] || '') : '',
      densityDpi: dens.ok ? parseInt((dens.output.match(/(\d+)/) || [])[1], 10) || null : null,
      refreshHz: null,
    };
    if (disp.ok) {
      const rates = [...disp.output.matchAll(/refreshRate[=:\s]+(\d+(?:\.\d+)?)/gi)].map((m) => parseFloat(m[1])).filter((n) => n > 10 && n < 400);
      if (rates.length) h.display.refreshHz = Math.round(Math.max(...rates));
    }
    h.detected.display = !!h.display.resolution;
    if (!h.display.resolution) this.untested('Hardware', 'Display resolution', size.reason || 'wm not available on this version');

    this._item('hardware / sensors');
    const sensors = await this.sh('dumpsys sensorservice', { timeoutMs: 15000 });
    if (sensors.ok && sensors.output.trim()) {
      const text = sensors.output;
      const known = ['accelerometer', 'gyroscope', 'magnetometer', 'proximity', 'light', 'gravity', 'rotation vector', 'step counter', 'pressure', 'humidity', 'temperature', 'heart rate', 'orientation', 'linear acceleration', 'significant motion', 'tilt', 'pickup'];
      const present = known.filter((k) => new RegExp(k.replace(' ', '[ _-]?'), 'i').test(text));
      const count = (text.match(/^\s*0x[0-9a-f]+\)/gim) || text.match(/Sensor\{/g) || []).length;
      h.sensors = { count: count || present.length, present };
      h.detected.sensors = present.length > 0;
      for (const must of ['accelerometer', 'proximity']) {
        if (!present.includes(must)) this.add('Hardware', 'medium', `Sensor not reported: ${must}`,
          'System sensor list me nahi mila — ya hardware nahi hai, ya driver fail hai.', 'Phone restart karke dubara scan karo; phir bhi missing ho to service centre.');
      }
      if (!present.includes('gyroscope')) this.add('Hardware', 'info', 'No gyroscope reported', 'Budget phones me common hai; AR / kuch games / compass accuracy affected.', '');
    } else this.untested('Hardware', 'Sensors', sensors.reason || 'sensorservice dump empty');

    this._item('hardware / cameras');
    const cam = await this.shFirst(['dumpsys media.camera', 'dumpsys camera'], { timeoutMs: 15000 });
    if (cam.ok) {
      const n = cam.output.match(/Number of camera devices:\s*(\d+)/i);
      const ids = [...new Set([...cam.output.matchAll(/Camera (?:ID|device)[:\s]*"?(\d+)"?/gi)].map((m) => m[1]))];
      h.cameras = { count: n ? parseInt(n[1], 10) : (ids.length || null), ids };
      h.detected.cameras = !!(h.cameras.count);
      if (!h.cameras.count) this.untested('Hardware', 'Camera count', 'camera service responded but device count not in a known format on this OEM/version');
    } else this.untested('Hardware', 'Cameras', cam.reason);

    this._item('hardware / NFC, fingerprint, GPS, Bluetooth, Wi-Fi');
    const feat = await this.sh('pm list features');
    if (feat.ok) {
      const features = [...feat.output.matchAll(/^feature:([A-Za-z0-9._]+)/gm)].map((m) => m[1]);
      const has = (s) => features.some((f) => f.includes(s));
      h.features = {
        nfc: has('nfc'), fingerprint: has('fingerprint'), faceUnlock: has('face'), gps: has('location.gps'),
        bluetooth: has('bluetooth'), bluetoothLE: has('bluetooth_le'), wifi: has('wifi'), wifi5GHz: has('wifi.direct') || has('wifi.rtt'),
        telephony: has('telephony'), irBlaster: has('consumerir'), touchscreen: has('touchscreen'),
        cameraFlash: has('camera.flash'), cameraFront: has('camera.front'), microphone: has('microphone'),
        speaker: has('audio.output'), usbHost: has('usb.host'), barometer: has('sensor.barometer'),
        compass: has('sensor.compass'), gyroscope: has('sensor.gyroscope'), stepCounter: has('sensor.stepcounter'),
        totalFeatures: features.length, all: this.deep ? features : undefined,
      };
      h.detected.features = features.length > 0;
    } else this.untested('Hardware', 'Hardware features (NFC/fingerprint/GPS/…)', feat.reason);

    this._item('hardware / touchscreen aur input');
    const input = await this.shFirst(['cat /proc/bus/input/devices', 'dumpsys input'], { timeoutMs: 12000 });
    if (input.ok) {
      const names = [...input.output.matchAll(/Name="([^"]+)"/g)].map((m) => m[1]).slice(0, 30);
      h.inputDevices = names;
      h.detected.input = true;
    } else this.untested('Hardware', 'Input devices / touchscreen driver', input.reason);

    this._item('hardware / audio, USB, thermals');
    const audio = await this.sh('dumpsys audio', { timeoutMs: 12000 });
    h.detected.audioService = !!audio.ok;
    if (!audio.ok) this.untested('Hardware', 'Audio service', audio.reason);

    const usb = await this.sh('dumpsys usb', { timeoutMs: 12000 });
    if (usb.ok) {
      // Only booleans — dumpsys usb can contain serials, which we never copy.
      h.usb = {
        connected: /mConnected=true|connected=true/i.test(usb.output),
        configured: /mConfigured=true|configured=true/i.test(usb.output),
        adbEnabled: /adb/i.test(usb.output),
      };
      h.detected.usb = true;
    } else this.untested('Hardware', 'USB state', usb.reason);

    const therm = await this.sh('dumpsys thermalservice', { timeoutMs: 12000 });
    if (therm.ok) {
      const vals = [...therm.output.matchAll(/mValue=(-?\d+(?:\.\d+)?)/g)].map((m) => parseFloat(m[1])).filter((n) => n > 0 && n < 150);
      h.thermals = vals.length ? { sensors: vals.length, maxC: Math.max(...vals) } : null;
      if (!vals.length) this.untested('Hardware', 'Thermal sensors', 'thermalservice responded without parseable temperatures on this OEM/version');
      else if (h.thermals.maxC >= 70) this.add('Hardware', 'medium', `A thermal sensor is at ${h.thermals.maxC}°C`, '', 'Heavy app band karo, phone thanda hone do.');
    } else this.untested('Hardware', 'Thermal sensors', therm.reason || 'thermalservice needs newer Android');

    h.simState = this.props['gsm.sim.state'] || '';
    h.networkType = this.props['gsm.network.type'] || '';
    h.detected.sim = /READY/i.test(h.simState);

    this.untested('Hardware', 'Physical hardware tests (camera photo, mic, speaker, touch areas, buttons, vibration, charging speed)',
      'USB/ADB se sirf ye pata chalta hai ki hardware system ko dikh raha hai aur respond kar raha hai. Asli physical test ke liye phone haath me lekar test karna padega (camera se photo, voice note, touch drawing) — ye tool jhootha "pass" nahi dega');
  }

  // ------------------------------------------------------------- apps
  parseAppDump(text, base) {
    const app = { ...base, permissions: [], grantedPermissions: [], flags: [], firstInstallTime: '', lastUpdateTime: '', versionName: '', uid: null, enabled: null };
    const grab = (re) => { const m = text.match(re); return m ? m[1].trim() : ''; };
    app.versionName = grab(/versionName=([^\s]+)/);
    app.firstInstallTime = grab(/firstInstallTime=([0-9-]+ [0-9:]+)/);
    app.lastUpdateTime = grab(/lastUpdateTime=([0-9-]+ [0-9:]+)/);
    const uid = text.match(/(?:userId|appId|uid)=(\d+)/);
    if (uid) app.uid = parseInt(uid[1], 10);
    const flagsLine = grab(/^\s*flags=\[([^\]]*)\]/m);
    if (flagsLine) app.flags = flagsLine.split(/\s+/).filter(Boolean);
    const en = text.match(/enabled=(\d+)/);
    if (en) app.enabled = en[1];
    const perms = new Set(); const granted = new Set();
    for (const m of text.matchAll(/android\.permission\.([A-Z_0-9]+)/g)) perms.add(m[1]);
    for (const m of text.matchAll(/android\.permission\.([A-Z_0-9]+):\s*granted=true/g)) granted.add(m[1]);
    app.permissions = [...perms];
    app.grantedPermissions = [...granted];
    app.dangerousPermissions = app.permissions.filter((p) => DANGEROUS_PERMISSIONS.includes(p));
    return app;
  }

  async scanApps() {
    this.onProgress('Apps: installers, permissions, accessibility, admins, malware indicators');
    const a = { note: 'Heuristic scan (installer source + permission combos + known indicators). Ye antivirus guarantee NAHI hai — "flagged" matlab "khud dekho", proven virus nahi.' };
    this.sections.apps = a;

    const third = await this.shFirst(['pm list packages -3 -f -i', 'pm list packages -3 -i', 'pm list packages -3'], { timeoutMs: 30000 });
    const system = await this.shFirst(['pm list packages -s', 'pm list packages'], { timeoutMs: 30000 });
    const disabled = await this.sh('pm list packages -d', { timeoutMs: 20000 });
    if (!third.ok) { this.untested('Apps & malware', 'Installed apps list', third.reason); a.thirdParty = []; return; }
    const thirdList = parsePackageList(third.output);
    a.systemCount = system.ok ? parsePackageList(system.output).length : null;
    a.thirdPartyCount = thirdList.length;
    const disabledSet = new Set(disabled.ok ? parsePackageList(disabled.output).map((p) => p.name) : []);

    // Who holds the powerful roles right now?
    const components = (v) => !v ? [] : v.split(':').map((s) => s.split('/')[0]).filter(isValidPackage);
    a.accessibilityServices = components(await this.setting('secure', 'enabled_accessibility_services'));
    a.notificationListeners = components(await this.setting('secure', 'enabled_notification_listeners'));
    a.defaultSmsApp = (await this.setting('secure', 'sms_default_application')) || '';
    a.defaultInputMethod = ((await this.setting('secure', 'default_input_method')) || '').split('/')[0];
    a.unknownSourcesAllowed = (await this.setting('global', 'install_non_market_apps')) === '1'
      || (await this.setting('secure', 'install_non_market_apps')) === '1';
    const verifier = await this.setting('global', 'package_verifier_enable');
    a.playProtectVerifier = verifier == null ? 'unknown (not exposed on this version)' : (verifier === '1' ? 'enabled' : 'disabled');

    const policy = await this.sh('dumpsys device_policy', { timeoutMs: 15000 });
    a.deviceAdmins = policy.ok
      ? [...new Set([...policy.output.matchAll(/(?:admin=|ComponentInfo\{)([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)\//g)].map((m) => m[1]).filter(isValidPackage))]
      : [];
    if (!policy.ok) this.untested('Apps & malware', 'Device admin apps', policy.reason);

    const users = await this.shFirst(['pm list users', 'dumpsys user'], { timeoutMs: 12000 });
    a.users = users.ok ? [...users.output.matchAll(/UserInfo\{(\d+):([^:}]+)/g)].map((m) => ({ id: m[1], name: m[2].trim() })) : [];
    if (a.users.length > 1) this.add('Apps & malware', 'low', `${a.users.length} user profiles on this phone`,
      a.users.map((u) => u.id + ':' + u.name).join(', ') + ' — work profile / cloned apps / doosra user ho sakta hai. Doosre profile ke apps ADB se poore nahi dikhte.',
      'Settings > Users / Work profile check karo; jo profile tumne nahi banaya, use hatao.');

    // Per-app detail. Deep = every third-party app (capped), quick = first 60.
    const cap = this.deep ? 400 : 60;
    if (thirdList.length > cap) this.caps.push(`App detail capped at ${cap} of ${thirdList.length} third-party apps`);
    const apps = [];
    const list = thirdList.slice(0, cap);
    for (let i = 0; i < list.length; i++) {
      const base = list[i];
      if (!isValidPackage(base.name)) continue;
      this._item(base.name, { verb: 'scanning app', doneVerb: 'scanned app', counter: `${i + 1}/${list.length}` });
      const dump = await this.sh('dumpsys package ' + base.name, { timeoutMs: 15000 });
      const app = dump.ok ? this.parseAppDump(dump.output, base) : { ...base, permissions: [], dangerousPermissions: [], grantedPermissions: [], flags: [], detailUntested: dump.reason || 'dumpsys package failed' };
      app.disabled = disabledSet.has(app.name);
      app.sideloaded = !app.installer || MANUAL_INSTALLERS.has(app.installer) || !TRUSTED_INSTALLERS.has(app.installer);
      app.installerLabel = !app.installer ? 'unknown / sideloaded (APK)' : MANUAL_INSTALLERS.has(app.installer) ? 'manual APK install' : app.installer;

      // Overlay grant: only ask for apps that even request it.
      app.overlayGranted = null;
      if (app.permissions.includes('SYSTEM_ALERT_WINDOW')) {
        const op = await this.shFirst([`appops get ${app.name} SYSTEM_ALERT_WINDOW`, `cmd appops get ${app.name} SYSTEM_ALERT_WINDOW`], { timeoutMs: 8000 });
        if (op.ok) app.overlayGranted = /:\s*allow/i.test(op.output) || /allow/i.test(op.output.split('\n')[0] || '');
      }

      // ---- risk scoring (explainable: every point has a reason)
      let score = 0; const reasons = [];
      const has = (p) => app.permissions.includes(p);
      const isAccessibility = a.accessibilityServices.includes(app.name);
      const isAdmin = a.deviceAdmins.includes(app.name);
      const isListener = a.notificationListeners.includes(app.name);
      if (app.sideloaded) { score += 20; reasons.push('Play Store se nahi aaya (' + app.installerLabel + ')'); }
      if (isAccessibility) { score += 30; reasons.push('Accessibility service ON hai (screen padh sakta hai, taps kar sakta hai)'); }
      if (isAdmin) { score += 25; reasons.push('Device admin hai (uninstall rok sakta hai, phone wipe/lock kar sakta hai)'); }
      if (isListener) { score += 20; reasons.push('Notification listener hai (saari notifications/OTP padh sakta hai)'); }
      if (app.overlayGranted) { score += 15; reasons.push('"Display over other apps" allowed hai (nakli login screen dikha sakta hai)'); }
      if (has('READ_SMS') || has('RECEIVE_SMS')) { score += 15; reasons.push('SMS/OTP padhne ki permission'); }
      if (has('SEND_SMS')) { score += 10; reasons.push('SMS bhej sakta hai (paid SMS fraud)'); }
      if (has('REQUEST_INSTALL_PACKAGES')) { score += 15; reasons.push('Doosre APK install kar sakta hai'); }
      if (has('RECORD_AUDIO') && has('ACCESS_FINE_LOCATION')) { score += 10; reasons.push('Mic + precise location dono'); }
      if (has('MANAGE_EXTERNAL_STORAGE')) { score += 10; reasons.push('Saari files ka full access'); }
      if (app.flags.includes('DEBUGGABLE')) { score += 10; reasons.push('DEBUGGABLE build (release app me nahi hona chahiye)'); }
      if (app.flags.includes('TEST_ONLY') || app.flags.includes('TESTONLY')) { score += 10; reasons.push('testOnly build'); }
      if (app.disabled) { score += 5; reasons.push('Disabled/hidden state me hai'); }
      if (a.defaultSmsApp === app.name && app.sideloaded) { score += 25; reasons.push('Sideloaded app DEFAULT SMS app bana hua hai'); }
      // The classic Indian banking-trojan combo
      if (isAccessibility && (has('READ_SMS') || has('RECEIVE_SMS')) && (app.overlayGranted || has('SYSTEM_ALERT_WINDOW'))) {
        score += 35; reasons.push('DANGER COMBO: Accessibility + SMS + Overlay — banking/UPI trojan ka classic pattern');
      }
      for (const ind of RISK_INDICATORS) {
        if (ind.re.test(app.name)) { score += ind.severity === 'critical' ? 60 : ind.severity === 'high' ? 35 : 15; reasons.push('Known indicator: ' + ind.kind); app.indicator = ind; }
      }
      if (app.firstInstallTime) {
        const t = new Date(app.firstInstallTime.replace(' ', 'T'));
        if (!isNaN(t)) {
          app.installedDaysAgo = Math.floor((this.now - t) / 864e5);
          if (app.installedDaysAgo <= 7 && app.sideloaded) { score += 10; reasons.push(`Pichhle ${Math.max(app.installedDaysAgo, 0)} din me sideload hua`); }
        }
      }
      app.riskScore = clamp(score, 0, 100);
      app.riskReasons = reasons;
      app.isAccessibility = isAccessibility; app.isDeviceAdmin = isAdmin; app.isNotificationListener = isListener;
      app.status = classifyApp(app);
      apps.push(app);
      this._itemDone(`(${app.status})` + (app.status === 'secured' ? '' : ` risk ${app.riskScore}/100${app.sideloaded ? ', sideloaded' : ''}`),
        statusSeverity(app.status));
    }
    apps.sort((x, y) => y.riskScore - x.riskScore);
    a.thirdParty = apps;
    a.sideloadedCount = apps.filter((x) => x.sideloaded).length;
    a.recentlyInstalled = apps.filter((x) => x.installedDaysAgo != null && x.installedDaysAgo <= 14)
      .map((x) => ({ name: x.name, daysAgo: x.installedDaysAgo, installer: x.installerLabel }));
    a.flagged = apps.filter((x) => x.riskScore >= 25);
    a.statusCounts = countStatuses(apps);
    a.statusLegend = STATUS_LEGEND;

    for (const app of a.flagged) {
      const sev = app.riskScore >= 75 ? 'critical' : app.riskScore >= 50 ? 'high' : app.riskScore >= 35 ? 'medium' : 'low';
      this.add('Apps & malware', sev, `Risky app: ${app.name} (risk ${app.riskScore}/100)`,
        app.riskReasons.join('; '),
        sev === 'critical' || sev === 'high'
          ? 'Agar ye app tumne jaan-bujh kar nahi lagaya: pehle internet band karo, Settings > Accessibility / Device admin se iski power hatao, phir uninstall karo, phir doosre saaf phone/PC se bank + email password badlo. Banking apps ke liye bank ko inform karo.'
          : 'App pehchante ho aur kaam ka hai to theek; nahi pehchante to uninstall karo. Permissions Settings > Apps me kam karo.');
    }
    if (a.sideloadedCount) this.add('Apps & malware', a.sideloadedCount > 5 ? 'medium' : 'low',
      `${a.sideloadedCount} app(s) Play Store ke bahar se aaye`,
      apps.filter((x) => x.sideloaded).slice(0, 12).map((x) => x.name).join(', '),
      'Har sideloaded app ko pehchano. WhatsApp/Telegram/browser se aaya APK jo bank/KYC/update bolta ho — turant hatao.');
    if (a.unknownSourcesAllowed) this.add('Apps & malware', 'medium', '"Install unknown apps" globally allowed hai',
      'Purane Android par ye ek master switch hai.', 'Settings > Security me Unknown sources band karo.');
    if (a.playProtectVerifier === 'disabled') this.add('Apps & malware', 'high', 'Package verifier / Play Protect disabled lag raha hai',
      '', 'Play Store > Profile > Play Protect > on karo.');
    if (!a.flagged.length) this.add('Apps & malware', 'info', 'Koi app high-risk pattern par flag nahi hua',
      'Heuristic scan hai — "100% virus free" ka certificate koi tool nahi de sakta.', '');
    this.uidToPackage = {};
    for (const app of apps) if (app.uid) this.uidToPackage[app.uid] = app.name;
  }

  // ------------------------------------------------------------- system security
  async scanSecurity() {
    this.onProgress('System security: lock, proxy, DNS, certificates, VPN, root');
    const s = {};
    this.sections.security = s;

    this._item('security / lock screen');
    const lockDisabled = await this.setting('secure', 'lockscreen.disabled');
    const lockDump = await this.shFirst(['dumpsys lock_settings', 'dumpsys trust'], { timeoutMs: 12000 });
    let lockSet = null;
    if (lockDump.ok) {
      if (/CredentialType:\s*(PIN|PASSWORD|PATTERN)|mHasStrongAuth=true|hasCredential=true|isSecure=true/i.test(lockDump.output)) lockSet = true;
      else if (/CredentialType:\s*NONE|hasCredential=false|isSecure=false/i.test(lockDump.output)) lockSet = false;
    }
    if (lockDisabled === '1') lockSet = false;
    s.lockScreenSet = lockSet;
    if (lockSet === false) this.add('System security', 'high', 'Lock screen PIN/password/pattern nahi laga',
      'Phone khoya to sab kuch khula hai; encryption bhi kamzor ho jaati hai.', 'Settings > Security > Screen lock > 6-digit PIN ya password lagao.');
    else if (lockSet === null) this.untested('System security', 'Lock screen set hai ya nahi', 'is Android version/OEM par ADB se lock state reliably nahi milta — khud Settings > Security me dekho');

    s.developerOptions = (await this.setting('global', 'development_settings_enabled')) === '1';
    s.usbDebugging = (await this.setting('global', 'adb_enabled')) === '1';
    s.adbTcpPort = this.props['service.adb.tcp.port'] || '';
    if (s.adbTcpPort && s.adbTcpPort !== '-1' && s.adbTcpPort !== '0')
      this.add('System security', 'critical', `ADB over Wi-Fi/network ON hai (port ${s.adbTcpPort})`,
        'Same Wi-Fi par koi bhi phone ka shell le sakta hai agar authorization mili hui hai.',
        'Developer options me "Wireless debugging / ADB over network" turant band karo, phone restart karo.');
    if (s.usbDebugging) this.add('System security', 'low', 'USB debugging ON hai (is scan ke liye chahiye tha)',
      'Scan ke baad band karna best hai — public charging / unknown PC risk khatam.',
      'Scan khatam hone ke baad: Settings > Developer options > USB debugging OFF. "Revoke USB debugging authorizations" bhi dabao.');

    this._item('security / proxy aur private DNS');
    s.httpProxy = (await this.setting('global', 'http_proxy')) || '';
    if (s.httpProxy && s.httpProxy !== ':0') this.add('System security', 'high', 'Global HTTP proxy set hai',
      (this.showIdentifiers ? s.httpProxy : '(value masked — --show-identifiers se dekho)') + ' — saara traffic kisi beech wale server se ja sakta hai.',
      'Agar tumne nahi lagaya: Settings > Wi-Fi > network > Proxy = None, aur VPN/proxy apps check karo.');

    s.privateDnsMode = (await this.setting('global', 'private_dns_mode')) || '';
    const dnsHost = await this.setting('global', 'private_dns_specifier');
    s.privateDnsHost = dnsHost ? (this.showIdentifiers ? dnsHost : maskIdentifier(dnsHost)) : '';
    if (s.privateDnsMode === 'hostname' && dnsHost) this.add('System security', 'low', 'Custom Private DNS laga hai',
      s.privateDnsHost, 'Pehchante ho (jaise dns.google / one.one.one.one) to theek; anjaan DNS = nakli website risk, Automatic par rakho.');

    this._item('security / user CA certificates');
    const ca = await this.sh('ls /data/misc/user/0/cacerts-added', { timeoutMs: 8000 });
    if (ca.ok && ca.output.trim() && !/No such|Permission/i.test(ca.output)) {
      s.userCaCertificates = ca.output.trim().split('\n').filter(Boolean).length;
      if (s.userCaCertificates) this.add('System security', 'high', `${s.userCaCertificates} user CA certificate(s) installed`,
        'User CA = HTTPS traffic beech me padha ja sakta hai (mitm). Office/college ka ho sakta hai, ya malware ka.',
        'Settings > Security > Encryption & credentials > User credentials dekho; anjaan certificate hatao.');
    } else if (ca.ok) s.userCaCertificates = 0;
    else { s.userCaCertificates = null; this.untested('System security', 'User CA certificates', 'Android is folder ko ADB se padhne nahi deta (' + (ca.reason || 'permission') + ') — Settings > Security > User credentials me khud dekho'); }

    this._item('security / VPN, location, mock location');
    const conn = await this.sh('dumpsys connectivity', { timeoutMs: 15000 });
    s.vpnActive = conn.ok ? /TRANSPORT_VPN|type:\s*VPN|VPN.*CONNECTED/i.test(conn.output) : null;
    if (s.vpnActive) this.add('System security', 'low', 'VPN abhi active hai',
      'Saara traffic VPN provider se ja raha hai.', 'Apna bharosemand VPN hai to theek; free anjaan VPN banking ke time band rakho.');
    else if (s.vpnActive === null) this.untested('System security', 'VPN active hai ya nahi', conn.reason);

    s.locationMode = await this.setting('secure', 'location_mode');
    const mock = await this.shFirst(['appops query-op MOCK_LOCATION allow', 'cmd appops query-op MOCK_LOCATION allow'], { timeoutMs: 10000 });
    s.mockLocationApps = mock.ok ? [...new Set(mock.output.split(/\s+/).filter(isValidPackage))] : null;
    if (s.mockLocationApps && s.mockLocationApps.length) this.add('System security', 'low', 'Mock location allowed apps: ' + s.mockLocationApps.join(', '),
      '', 'Kaam nahi hai to Developer options > Mock location app = Nothing.');

    this._item('security / root ke nishaan');
    const su = await this.sh('ls -d /system/xbin/su /system/bin/su /sbin/su /system/app/Superuser.apk /data/adb/magisk 2>/dev/null', { timeoutMs: 8000 });
    s.rootBinaries = su.ok ? su.output.trim().split('\n').filter((l) => l.startsWith('/')) : [];
    if (s.rootBinaries.length) this.add('System security', 'high', 'Root ke nishaan mile: ' + s.rootBinaries.join(', '),
      'Rooted phone par app sandbox todi ja sakti hai; banking apps aksar block karte hain.',
      'Khud root nahi kiya tha to phone trusted nahi hai — stock firmware re-flash karwao.');

    const mounts = await this.sh('cat /proc/mounts', { timeoutMs: 8000 });
    if (mounts.ok) {
      const rw = mounts.output.split('\n').filter((l) => /\s\/(system|vendor|product)\s/.test(l) && /\srw[,\s]/.test(l));
      s.writableSystemPartitions = rw.map((l) => l.split(/\s+/)[1]);
      if (rw.length) this.add('System security', 'high', 'System partition writable (rw) mounted hai: ' + s.writableSystemPartitions.join(', '),
        'Stock phone par /system read-only hota hai.', 'Root/remount ke nishaan hain — stock firmware consider karo.');
    } else this.untested('System security', 'Writable system partitions', mounts.reason);

    s.defaultApps = {
      sms: (this.sections.apps || {}).defaultSmsApp || (await this.setting('secure', 'sms_default_application')) || '',
      keyboard: (this.sections.apps || {}).defaultInputMethod || '',
    };
    if (s.defaultApps.keyboard && !/google|samsung|android|swiftkey|gboard|microsoft|huawei|xiaomi|oppo|vivo|oneplus/i.test(s.defaultApps.keyboard))
      this.add('System security', 'medium', 'Anjaan keyboard app default hai: ' + s.defaultApps.keyboard,
        'Keyboard har password/OTP dekh sakta hai jo tum type karte ho.', 'Bharosemand keyboard (Gboard / phone ka apna) default rakho.');
  }

  // ------------------------------------------------------------- storage listing (shared)
  // v2: ADB shell legally jahan-jahan pahunch sakta hai, wo sab. Internal
  // storage, SD card, USB-OTG, doosre user profiles, /data/local/tmp.
  // /sdcard = /storage/emulated/0 = /storage/self/primary ek hi jagah hai —
  // alias skip + canonical path dedupe, warna har file apni hi duplicate
  // ban jaati.
  async discoverStorageRoots() {
    const roots = [{ path: '/sdcard', label: 'Internal storage (Download/DCIM/WhatsApp/Android/data/media/obb sab isme)' }];
    const aliasesSkipped = [];
    const safeEntry = (x) => /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(x) && !x.includes('..');
    const volumes = new Set();
    const r = await this.sh('ls /storage', { timeoutMs: 10000 });
    const entries = r.ok ? r.output.split(/\s+/).map((x) => x.trim()).filter(safeEntry) : [];
    for (const e of entries) {
      if (e === 'self') { aliasesSkipped.push('/storage/self/primary (= /sdcard, wahi jagah)'); continue; }
      if (e === 'emulated') {
        const u = await this.sh('ls /storage/emulated', { timeoutMs: 10000 });
        const users = u.ok ? u.output.split(/\s+/).map((x) => x.trim()).filter((x) => /^\d{1,3}$/.test(x)) : ['0'];
        for (const n of users) {
          if (n === '0') aliasesSkipped.push('/storage/emulated/0 (= /sdcard, wahi jagah)');
          else roots.push({ path: '/storage/emulated/' + n, label: `Doosra user/profile ${n} ki shared storage` });
        }
        continue;
      }
      volumes.add(e);
    }
    if (!volumes.size) {
      // Kuch OEM par ls /storage aadha dikhata hai — volume list se pooch lo.
      // (dumpsys mount jaan-boojh kar nahi: guard `mount` shabd ko hamesha rokta hai)
      const sm = await this.sh('sm list-volumes all', { timeoutMs: 15000 });
      if (sm.ok) for (const m of sm.output.matchAll(/\/storage\/([A-Za-z0-9][A-Za-z0-9._-]{0,63})\b/g))
        if (!['emulated', 'self'].includes(m[1]) && safeEntry(m[1])) volumes.add(m[1]);
    }
    for (const v of volumes)
      roots.push({
        path: '/storage/' + v,
        label: /^[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}$/.test(v) ? 'SD card' : /usb|otg/i.test(v) ? 'USB-OTG storage' : 'Extra storage volume',
      });
    roots.push({ path: '/data/local/tmp', label: 'ADB temp folder (yahan padi cheez aksar sideload/debug ki hoti hai)' });
    return { roots, aliasesSkipped };
  }

  _parseListing(output) {
    const files = [];
    for (const line of String(output || '').split('\n')) {
      // -rw-rw---- 1 1023 1023 123456 2026-01-02 12:34 /sdcard/Download/x.apk
      const m = line.match(/^[-dl][rwxstST-]{9}\s+\d+\s+\S+\s+\S+\s+(\d+)\s+(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2})\s+(\/(?:sdcard|storage|data)\/.*)$/);
      if (m) { files.push({ size: parseInt(m[1], 10), modified: m[2] + ' ' + m[3], path: canonicalDevicePath(m[4]) }); continue; }
      const m2 = line.match(/^[-dl][rwxstST-]{9}\s+.*?\s(\d+)\s+\w{3}\s+\d+\s+[\d:]+\s+(\/(?:sdcard|storage|data)\/.*)$/); // older toybox/busybox
      if (m2) files.push({ size: parseInt(m2[1], 10), modified: '', path: canonicalDevicePath(m2[2]) });
    }
    return files;
  }

  async listStorageFiles(scope) {
    // scope: 'full' | 'quick'. Cached per scan so files+duplicates share one walk.
    if (this._files && (this._files.scope === 'full' || this._files.scope === scope)) return this._files;
    const full = scope === 'full';
    const cap = this.maxFiles || (full ? 60000 : 8000);
    const discovered = full ? await this.discoverStorageRoots()
      : { roots: ['/sdcard/Download', '/sdcard/WhatsApp', '/sdcard/Telegram', '/sdcard/DCIM', '/sdcard/Documents']
          .map((p) => ({ path: p, label: 'Quick scan folder' })), aliasesSkipped: [] };
    const byPath = new Map(); // canonical path -> file (alias/overlap yahin marta hai)
    const areas = [];
    let overlapRemoved = 0, capped = false, lastReason = null;
    const add = (file) => {
      const old = byPath.get(file.path);
      if (old) { overlapRemoved++; if (old.size == null && file.size != null) byPath.set(file.path, file); return false; }
      byPath.set(file.path, file); return true;
    };

    for (const root of discovered.roots) {
      const remaining = cap - byPath.size;
      if (remaining <= 0) { capped = true; areas.push({ ...root, files: 0, status: 'cap ki wajah se scan nahi hua (--max-files badhao)' }); continue; }
      this._item(`${root.path} (files ki list le raha hu — sirf naam/size, koi file PC par copy nahi hogi)`);
      const r = await this.sh(`find ${root.path} -type f -exec ls -ln {} + 2>/dev/null | head -n ${remaining}`,
        { timeoutMs: 180000, maxBuffer: 32 * 1024 * 1024 });
      let found = this._parseListing(r.output);
      if (!found.length) {
        const plain = await this.sh(`find ${root.path} -type f 2>/dev/null | head -n ${remaining}`,
          { timeoutMs: 180000, maxBuffer: 32 * 1024 * 1024 });
        found = (plain.output || '').split('\n').map((x) => canonicalDevicePath(x.trim()))
          .filter((x) => /^\/(sdcard|storage|data)\//.test(x)).map((p) => ({ size: null, modified: '', path: p }));
        if (!found.length) lastReason = r.reason || plain.reason || lastReason;
      }
      let added = 0;
      for (const f of found) if (add(f)) added++;
      if (found.length >= remaining) capped = true;
      areas.push({ ...root, files: added, status: found.length ? 'scanned' : 'khali, unmounted, ya ADB ko permission nahi' });
      this._itemDone(found.length ? `${added} files` : 'khali / permission nahi', found.length ? undefined : 'warn');
    }

    // MediaStore cross-check: filesystem listing se jo choot gaya (scoped
    // storage ke kuch hisse), wo yahan naam/size ke saath mil sakta hai.
    // Sirf media files ki metadata — contacts/messages jaisi koi cheez nahi,
    // aur command fixed hai, bahar se kuch substitute nahi hota.
    let mediaStore = { status: full ? 'try nahi hua' : 'quick scan me skip', filesSeen: 0, extraFiles: 0 };
    if (full) {
      this._item('MediaStore (listing se chooti files ka cross-check)');
      const r = await this.sh(`content query --uri content://media/external/file --projection _data:_size:date_modified 2>/dev/null | head -n ${cap}`,
        { timeoutMs: 120000, maxBuffer: 32 * 1024 * 1024 });
      let seen = 0, extra = 0;
      for (const line of (r.output || '').split('\n')) {
        const m = line.match(/_data=(\/(?:sdcard|storage)\/.+?),\s*_size=(\d+)(?:,\s*date_modified=(\d+))?\s*$/);
        if (!m) continue;
        seen++;
        const modified = m[3] && Number(m[3]) > 0
          ? new Date(Number(m[3]) * 1000).toISOString().slice(0, 16).replace('T', ' ') : '';
        if (add({ size: parseInt(m[2], 10), modified, path: canonicalDevicePath(m[1].trim()), fromMediaStore: true })) extra++;
      }
      mediaStore = seen
        ? { status: 'scanned', filesSeen: seen, extraFiles: extra }
        : { status: 'nahi mila: ' + (r.reason || 'is Android/OEM par ADB ko MediaStore query nahi milti'), filesSeen: 0, extraFiles: 0 };
      if (!seen) this.untested('Files', 'MediaStore cross-check', mediaStore.status.replace('nahi mila: ', ''));
      this._itemDone(seen ? `${seen} files, ${extra} extra` : 'nahi mila', seen ? undefined : 'warn');
    }

    // Optional root mode: SIRF --root par, aur phone pehle se rooted ho tabhi.
    // Metadata (path/size/date) bas — database/message content kabhi nahi,
    // private files ka hash tak nahi, duplicates me bhi nahi jaatin.
    let rootInfo = { requested: this.rootMode, active: false, files: 0 };
    if (this.rootMode && full) {
      this._item('/data/data (root mode — phone par Magisk prompt aa sakta hai)');
      const id = await this.adb.rootShell(this.serial, 'id', { timeoutMs: 20000 });
      if (id.ok && /uid=0\b/.test(id.output)) {
        const rootCap = 20000;
        const r = await this.adb.rootShell(this.serial,
          `find /data/data -type f -exec ls -ln {} + 2>/dev/null | head -n ${rootCap}`,
          { timeoutMs: 180000, maxBuffer: 32 * 1024 * 1024 });
        let found = this._parseListing(r.output);
        if (!found.length) {
          const plain = await this.adb.rootShell(this.serial, `find /data/data -type f 2>/dev/null | head -n ${rootCap}`,
            { timeoutMs: 180000, maxBuffer: 32 * 1024 * 1024 });
          found = (plain.output || '').split('\n').map((x) => x.trim()).filter((x) => x.startsWith('/data/data/'))
            .map((p) => ({ size: null, modified: '', path: p }));
        }
        let added = 0;
        for (const f of found) if (add({ ...f, private: true })) added++;
        rootInfo = { requested: true, active: true, files: added, capped: found.length >= rootCap };
        areas.push({ path: '/data/data', label: 'App-private data (ROOT mode, sirf path/size — content kabhi nahi)', files: added, status: 'scanned (metadata only)' });
        if (rootInfo.capped) this.caps.push(`Root-mode /data/data listing capped at ${rootCap} files`);
        this._itemDone(`${added} files (sirf path/size)`);
      } else {
        rootInfo = { requested: true, active: false, files: 0,
          reason: 'su nahi mila ya permission nahi mili — phone rooted nahi hai, ya Magisk me shell ko allow nahi kiya. Normal scan aage badha; ye tool phone ko root nahi karta' };
        this.untested('Files', 'Root mode (/data/data)', rootInfo.reason);
        this._itemDone('su nahi mila — normal scan aage', 'warn');
      }
    }

    const files = [...byPath.values()];
    if (capped) this.caps.push(`Storage listing capped at ${cap} files — is se zyada files hain, report utna hi cover karta hai (--max-files ${cap * 2} se badhao)`);
    await this._buildAccessSection({ full, areas, aliasesSkipped: discovered.aliasesSkipped, mediaStore, rootInfo, files, overlapRemoved, cap });
    if (!files.length)
      return (this._files = { scope, files: [], error: lastReason || 'storage list nahi mili (scoped storage / permission / purana Android)', capped: false });
    return (this._files = { scope, files, error: null, capped, sizesKnown: files.some((f) => f.size != null), areas, mediaStore, rootInfo });
  }

  // "Permissions sach kya hai" — kya scan hua, kya band hai aur KYUN.
  async _buildAccessSection({ full, areas, aliasesSkipped, mediaStore, rootInfo, files, overlapRemoved, cap }) {
    const countUnder = (prefix) => files.filter((f) => f.path.startsWith(prefix)).length;
    const subAreas = [];
    if (full) {
      for (const [p, label] of [
        ['/sdcard/Android/data', 'Apps ke external data folders'],
        ['/sdcard/Android/media', 'Apps ke media folders (WhatsApp naye versions yahin)'],
        ['/sdcard/Android/obb', 'Game expansion files'],
        ['/sdcard/Download', 'Downloads'], ['/sdcard/DCIM', 'Camera'],
      ]) {
        const r = await this.sh(`ls ${p} 2>/dev/null | head -n 3`, { timeoutMs: 10000 });
        subAreas.push({ path: p, label, files: countUnder(p + '/'),
          status: r.ok && r.output.trim() ? 'scanned' : countUnder(p + '/') ? 'scanned' : 'khali hai ya is Android/OEM par ADB ko band hai' });
      }
    }
    const blocked = [];
    if (!rootInfo.active) blocked.push({
      path: '/data/data (har app ka private data: chats ke database, login tokens, settings)',
      reason: 'Android ka sandbox. Bina root ke KOI app ya tool — hum bhi nahi — ye nahi padh sakta, aur yahi phone ki sabse badi security hai. Phone pehle se rooted hai to --root se sirf path/size dikh sakta hai; ye tool phone ko root/exploit kabhi nahi karega',
    });
    blocked.push(
      { path: '/data/misc/keystore, lock screen aur fingerprint data', reason: 'Hardware-backed secure jagah. Root ke saath bhi asli keys/fingerprint nahi nikalte, aur nikalne ki koshish ye tool karta hi nahi' },
      { path: 'Doosre user/work profile ka app-private data', reason: 'Profile isolation — shared storage dikh sakti hai (upar areas me), private data nahi' },
      { path: 'Kuch apps ke scoped-storage hisse (Android 11+)', reason: 'Jo folder Android ne ADB shell ke liye band rakha, wo listing me nahi aata. MediaStore cross-check isiliye hai, lekin wo bhi sirf media files tak hai' },
    );
    this.sections.access = {
      note: 'ADB shell legally jahan pahunch sakta hai, wo poora scan hua. Neeche saaf likha hai kya mila, kya band hai aur kyun — "poora phone 100%" ka jhootha daava koi tool imaandari se nahi kar sakta.',
      mode: full ? 'deep (saari accessible storage)' : 'quick (sirf chune hue folders — poora chahiye to deep scan)',
      totalFilesSeen: files.length,
      fileCap: cap,
      aliasOverlapRemoved: overlapRemoved,
      aliasesSkipped,
      areasScanned: areas,
      importantSubAreas: subAreas,
      mediaStore,
      rootMode: rootInfo,
      areasBlocked: blocked,
      systemPartitions: '/system, /vendor, /product ke naam ADB ko aksar dikhte hain (read-only listing), lekin wo OS ki apni files hain — duplicate/malicious file scan me daalne se sirf noise aata, isliye scan nahi kiye. System ki health bootloader/SELinux/verified-boot/root-indicator checks se hoti hai (Security section)',
    };
  }

  async hashTool() {
    if (this._hashTool !== undefined) return this._hashTool;
    for (const t of ['sha256sum', 'md5sum']) {
      const r = await this.sh('command -v ' + t, { timeoutMs: 8000 });
      if (r.ok && r.output.trim()) return (this._hashTool = t);
    }
    const tb = await this.sh('toybox sha256sum --help', { timeoutMs: 8000 });
    if (tb.ok) return (this._hashTool = 'toybox sha256sum');
    return (this._hashTool = null);
  }

  // Hash files ON THE PHONE, in batches. Content kabhi PC par nahi aata.
  async hashFiles(paths, tool, label) {
    const hashes = {};
    const safe = paths.filter(isSafeDevicePath);
    const skipped = paths.length - safe.length;
    for (let i = 0; i < safe.length; i += 15) {
      const batch = safe.slice(i, i + 15);
      // Hash phone par batch me hota hai (tez); live line batch ki pehli file
      // dikhati hai, ho jaane par har file ki apni green line aati hai.
      this._item(batch[0], { verb: 'hashing', doneVerb: 'hashed', counter: `${i + 1}/${safe.length}` });
      const cmd = tool + ' ' + batch.map((p) => "'" + p + "'").join(' ') + ' 2>/dev/null';
      let r;
      try { r = await this.sh(cmd, { timeoutMs: 300000, maxBuffer: 4 * 1024 * 1024 }); }
      catch { r = { output: '' }; } // file gayab / device hila — batch skip, scan aage
      for (const line of (r.output || '').split('\n')) {
        const m = line.match(/^([0-9a-fA-F]{32,64})\s+\*?(\/.*)$/);
        if (m && batch.includes(m[2].trim())) hashes[m[2].trim()] = m[1].toLowerCase();
      }
      batch.forEach((p, k) => {
        if (k) this._item(p, { verb: 'hashing', doneVerb: 'hashed', counter: `${i + k + 1}/${safe.length}` });
        this._itemDone(hashes[p] ? '' : 'hash nahi mila', hashes[p] ? undefined : 'warn');
      });
    }
    return { hashes, skippedUnsafeNames: skipped };
  }

  // ------------------------------------------------------------- files
  async scanFiles() {
    this.onProgress('Files deep scan: APK, scripts, hidden, double-extension');
    const f = { note: 'Sirf metadata (naam/path/size/date) + phone par bana hash. Koi file, photo, message ya document PC par copy/open nahi hua.' };
    this.sections.files = f;
    const listing = await this.listStorageFiles(this.deep ? 'full' : 'quick');
    if (listing.error || !listing.files.length) {
      this.untested('Files', 'Storage file scan', listing.error || 'koi accessible file nahi mili');
      f.totalFiles = 0; return;
    }
    // Root-mode private files yahan analyse nahi hotin (sirf Access section me
    // count/path) — app ke andar ki .so/db files suspicious-list me noise hotin.
    const files = listing.files.filter((x) => !x.private);
    f.totalFiles = listing.files.length;
    f.publicFiles = files.length;
    if (listing.files.length !== files.length) f.privateFilesMetadataOnly = listing.files.length - files.length;
    f.capped = listing.capped;
    f.storageAreas = (listing.areas || []).map((a) => `${a.path}: ${a.files} files (${a.status})`);
    f.totalBytes = files.reduce((n, x) => n + (x.size || 0), 0);
    const ext = (p) => { const m = p.toLowerCase().match(/\.([a-z0-9]{1,8})$/); return m ? m[1] : ''; };
    const EXEC = new Set(['apk', 'xapk', 'apks', 'dex', 'elf', 'so', 'sh', 'bat', 'cmd', 'exe', 'msi', 'jar', 'js', 'vbs', 'ps1', 'bin', 'run', 'scr', 'com', 'dmg', 'deb']);
    const suspicious = [];
    for (let fi = 0; fi < files.length; fi++) {
      const file = files[fi];
      this._item(file.path, { counter: `${fi + 1}/${files.length}` });
      const name = file.path.split('/').pop();
      const e = ext(file.path);
      const flags = [];
      if (EXEC.has(e)) flags.push(e === 'apk' || e === 'xapk' || e === 'apks' ? 'APK file' : 'executable/script (.' + e + ')');
      if (/\.(jpg|jpeg|png|pdf|mp4|mp3|doc|docx|txt)\.(apk|exe|sh|js|jar|bat|scr)$/i.test(name)) flags.push('DOUBLE EXTENSION (photo/document ban kar chhupa executable)');
      if (/^\./.test(name) || /\/\.[^/]+\//.test(file.path.replace('/sdcard/.thumbnails', '/sdcard/thumbnails'))) flags.push('hidden file/folder');
      if (/(autorun|kyc|bank|refund|reward|gift|prize|customer[-_ ]?care|anydesk|teamviewer|quicksupport|aadhaar|pan[-_ ]?card|electricity|challan|loan|update[-_ ]?(app|now|karo)?\.apk)/i.test(name) && EXEC.has(e)) flags.push('scam-style naam (KYC/bank/refund/remote-access)');
      if (/\/(Download|WhatsApp|Telegram|SHAREit|Bluetooth)\//i.test(file.path) && (e === 'apk' || e === 'xapk')) flags.push('Download/WhatsApp/Telegram me APK');
      if (file.modified) {
        const days = Math.floor((this.now - new Date(file.modified.replace(' ', 'T'))) / 864e5);
        if (days <= 7 && EXEC.has(e)) flags.push(`pichhle ${Math.max(days, 0)} din me aaya`);
        file.ageDays = days;
      }
      const isSuspicious = flags.length && (EXEC.has(e) || flags.some((x) => x.includes('DOUBLE') || x.includes('hidden')));
      file.status = classifyFile(flags, isSuspicious);
      if (isSuspicious) suspicious.push({ ...file, name, flags });
      this._itemDone(`(${file.status})` + (file.status === 'secured' ? '' : ' ' + flags.join('; ')),
        statusSeverity(file.status));
    }
    suspicious.sort((x, y) => y.flags.length - x.flags.length || (y.size || 0) - (x.size || 0));
    f.suspiciousCount = suspicious.length;
    f.statusCounts = countStatuses(files);
    f.statusLegend = STATUS_LEGEND;
    f.suspicious = suspicious.slice(0, 200);
    if (suspicious.length > 200) this.caps.push(`Suspicious file list report me 200 tak dikhayi (${suspicious.length} mile)`);
    f.apkCount = files.filter((x) => /\.(apk|xapk|apks)$/i.test(x.path)).length;
    f.largest = [...files].filter((x) => x.size).sort((x, y) => y.size - x.size).slice(0, 15)
      .map((x) => ({ path: x.path, size: x.size, modified: x.modified }));
    f.hiddenCount = files.filter((x) => /\/\.[^/]+$/.test(x.path)).length;

    // Hash the worst offenders on-device so user can check VirusTotal manually.
    const tool = await this.hashTool();
    const toHash = f.suspicious.filter((x) => x.size == null || x.size <= 300 * 1024 * 1024).slice(0, this.deep ? 60 : 20);
    if (tool && toHash.length) {
      const { hashes, skippedUnsafeNames } = await this.hashFiles(toHash.map((x) => x.path), tool, 'Suspicious files');
      for (const x of f.suspicious) if (hashes[x.path]) x.hash = hashes[x.path];
      f.hashTool = tool;
      if (skippedUnsafeNames) f.hashSkipped = `${skippedUnsafeNames} file(s) ke naam me special characters the — safety ke liye un par command nahi chalaya`;
    } else if (toHash.length) this.untested('Files', 'Suspicious file hashes', 'phone par sha256sum/md5sum nahi mila (bahut purana Android)');

    const doubleExt = suspicious.filter((x) => x.flags.some((y) => y.includes('DOUBLE')));
    if (doubleExt.length) this.add('Files', 'critical', `${doubleExt.length} double-extension file(s) (photo ke bhesh me executable)`,
      doubleExt.slice(0, 8).map((x) => x.path).join('\n'),
      'Inhe kholo mat. Phone ke file manager se delete karo; jisne bheja use block/report karo.');
    const scam = suspicious.filter((x) => x.flags.some((y) => y.includes('scam-style')));
    if (scam.length) this.add('Files', 'high', `${scam.length} scam-style APK/executable (KYC/bank/refund/remote-access naam)`,
      scam.slice(0, 8).map((x) => x.path + (x.hash ? '  sha256:' + x.hash.slice(0, 16) + '…' : '')).join('\n'),
      'Bank/KYC kabhi APK nahi bhejta. Delete karo; install kiya tha to Apps section dekho aur bank password badlo.');
    else if (f.apkCount) this.add('Files', f.apkCount > 10 ? 'medium' : 'low', `${f.apkCount} APK file(s) storage me pade hain`,
      f.suspicious.filter((x) => /\.apk$/i.test(x.path)).slice(0, 8).map((x) => x.path).join('\n'),
      'Kaam ho gaya ho to APK delete kar do — pade-pade galti se install hote hain. Tool khud delete nahi karta.');
    const scripts = suspicious.filter((x) => /\.(sh|bat|exe|elf|dex|ps1|vbs|scr)$/i.test(x.path));
    if (scripts.length) this.add('Files', 'medium', `${scripts.length} script/executable file(s) storage me`,
      scripts.slice(0, 8).map((x) => x.path).join('\n'), 'Pehchante nahi ho to delete karo.');
    if (!(listing.rootInfo && listing.rootInfo.active))
      this.untested('Files', 'App-private data (/data/data)',
        'Bina root ke Android kisi ko bhi ye nahi padhne deta — ye security feature hai. Phone pehle se rooted hai to --root se sirf path/size dikh sakta hai; ye tool root/exploit use nahi karta. Poora sach Access section me hai');
  }

  // ------------------------------------------------------------- duplicates
  // Teen category, saaf alag (v2):
  //  1. EXACT — content bilkul same (poora hash), naam/folder kuch bhi ho
  //  2. SIMILAR NAME — naam lagbhag same; content same / alag / mixed label hota hai
  //  3. SIMILAR CONTENT — tukdon ke hash zyadatar match (trim/edit ki hui copy)
  // Delete kabhi nahi. Content PC par kabhi nahi — saara hashing phone par.
  async scanDuplicates(opts = {}) {
    const minSize = opts.minSize != null ? opts.minSize : 100 * 1024;
    const full = !!opts.full;
    const similarEnabled = opts.similar != null ? !!opts.similar : this.deep;
    this.onProgress('Duplicate files: exact (content), similar naam, similar content');
    const d = {
      minSizeBytes: minSize,
      note: 'READ-ONLY: tool kuch delete nahi karta. Sirf naam/path/size/hash dekha gaya, file ka content PC par kabhi nahi aaya. Kaunsi copy rakhni hai ye tum decide karo.',
      categories: '1) Exact duplicates = content bilkul same, naam chahe alag ho. 2) Similar naam = naam lagbhag same, content same ya alag — label padho. 3) Similar content = zyadatar tukde same (trim/edit wali copy), khud verify karo.',
      groups: [], totalWastedBytes: 0, confirmed: true,
      similarNames: [], similarContent: { pairs: [] },
    };
    this.sections.duplicates = d;
    const listing = await this.listStorageFiles(full || this.deep ? 'full' : 'quick');
    if (listing.error || !listing.files.length) { this.untested('Duplicates', 'Duplicate files', listing.error || 'storage accessible nahi'); return d; }
    if (!listing.sizesKnown) { this.untested('Duplicates', 'Duplicate files', 'is Android version par file sizes list nahi ho paaye, isliye duplicate grouping possible nahi'); return d; }
    // Root-mode private files duplicates me kabhi nahi: unka hash tak nahi banta.
    const publicFiles = listing.files.filter((f) => !f.private);
    const eligible = publicFiles.filter((f) => f.size && f.size >= minSize);
    const tool = await this.hashTool();
    const hashes = {}; // path -> poora hash (teenon category share karti hain)
    const isNoise = (p) => /\/(cache|Cache|\.thumbnails|thumbnails|\.trash|Trash)\//.test(p);

    // ---- 1. EXACT: same size -> phone par poora hash. Naam matter nahi karta.
    const bySize = new Map();
    for (const file of eligible) {
      if (!bySize.has(file.size)) bySize.set(file.size, []);
      bySize.get(file.size).push(file);
    }
    let candidates = [...bySize.entries()].filter(([, v]) => v.length > 1)
      .map(([size, v]) => ({ size, files: v, potentialWaste: size * (v.length - 1) }))
      .sort((x, y) => y.potentialWaste - x.potentialWaste);
    d.sameSizeGroups = candidates.length;
    d.candidateFiles = candidates.reduce((n, c) => n + c.files.length, 0);

    const finishExact = (groups, confirmed, how) => {
      d.confirmed = confirmed; d.method = how;
      d.groups = groups.map((g) => ({
        names: [...new Set(g.files.map((x) => x.path.split('/').pop()))],
        differentNames: new Set(g.files.map((x) => x.path.split('/').pop())).size > 1,
        sizeBytes: g.size, sizeHuman: humanBytes(g.size), count: g.files.length,
        wastedBytes: g.size * (g.files.length - 1), wastedHuman: humanBytes(g.size * (g.files.length - 1)),
        hash: g.hash || null,
        cacheOrThumbnailNoise: g.files.every((x) => isNoise(x.path)),
        paths: g.files.map((x) => x.path),
        suggestion: 'Ek copy rakho (sabse saaf folder wali, jaise DCIM/Pictures), baaki khud phone ke file manager se delete karo. WhatsApp/Telegram wali copy aam tor par extra hoti hai.',
      })).sort((x, y) => y.wastedBytes - x.wastedBytes);
      d.totalWastedBytes = d.groups.reduce((n, g) => n + g.wastedBytes, 0);
      d.totalWastedHuman = humanBytes(d.totalWastedBytes);
      d.duplicateFiles = d.groups.reduce((n, g) => n + g.count - 1, 0);
      if (d.groups.length) this.add('Duplicates', 'info',
        `${d.groups.length} ${confirmed ? 'confirmed duplicate' : 'possible duplicate'} group(s) — ${d.totalWastedHuman} waste ho raha hai`,
        d.groups.slice(0, 5).map((g) => `${g.names.join(' / ')} × ${g.count} (${g.sizeHuman} each, waste ${g.wastedHuman})`).join('\n'),
        'Report ke Duplicates section me har group ke saare path hain. Tool delete nahi karega — khud decide karke phone se hatao.');
      else this.add('Duplicates', 'info', `${humanBytes(minSize)} se badi koi exact duplicate file nahi mili`, '', '');
    };

    if (!tool) {
      // Honest fallback: same size + similar name only, clearly NOT confirmed.
      const groups = [];
      for (const c of candidates) {
        const byName = new Map();
        for (const file of c.files) {
          const n = normalizeStem(file.path.split('/').pop());
          if (!byName.has(n)) byName.set(n, []);
          byName.get(n).push(file);
        }
        for (const v of byName.values()) if (v.length > 1) groups.push({ size: c.size, files: v });
      }
      this.untested('Duplicates', 'Hash-confirmed duplicates', 'phone par sha256sum/md5sum nahi hai (bahut purana Android) — neeche wale sirf same-size + same-name "possible duplicates" hain, delete karne se pehle khud khol kar confirm karo');
      finishExact(groups, false, 'same size + same name (no hash tool on phone) — POSSIBLE duplicates only');
    } else {
      // Cap hashing work: biggest waste first, so a cap still shows what matters.
      const hashCap = full ? 2000 : 500;
      const toHash = [], used = [];
      for (const c of candidates) {
        if (toHash.length + c.files.length > hashCap && used.length) break;
        used.push(c); toHash.push(...c.files.map((x) => x.path));
      }
      if (used.length < candidates.length) {
        d.capped = `Hashing capped: ${candidates.length} same-size groups me se sabse bade ${used.length} check hue (${toHash.length} files). Poora chahiye to: droid-scanner duplicates`;
        this.caps.push(d.capped);
      }
      candidates = used;
      const res = await this.hashFiles(toHash, tool, 'Duplicates (exact)');
      Object.assign(hashes, res.hashes);
      if (res.skippedUnsafeNames) d.skippedUnsafeNames = res.skippedUnsafeNames + ' file(s) ke naam me special characters the — safety ke liye hash nahi kiya';
      const groups = [];
      for (const c of candidates) {
        const byHash = new Map();
        for (const file of c.files) {
          const hash = hashes[file.path];
          if (!hash) continue;
          if (!byHash.has(hash)) byHash.set(hash, []);
          byHash.get(hash).push(file);
        }
        for (const [hash, v] of byHash) if (v.length > 1) groups.push({ size: c.size, files: v, hash });
      }
      finishExact(groups, true, tool + ' computed on the phone itself (content never copied to PC); naam alag ho tab bhi pakda jaata hai');
    }

    // ---- 2. SIMILAR NAME: (1)/Copy/_1/WhatsApp suffix hata kar, phir
    // chhoti spelling-galti (edit distance) bhi.
    d.similarNames = await this._similarNames(eligible, hashes, tool, isNoise);
    if (d.similarNames.length) this.add('Duplicates', 'info',
      `${d.similarNames.length} similar-naam group(s) (content same/alag report me label hai)`,
      d.similarNames.slice(0, 5).map((g) => `${g.names.slice(0, 3).join(' / ')} — ${g.contentLabel}`).join('\n'),
      'Jahan "content ALAG" likha hai wahan bina khole delete mat karna — naam same hone ka matlab file same nahi.');

    // ---- 3. SIMILAR CONTENT: chunk fingerprints, phone par hi.
    d.similarContent = similarEnabled
      ? await this._similarContent(eligible, hashes, tool, { full: full || !!opts.similarFull, minSize, isNoise })
      : { pairs: [], skipped: true, reason: 'Is run me similar-content check nahi chalaya (time lagta hai). Chahiye to: droid-scanner duplicates --similar, ya deep scan' };
    if (d.similarContent.pairs.length) this.add('Duplicates', 'info',
      `${d.similarContent.pairs.length} similar-content jodi(yan) — trim/edit ki hui copies lagti hain`,
      d.similarContent.pairs.slice(0, 5).map((p) => `${p.similarityPercent}% same: ${p.a.path}  ~  ${p.b.path}`).join('\n'),
      'Ye exact duplicate NAHI hain. Dono khol kar khud verify karo, phir jo nahi chahiye use hatao.');
    return d;
  }

  async _similarNames(eligible, hashes, tool, isNoise) {
    const items = eligible.map((f) => {
      const name = f.path.split('/').pop();
      return { file: f, name, stem: normalizeStem(name), ext: splitName(name).ext };
    }).filter((x) => x.stem.length >= 4);
    // Union-find: exact normalised naam bhi jode, near-naam bhi.
    const parent = items.map((_, i) => i);
    const find = (i) => (parent[i] === i ? i : (parent[i] = find(parent[i])));
    const union = (a, b) => { parent[find(a)] = find(b); };
    const byStem = new Map();
    items.forEach((x, i) => {
      if (!byStem.has(x.stem)) byStem.set(x.stem, []);
      byStem.get(x.stem).push(i);
    });
    for (const idxs of byStem.values()) for (let k = 1; k < idxs.length; k++) union(idxs[0], idxs[k]);
    // Near-name sirf chhote buckets me (same extension + shuru ke 3 akshar),
    // warna 30000 files par pair-check kabhi khatam nahi hoga.
    const buckets = new Map();
    items.forEach((x, i) => {
      if (x.stem.length < 8) return;
      const key = x.ext + '|' + x.stem.slice(0, 3);
      if (!buckets.has(key)) buckets.set(key, []);
      buckets.get(key).push(i);
    });
    let bucketsSkipped = 0;
    for (const idxs of buckets.values()) {
      if (idxs.length > 300) { bucketsSkipped++; continue; } // IMG 2026 jaisi bheed
      for (let a = 0; a < idxs.length; a++) for (let b = a + 1; b < idxs.length; b++) {
        const x = items[idxs[a]], y = items[idxs[b]];
        // IMG_1001 vs IMG_1002 sirf number me alag hai — wo agli photo hai,
        // spelling-galti nahi. Number-only farq ko near-naam kabhi mat mano.
        const numberOnly = x.stem.replace(/\d+/g, '#') === y.stem.replace(/\d+/g, '#');
        if (x.stem !== y.stem && !numberOnly && editDistance(x.stem, y.stem, 2) <= 2) union(idxs[a], idxs[b]);
      }
    }
    if (bucketsSkipped) this.caps.push(`Similar-naam spelling check: ${bucketsSkipped} bahut bade naam-bucket skip hue (exact similar naam phir bhi mile)`);

    const grouped = new Map();
    items.forEach((x, i) => {
      const r = find(i);
      if (!grouped.has(r)) grouped.set(r, []);
      grouped.get(r).push(x);
    });
    let groups = [...grouped.values()].filter((g) => g.length > 1)
      .sort((a, b) => b.reduce((n, x) => n + x.file.size, 0) - a.reduce((n, x) => n + x.file.size, 0));

    // Same-size wale jin ka hash exact-step me nahi aaya (cap), unka ab kar lo
    // taaki label sach bole. Alag size = content pakka alag, hash ki zaroorat nahi.
    if (tool) {
      const need = [];
      for (const g of groups) {
        const sizes = new Map();
        for (const x of g) sizes.set(x.file.size, (sizes.get(x.file.size) || 0) + 1);
        for (const x of g) if (sizes.get(x.file.size) > 1 && !hashes[x.file.path]) need.push(x.file.path);
      }
      if (need.length) Object.assign(hashes, (await this.hashFiles(need.slice(0, 200), tool, 'Similar naam')).hashes);
    }

    const label = (g) => {
      const known = g.map((x) => hashes[x.file.path]).filter(Boolean);
      const hashCounts = new Map();
      for (const h of known) hashCounts.set(h, (hashCounts.get(h) || 0) + 1);
      const hasDupSubset = [...hashCounts.values()].some((n) => n > 1);
      const allKnown = known.length === g.length;
      if (allKnown && hashCounts.size === 1)
        return ['same-content', 'Content BILKUL SAME hai (confirmed duplicate)', 'Ek copy rakho, baaki khud hata sakte ho.'];
      if (hasDupSubset)
        return ['mixed', 'MIXED: kuch copies bilkul same hain, kuch alag file hain', 'Exact duplicates wale section se same wali pehchano; alag wali bina khole mat hatao.'];
      if (new Set(g.map((x) => x.file.size)).size > 1 || (allKnown && hashCounts.size === g.length))
        return ['different-content', 'Naam similar hai lekin content ALAG hai', 'Bina khole delete MAT karo — ye alag files hain, bas naam milta-julta hai.'];
      return ['unconfirmed', 'Content confirm nahi ho paaya (hash nahi mila)', 'Khol kar khud dekho, phir decide karo.'];
    };
    if (groups.length > 100) { this.caps.push(`Similar-naam groups report me sabse bade 100 dikhaye (${groups.length} mile)`); groups = groups.slice(0, 100); }
    return groups.map((g) => {
      const [status, contentLabel, suggestion] = label(g);
      return {
        names: [...new Set(g.map((x) => x.name))],
        normalisedName: g[0].stem,
        extensions: [...new Set(g.map((x) => x.ext).filter(Boolean))],
        count: g.length, contentStatus: status, contentLabel, suggestion,
        totalBytes: g.reduce((n, x) => n + x.file.size, 0),
        totalHuman: humanBytes(g.reduce((n, x) => n + x.file.size, 0)),
        cacheOrThumbnailNoise: g.every((x) => isNoise(x.file.path)),
        files: g.map((x) => ({ path: x.file.path, sizeBytes: x.file.size, sizeHuman: humanBytes(x.file.size), modified: x.file.modified || '' })),
      };
    });
  }

  // Ek file ke tukdon ke hash, phone par hi: tail se offset par jao, head se
  // 64 KB lo, hash karo. `dd` jaan-boojh kar use NAHI hota — guard use hamesha
  // rokta hai, taaki likhne wala koi raasta code me ho hi na.
  async _chunkFingerprint(file, tool) {
    if (!isSafeDevicePath(file.path)) return null;
    const offsets = chunkOffsets(file.size);
    const cmd = offsets.map((o) => `tail -c +${o + 1} '${file.path}' 2>/dev/null | head -c ${CHUNK_BYTES} | ${tool}`).join('; ');
    let r;
    try { r = await this.sh(cmd, { timeoutMs: 120000, maxBuffer: 1024 * 1024 }); } catch { return null; }
    const found = [...String(r.output || '').matchAll(/^([0-9a-fA-F]{32,64})\b/gm)].map((m) => m[1].toLowerCase());
    if (found.length !== offsets.length) return null;
    return new Map(offsets.map((o, i) => [o, found[i]]));
  }

  async _similarContent(eligible, hashes, tool, { full, minSize, isNoise }) {
    const note = 'Tukdon (chunks) ke hash se andaza hai: trim ki hui video, thoda edit kiya document, aakhir me kuch juda hua file pakda jaata hai. LIMIT: resize/recompress ki hui photo aur re-encode ki hui video ke tukde bilkul badal jaate hain, wo yahan NAHI dikhegi. Wo pakadne ke liye photos PC par copy karni padti (perceptual matching) — privacy ke liye ye tool wo karta hi nahi.';
    if (!tool) {
      this.untested('Duplicates', 'Similar content (chunk fingerprints)', 'phone par sha256sum/md5sum nahi hai (bahut purana Android)');
      return { pairs: [], note, untested: true };
    }
    const min = Math.max(minSize, 256 * 1024);
    const byExt = new Map();
    for (const f of eligible) {
      const ext = splitName(f.path.split('/').pop()).ext;
      if (!ext || f.size < min || isNoise(f.path) || !isSafeDevicePath(f.path)) continue;
      if (!byExt.has(ext)) byExt.set(ext, []);
      byExt.get(ext).push(f);
    }
    // Candidate sirf wo jinke size ke aas-paas (±15%) usi type ki doosri file ho.
    const candidateSet = new Set();
    for (const files of byExt.values()) {
      files.sort((a, b) => a.size - b.size);
      // i+60 tak hi: hazaaron ek-jaisi-size photos hon to poora pair-loop
      // scan ko latka deta. Candidate hone ke liye ek padosi hi kaafi hai.
      for (let i = 0; i < files.length; i++)
        for (let j = i + 1; j < files.length && j <= i + 60 && files[j].size <= files[i].size * 1.15; j++) {
          candidateSet.add(files[i]); candidateSet.add(files[j]);
        }
    }
    let candidates = [...candidateSet].sort((a, b) => b.size - a.size);
    const cap = full ? 300 : 80;
    let capped = null;
    if (candidates.length > cap) {
      capped = `Similar-content: ${candidates.length} candidate files me se sabse badi ${cap} check hui. Zyada chahiye to: droid-scanner duplicates --similar`;
      this.caps.push(capped);
      candidates = candidates.slice(0, cap);
    }
    const prints = new Map();
    let failed = 0;
    for (let i = 0; i < candidates.length; i++) {
      this._item(candidates[i].path + ' (similar content — tukdon ka hash)', { counter: `${i + 1}/${candidates.length}` });
      const fp = await this._chunkFingerprint(candidates[i], tool);
      if (fp) prints.set(candidates[i].path, fp); else failed++;
      this._itemDone(fp ? '' : 'chunk hash nahi bana', fp ? undefined : 'warn');
    }
    if (candidates.length && !prints.size) {
      this.untested('Duplicates', 'Similar content (chunk fingerprints)', 'is Android ke tail/head se chunk hash nahi bana (purana toybox/OEM farq)');
      return { pairs: [], note, untested: true, candidates: candidates.length };
    }
    const pairs = [];
    for (const files of byExt.values()) {
      const list = files.filter((f) => prints.has(f.path)).sort((a, b) => a.size - b.size);
      for (let i = 0; i < list.length; i++) for (let j = i + 1; j < list.length && list[j].size <= list[i].size * 1.15; j++) {
        const a = list[i], b = list[j];
        if (hashes[a.path] && hashes[a.path] === hashes[b.path]) continue; // exact duplicate pehle se hai
        const sim = chunkSimilarity(prints.get(a.path), prints.get(b.path));
        if (!sim || sim.percent < 50) continue;
        pairs.push({
          similarityPercent: sim.percent,
          chunksMatched: `${sim.matched}/${sim.common} tukde bilkul same`,
          a: { path: a.path, sizeBytes: a.size, sizeHuman: humanBytes(a.size) },
          b: { path: b.path, sizeBytes: b.size, sizeHuman: humanBytes(b.size) },
          suggestion: 'Exact duplicate nahi hai — trim/edit wali copy lagti hai. Dono khol kar khud verify karo, phir jo nahi chahiye use hatao.',
        });
      }
    }
    pairs.sort((x, y) => y.similarityPercent - x.similarityPercent || y.a.sizeBytes - x.a.sizeBytes);
    return {
      pairs: pairs.slice(0, 100), note,
      candidates: candidates.length, fingerprinted: prints.size,
      ...(failed ? { fingerprintFailed: failed } : {}),
      ...(capped ? { capped } : {}),
      ...(pairs.length > 100 ? { pairsCapped: `Report me 100 jodiyan dikhayi (${pairs.length} mili)` } : {}),
    };
  }

  // ------------------------------------------------- background, usage & battery
  async scanActivity() {
    this.onProgress('Background activity, usage aur battery drain ki wajah');
    const act = {
      note: 'Usage/battery data sirf is PC par rehta hai, kahin upload nahi hota. App ke naam aur time hain — koi message/photo/content nahi. Batterystats ke number Android ke ESTIMATE hain, meter reading nahi.',
      backgroundServices: [], processes: [], wakelocks: [], topUsage: [], topCpu: [], topRam: [],
      topStorage: [], topNetwork: [], batteryCauses: [],
    };
    this.sections.activity = act;
    const pkgOf = (uid) => (this.uidToPackage || {})[uid] || null;

    // Foreground app abhi
    this._item('background / abhi screen par kya hai');
    const activities = await this.sh('dumpsys activity activities', { timeoutMs: 20000 });
    if (activities.ok) {
      const m = activities.output.match(/(?:topResumedActivity|mResumedActivity|ResumedActivity)[:= ]+.*?([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)\//);
      act.foregroundApp = m ? m[1] : '';
    }

    // Background services + kitni der se
    this._item('background / services, kitni der se');
    const services = await this.sh('dumpsys activity services', { timeoutMs: 25000 });
    if (services.ok && /ServiceRecord/.test(services.output)) {
      for (const block of services.output.split(/\*\s*ServiceRecord/).slice(1)) {
        const m = block.match(/u\d+\s+([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)\/(\S+?)[}\s]/);
        if (!m) continue;
        const created = (block.match(/createTime=(-?[\w.]+)/) || [])[1];
        const last = (block.match(/lastActivity=(-?[\w.]+)/) || [])[1];
        const ms = parseAndroidElapsed(created);
        act.backgroundServices.push({
          package: m[1], service: m[2],
          runningFor: ms != null ? formatDuration(ms) : 'duration is Android version par report nahi hoti',
          runningMs: ms, lastActivityAgo: parseAndroidElapsed(last) != null ? formatDuration(parseAndroidElapsed(last)) : null,
          foregroundService: /isForeground=true|foregroundId=\d+/.test(block) && !/foregroundId=0\b/.test(block),
        });
      }
      act.backgroundServices.sort((x, y) => (y.runningMs || 0) - (x.runningMs || 0));
      act.backgroundServiceCount = act.backgroundServices.length;
      act.backgroundServices = act.backgroundServices.slice(0, 60);
    } else this.untested('Background & battery', 'Background services list', services.reason || 'dumpsys activity services is version par khali/alag format me aaya');

    // Processes + elapsed
    this._item('background / processes');
    const ps = await this.shFirst(['ps -A -o PID,ELAPSED,NAME', 'ps -A -o PID,ETIME,NAME', 'ps -A', 'ps'], { timeoutMs: 15000 });
    if (ps.ok) {
      for (const line of ps.output.split('\n').slice(1)) {
        const t = line.trim(); if (!t) continue;
        let m = t.match(/^(\d+)\s+(\d+(?:-\d+)?:\d{2}:\d{2}|\d+:\d{2})\s+(\S+)$/);
        if (m) { act.processes.push({ pid: m[1], name: m[3], runningFor: psElapsed(m[2]), runningMs: psElapsedMs(m[2]) }); continue; }
        const parts = t.split(/\s+/);
        const name = parts[parts.length - 1];
        if (name && parts.length >= 4) act.processes.push({ pid: parts[1] || '', name, runningFor: 'duration is Android version ke ps me nahi milti', runningMs: null });
      }
      act.processCount = act.processes.length;
      act.appProcesses = act.processes.filter((p) => /^[A-Za-z][\w]*(\.[\w]+)+/.test(p.name));
      act.processes = [...act.processes].sort((x, y) => (y.runningMs || 0) - (x.runningMs || 0)).slice(0, 60);
    } else this.untested('Background & battery', 'Running processes', ps.reason);
    this._psOutput = ps.ok ? ps.output : '';

    // Wakelocks — phone ko sone kaun nahi de raha
    this._item('background / wakelocks');
    const power = await this.sh('dumpsys power', { timeoutMs: 15000 });
    if (power.ok) {
      for (const m of power.output.matchAll(/(\w+_WAKE_LOCK)\s+'([^']+)'([^\n]*)/g)) {
        const uid = (m[3].match(/uid=(\d+)/) || [])[1];
        const acq = (m[3].match(/ACQ=(-?[\w.]+)/) || [])[1];
        const ms = parseAndroidElapsed(acq);
        act.wakelocks.push({ type: m[1], name: m[2], package: uid ? pkgOf(parseInt(uid, 10)) : (isValidPackage(m[2].split(/[:/]/)[0]) ? m[2].split(/[:/]/)[0] : null),
          heldFor: ms != null ? formatDuration(ms) : null, heldMs: ms });
      }
      act.wakelocks.sort((x, y) => (y.heldMs || 0) - (x.heldMs || 0));
      act.screenOnNow = /mWakefulness=Awake/.test(power.output);
    } else this.untested('Background & battery', 'Wakelocks', power.reason);

    this._item('background / scheduled jobs aur alarms');
    const jobs = await this.sh('dumpsys jobscheduler', { timeoutMs: 15000 });
    if (jobs.ok) {
      const counts = {};
      for (const m of jobs.output.matchAll(/JOB\s+#\S+:\s+([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)\//g)) counts[m[1]] = (counts[m[1]] || 0) + 1;
      act.scheduledJobs = Object.entries(counts).map(([p, n]) => ({ package: p, jobs: n })).sort((x, y) => y.jobs - x.jobs).slice(0, 15);
      act.scheduledJobTotal = Object.values(counts).reduce((n, x) => n + x, 0);
    } else this.untested('Background & battery', 'Scheduled background jobs', jobs.reason || 'jobscheduler dump accessible nahi');

    const alarms = await this.sh('dumpsys alarm', { timeoutMs: 15000 });
    if (alarms.ok) {
      const counts = {};
      for (const m of alarms.output.matchAll(/Alarm\{[^}]*\s([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)\s/g)) counts[m[1]] = (counts[m[1]] || 0) + 1;
      act.alarms = Object.entries(counts).map(([p, n]) => ({ package: p, alarms: n })).sort((x, y) => y.alarms - x.alarms).slice(0, 15);
    } else this.untested('Background & battery', 'Wake-up alarms', alarms.reason);

    // Hamesha-chalne wali powerful cheezein (apps section se cross-ref)
    const appsSec = this.sections.apps || {};
    act.alwaysOn = {
      accessibility: appsSec.accessibilityServices || [],
      notificationListeners: appsSec.notificationListeners || [],
      deviceAdmins: appsSec.deviceAdmins || [],
      vpnActive: (this.sections.security || {}).vpnActive != null ? this.sections.security.vpnActive : null,
    };

    // Sabse zyada use: usage stats
    this._item('usage / sabse zyada use hone wale apps');
    const usage = await this.sh('dumpsys usagestats', { timeoutMs: 25000, maxBuffer: 16 * 1024 * 1024 });
    if (usage.ok && /package=/.test(usage.output)) {
      const best = {};
      for (const m of usage.output.matchAll(/package=([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)([^\n]*(?:\n(?!\s*package=)[^\n]*){0,2})/g)) {
        const chunk = m[2] || '';
        const t = chunk.match(/totalTime(?:InForeground|Foreground|Visible)?[=:\s]+"?(-?[\w.]+)"?/);
        const ms = t ? (/^\d+$/.test(t[1]) ? parseInt(t[1], 10) : parseAndroidElapsed(t[1])) : null;
        if (ms == null || ms <= 0) continue;
        const launches = chunk.match(/(?:mLaunchCount|launchCount|appLaunchCount)[=:\s]+(\d+)/);
        const last = chunk.match(/lastTimeUsed[=:\s]+"?([^"\n]+?)"?(?:\s+\w+=|\s*$)/);
        if (!best[m[1]] || ms > best[m[1]].foregroundMs)
          best[m[1]] = { package: m[1], foregroundMs: ms, foregroundTime: formatDuration(ms),
            launches: launches ? parseInt(launches[1], 10) : null, lastUsed: last ? last[1].trim().slice(0, 40) : null };
      }
      act.topUsage = Object.values(best).sort((x, y) => y.foregroundMs - x.foregroundMs).slice(0, 10);
      if (!act.topUsage.length) this.untested('Background & battery', 'App usage time', 'usagestats aaya lekin is OEM/version ka format parse nahi hua — number invent nahi kiye');
    } else this.untested('Background & battery', 'App usage time (sabse zyada use hone wale apps)', usage.reason || 'usagestats ADB ko nahi mila (purana Android / OEM restriction)');

    // CPU hogs
    this._item('usage / CPU, RAM, storage, network');
    const cpu = await this.sh('dumpsys cpuinfo', { timeoutMs: 20000 });
    if (cpu.ok) {
      for (const m of cpu.output.matchAll(/^\s*(\d+(?:\.\d+)?)%\s+\d+\/(\S+?):\s*(.*)$/gm)) {
        const name = m[2].replace(/:.*$/, '');
        act.topCpu.push({ process: name, cpuPercent: parseFloat(m[1]), detail: m[3].trim().slice(0, 80) });
      }
      act.topCpu = act.topCpu.sort((x, y) => y.cpuPercent - x.cpuPercent).slice(0, 10);
      const total = cpu.output.match(/(\d+(?:\.\d+)?)%\s+TOTAL/);
      act.cpuTotalPercent = total ? parseFloat(total[1]) : null;
      if (!act.topCpu.length) this.untested('Background & battery', 'Top CPU apps', 'cpuinfo format is version par parse nahi hua');
    } else this.untested('Background & battery', 'Top CPU apps', cpu.reason);

    // RAM hogs
    const meminfo = await this.sh('dumpsys meminfo', { timeoutMs: 25000 });
    if (meminfo.ok) {
      for (const m of meminfo.output.matchAll(/^\s*([\d,]+)K:\s+(\S+)\s+\(pid\s+\d+\)/gm))
        act.topRam.push({ process: m[2], ramBytes: parseInt(m[1].replace(/,/g, ''), 10) * 1024 });
      act.topRam = act.topRam.sort((x, y) => y.ramBytes - x.ramBytes).slice(0, 10)
        .map((x) => ({ ...x, ramHuman: humanBytes(x.ramBytes) }));
      if (!act.topRam.length) this.untested('Background & battery', 'Top RAM apps', 'meminfo me per-process list is version par nahi mili');
    } else this.untested('Background & battery', 'Top RAM apps', meminfo.reason);

    // Storage per app
    const disk = await this.sh('dumpsys diskstats', { timeoutMs: 20000 });
    if (disk.ok) {
      const names = (disk.output.match(/Package Names:\s*\[([^\]]*)\]/) || [])[1];
      const sizes = (disk.output.match(/App Sizes:\s*\[([^\]]*)\]/) || [])[1];
      const dataSizes = (disk.output.match(/User Data Sizes:\s*\[([^\]]*)\]/) || [])[1];
      if (names && sizes) {
        const n = names.split(',').map((x) => x.trim().replace(/^"|"$/g, ''));
        const s = sizes.split(',').map((x) => parseInt(x, 10) || 0);
        const dd = dataSizes ? dataSizes.split(',').map((x) => parseInt(x, 10) || 0) : [];
        act.topStorage = n.map((p, i) => ({ package: p, appBytes: s[i] || 0, dataBytes: dd[i] || 0, totalBytes: (s[i] || 0) + (dd[i] || 0) }))
          .filter((x) => isValidPackage(x.package)).sort((x, y) => y.totalBytes - x.totalBytes).slice(0, 10)
          .map((x) => ({ ...x, totalHuman: humanBytes(x.totalBytes) }));
      }
      if (!act.topStorage.length) this.untested('Background & battery', 'Per-app storage', 'diskstats me per-app sizes is version/OEM par nahi aaye — Settings > Storage me dekho');
    } else this.untested('Background & battery', 'Per-app storage', disk.reason);

    // Network per app (best effort)
    const net = await this.sh('dumpsys netstats', { timeoutMs: 20000, maxBuffer: 16 * 1024 * 1024 });
    if (net.ok && /uid=/.test(net.output)) {
      const byUid = {};
      for (const m of net.output.matchAll(/uid=(\d+)[^\n]*?rb=(\d+)[^\n]*?tb=(\d+)/g)) {
        const uid = parseInt(m[1], 10);
        byUid[uid] = Math.max(byUid[uid] || 0, parseInt(m[2], 10) + parseInt(m[3], 10));
      }
      act.topNetwork = Object.entries(byUid).map(([uid, bytes]) => ({ uid: parseInt(uid, 10), package: pkgOf(parseInt(uid, 10)) || ('UID ' + uid), bytes, human: humanBytes(bytes) }))
        .sort((x, y) => y.bytes - x.bytes).slice(0, 10);
      if (!act.topNetwork.length) this.untested('Background & battery', 'Per-app network usage', 'netstats format parse nahi hua');
    } else this.untested('Background & battery', 'Per-app network usage', net.reason || 'netstats ADB ko accessible nahi is version par');

    // Battery stats
    const brightness = await this.setting('system', 'screen_brightness');
    act.brightnessPercent = brightness != null && /^\d+$/.test(brightness) ? Math.round(parseInt(brightness, 10) / 255 * 100) : null;
    act.batteryNow = (this.sections.hardware || {}).battery || null;
    if (!act.batteryNow) {
      const b = await this.sh('dumpsys battery', { timeoutMs: 12000 });
      if (b.ok) { const num = (k) => { const m = b.output.match(new RegExp('^\\s*' + k + ':\\s*(-?\\d+)', 'm')); return m ? parseInt(m[1], 10) : null; };
        act.batteryNow = { levelPercent: num('level'), temperatureC: num('temperature') != null ? num('temperature') / 10 : null }; }
    }
    this._item('battery / drain ki wajah (batterystats)');
    const bs = await this.sh('dumpsys batterystats --charged', { timeoutMs: 60000, maxBuffer: 16 * 1024 * 1024 });
    act.batterystats = { perApp: [], hints: {} };
    if (bs.ok && bs.output.trim().length > 200) {
      const text = bs.output;
      for (const m of text.matchAll(/^\s*Uid\s+(?:u0a(\d+)|(\d+)):\s*([\d.]+)\s*(?:\(([^)]*)\))?/gm)) {
        const uid = m[1] != null ? 10000 + parseInt(m[1], 10) : parseInt(m[2], 10);
        act.batterystats.perApp.push({ uid, package: pkgOf(uid) || ('UID ' + uid), estimatedMah: parseFloat(m[3]), detail: (m[4] || '').slice(0, 120) });
      }
      act.batterystats.perApp.sort((x, y) => y.estimatedMah - x.estimatedMah);
      act.batterystats.perApp = act.batterystats.perApp.slice(0, 10);
      const hint = (key, re) => { const m = text.match(re); if (m) act.batterystats.hints[key] = m[1].trim(); };
      hint('screenOn', /Screen on:\s*([^\n(]+)/);
      hint('screenOff', /Screen off:\s*([^\n(]+)/);
      hint('doze', /(?:Device idle mode enabled|Doze)[^\n]*:\s*([^\n(]+)/);
      hint('wifiOn', /Wifi on:\s*([^\n(]+)/);
      hint('wifiRunning', /Wifi running:\s*([^\n(]+)/);
      hint('mobileRadioActive', /Mobile radio active:\s*([^\n(]+)/);
      hint('gps', /GPS:\s*([^\n(]+)/);
      hint('bluetoothOn', /Bluetooth on:\s*([^\n(]+)/);
      hint('signalScanning', /Signal scanning time:\s*([^\n(]+)/);
      hint('estimatedScreenMah', /^\s*Screen:\s*([\d.]+)/m);
      hint('estimatedCellMah', /^\s*Cell standby:\s*([\d.]+)/m);
      hint('estimatedWifiMah', /^\s*Wifi:\s*([\d.]+)/m);
      if (!act.batterystats.perApp.length)
        this.untested('Background & battery', 'Per-app battery mAh estimate', 'batterystats aaya lekin is OEM/version me per-UID estimate us format me nahi tha — neeche ki wajah CPU + wakelock + usage se banayi gayi hai, number invent nahi kiye');
    } else this.untested('Background & battery', 'Batterystats (per-app drain estimate)', bs.reason || 'batterystats khali aaya — wajah CPU + wakelock + usage se banayi gayi hai');

    // ---- "Battery q consume ho rahi hai" — ranked causes with evidence
    const causes = [];
    const suspect = {};
    const bump = (pkg, points, why) => { if (!pkg) return; suspect[pkg] = suspect[pkg] || { package: pkg, points: 0, why: [] }; suspect[pkg].points += points; suspect[pkg].why.push(why); };
    for (const x of act.batterystats.perApp.slice(0, 5)) bump(x.package, 40 + Math.min(30, x.estimatedMah / 20), `Android ka estimate: ~${x.estimatedMah} mAh khaya${x.detail ? ' (' + x.detail + ')' : ''}`);
    for (const x of act.topCpu.slice(0, 5)) if (x.cpuPercent >= 3) bump(x.process, x.cpuPercent * 2, `abhi CPU ka ${x.cpuPercent}% le raha hai`);
    for (const w of act.wakelocks.slice(0, 6)) bump(w.package, 25, `wakelock pakda hua hai (${w.name}${w.heldFor ? ', ' + w.heldFor + ' se' : ''}) — phone deep-sleep nahi ja pata`);
    for (const s of act.backgroundServices) if (s.runningMs && s.runningMs > 6 * 3600e3) bump(s.package, 8, `background service ${s.runningFor} se chal rahi hai (${s.service})`);
    for (const u of act.topUsage.slice(0, 3)) bump(u.package, 10, `screen par sabse zyada time: ${u.foregroundTime}`);
    for (const j of (act.scheduledJobs || []).slice(0, 3)) if (j.jobs >= 10) bump(j.package, 8, `${j.jobs} background jobs schedule kiye hue hain`);
    for (const s of Object.values(suspect).sort((x, y) => y.points - x.points).slice(0, 8)) {
      causes.push({ cause: s.package, evidence: s.why.join('; '), score: Math.round(s.points),
        fix: 'Settings > Apps > ye app > Battery > "Restricted" karo. Kaam ka nahi hai to uninstall. Social/video app hai to background data + notifications kam karo, aur app update karo (purane version me drain bugs hote hain).' });
    }
    if (act.brightnessPercent != null && act.brightnessPercent >= 80)
      causes.push({ cause: 'Screen brightness bahut zyada (' + act.brightnessPercent + '%)', evidence: 'Screen aam tor par sabse bada battery kharcha hai' + (act.batterystats.hints.screenOn ? '; screen on time: ' + act.batterystats.hints.screenOn : ''), score: 35, fix: 'Adaptive brightness on karo, timeout 30 second rakho, dark mode (AMOLED par) help karta hai.' });
    if (act.batterystats.hints.mobileRadioActive) causes.push({ cause: 'Mobile network radio', evidence: 'Mobile radio active: ' + act.batterystats.hints.mobileRadioActive + (act.batterystats.hints.signalScanning ? '; signal scanning: ' + act.batterystats.hints.signalScanning + ' (kamzor signal me phone zyada power lagata hai)' : ''), score: 20, fix: 'Kamzor signal wali jagah Wi-Fi use karo, 5G ki jagah 4G try karo, doosri SIM band rakho agar use nahi hoti.' });
    if (act.batterystats.hints.gps) causes.push({ cause: 'GPS / location', evidence: 'GPS active: ' + act.batterystats.hints.gps, score: 18, fix: 'Settings > Location > App permissions me "All the time" wale apps ko "While using" karo.' });
    if (act.alwaysOn.vpnActive) causes.push({ cause: 'VPN hamesha on', evidence: 'Saara traffic encrypt ho kar ja raha hai', score: 12, fix: 'Zaroorat na ho to VPN band rakho.' });
    const bat = act.batteryNow || {};
    if (bat.cycleCount >= 800) causes.push({ cause: 'Battery purani ho gayi hai', evidence: bat.cycleCount + ' charge cycles', score: 45, fix: 'Koi setting isse theek nahi karegi — battery replacement hi asli fix hai.' });
    if (bat.temperatureC >= 42) causes.push({ cause: 'Phone garam chal raha hai (' + bat.temperatureC + '°C)', evidence: 'Garmi = tez drain + battery ageing', score: 30, fix: 'Cover hatao, charging ke time game/video mat chalao, upar wale CPU hog apps band karo.' });
    causes.sort((x, y) => y.score - x.score);
    act.batteryCauses = causes;
    act.drainSuspects = Object.values(suspect).sort((x, y) => y.points - x.points).slice(0, 8);

    if (causes.length) this.add('Background & battery', 'info', 'Battery drain ki main wajah: ' + causes[0].cause,
      causes.slice(0, 4).map((c, i) => `${i + 1}. ${c.cause} — ${c.evidence}`).join('\n'), causes[0].fix);
    const hog = act.topCpu.find((x) => x.cpuPercent >= 25);
    if (hog) this.add('Background & battery', 'medium', `Ek app CPU kha raha hai: ${hog.process} (${hog.cpuPercent}%)`,
      'Itna CPU lagataar = garam phone + tez battery drain; kabhi-kabhi mining/malware bhi.', 'App pehchante ho to update/restart karo; anjaan hai to uninstall karke dubara scan karo.');
    const longWake = act.wakelocks.find((w) => w.heldMs && w.heldMs > 3600e3);
    if (longWake) this.add('Background & battery', 'medium', 'Wakelock 1 ghante se zyada se pakda hua: ' + (longWake.package || longWake.name),
      longWake.name + (longWake.heldFor ? ' — ' + longWake.heldFor : ''), 'Us app ki battery setting Restricted karo ya uninstall karo; phone restart se temporary saaf ho jata hai.');
  }

  // ------------------------------------------------------------- runtime / network
  async scanRuntime() {
    this.onProgress('Runtime & network: listening ports, connections');
    const r = {};
    this.sections.runtime = r;
    this._item('network / khule ports');
    const net = await this.shFirst(['ss -tuln', 'netstat -tuln', 'netstat'], { timeoutMs: 15000 });
    if (net.ok) {
      r.listeningPorts = [];
      let established = 0;
      for (const line of net.output.split('\n')) {
        if (/ESTABLISHED/.test(line)) established++;
        if (!/LISTEN|UNCONN/.test(line)) continue;
        const m = line.match(/(?:\d+\.\d+\.\d+\.\d+|\[::\]|::|\*):(\d+)\s/);
        const proto = /udp/i.test(line) ? 'udp' : 'tcp';
        if (m) {
          const port = parseInt(m[1], 10);
          const allInterfaces = /0\.0\.0\.0:|\[::\]:|\*:/.test(line);
          if (!r.listeningPorts.some((x) => x.port === port && x.proto === proto))
            r.listeningPorts.push({ proto, port, scope: allInterfaces ? 'all interfaces (network se reachable ho sakta hai)' : 'localhost' });
        }
      }
      r.establishedConnections = established;
      r.note = 'Remote IP addresses report me nahi likhe (privacy). Sirf ports aur count.';
      const risky = r.listeningPorts.filter((p) => p.scope.startsWith('all') && [5555, 22, 23, 8080, 8888, 27042, 1234, 4444].includes(p.port));
      for (const p of risky) this.add('Runtime & network', p.port === 5555 ? 'critical' : 'high',
        `Port ${p.port}/${p.proto} network par khula hai`,
        p.port === 5555 ? '5555 = ADB over network. Same Wi-Fi wala phone ka shell le sakta hai.' : 'Aam phone par ye port khula nahi hota (remote shell / debug server / Frida ho sakta hai).',
        'Wireless debugging band karo, anjaan apps check karo, phone restart karke dubara scan karo.');
    } else this.untested('Runtime & network', 'Listening ports / connections', net.reason || 'ss/netstat is Android version par ADB ko nahi milta');

    const anr = await this.sh('ls /data/anr', { timeoutMs: 8000 });
    if (anr.ok && anr.output.trim() && !/Permission|No such/i.test(anr.output)) {
      r.anrTraces = anr.output.trim().split('\n').filter(Boolean).length;
      if (r.anrTraces) this.add('Runtime & network', 'low', `${r.anrTraces} crash/ANR trace(s) pade hain`, 'Koi app baar-baar hang ho raha hai.', 'Apps update karo; phir bhi hang ho to us app ka cache clear / reinstall.');
    } else this.untested('Runtime & network', 'Crash/ANR history', 'Android /data/anr ko ADB se padhne nahi deta (normal hai)');
  }

  // ------------------------------------------------------------- orchestration
  async run(sections) {
    const wanted = sections || ['identity', 'hardware', 'apps', 'security', 'files', 'duplicates', 'activity', 'runtime'];
    if (!wanted.includes('identity')) wanted.unshift('identity');
    for (const s of wanted) {
      try {
        if (s === 'identity') await this.scanIdentity();
        else if (s === 'hardware') await this.scanHardware();
        else if (s === 'apps') await this.scanApps();
        else if (s === 'security') await this.scanSecurity();
        else if (s === 'files') await this.scanFiles();
        else if (s === 'duplicates') await this.scanDuplicates(this._dupOpts || {});
        else if (s === 'activity') await this.scanActivity();
        else if (s === 'runtime') await this.scanRuntime();
        this._itemDone();
      } catch (err) {
        this._itemDone('error', 'warn');
        // Ek section fail ho to poora scan kabhi crash nahi hoga.
        this.untested('Device', 'Section "' + s + '"', 'internal error: ' + String(err && err.message || err).slice(0, 160));
      }
    }
    return this.result(wanted);
  }

  result(wanted) {
    const scores = {};
    for (const c of CATEGORIES) {
      const items = this.findings.filter((f) => f.category === c);
      if (!items.length) continue;
      let deduct = 0;
      for (const f of items) deduct += SEVERITY_DEDUCT[f.severity] || 0;
      scores[c] = clamp(100 - Math.min(deduct, 100), 0, 100);
    }
    const scored = Object.entries(scores).filter(([c]) => c !== 'Duplicates');
    let overall = scored.length ? Math.round(scored.reduce((n, [, v]) => n + v, 0) / scored.length) : 100;
    const counts = {};
    for (const f of this.findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
    // Ek critical cheez achhe hardware score se chhup nahi sakti.
    if (counts.critical) overall = Math.min(overall, 45);
    else if (counts.high) overall = Math.min(overall, 69);
    let verdict, verdictLine;
    if (counts.critical) { verdict = 'HIGH RISK'; verdictLine = 'Critical cheez mili hai. Neeche ke critical findings pehle theek karo, tab tak banking/UPI is phone par mat karo.'; }
    else if (counts.high || overall < 70) { verdict = 'NEEDS ATTENTION'; verdictLine = 'Kuch serious cheezein theek karni hain. Findings order me follow karo.'; }
    else if (counts.medium || overall < 88) { verdict = 'MOSTLY OK, KUCH FIX CHAHIYE'; verdictLine = 'Badi gadbad nahi dikhi, lekin medium findings saaf kar lo.'; }
    else { verdict = 'CLEAN-ISH'; verdictLine = 'Is scan me koi badi gadbad nahi dikhi. Ye "100% virus free" ka certificate NAHI hai — bina root ke Android kuch hisse kisi ko nahi dikhata, aur heuristic scan naya malware miss kar sakta hai.'; }
    const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4, untested: 5 };
    return {
      tool: 'Droid Scanner', version: require('../package.json').version,
      generatedAt: new Date().toISOString(), mode: this.mode, sectionsRun: wanted,
      readOnly: true, offline: true,
      device: { serial: this.showIdentifiers ? this.serial : maskIdentifier(this.serial), model: (this.sections.identity || {}).model || this.device.model || '' },
      verdict, verdictLine, overallScore: overall, categoryScores: scores, counts,
      findings: [...this.findings].sort((x, y) => order[x.severity] - order[y.severity]),
      caps: this.caps,
      sections: this.sections,
      auditLog: this.adb.audit,
      limitations: [
        'Bina root ke /data/data (app-private data) aur kuch system hisse Android kisi ko nahi padhne deta. Internal + SD card + USB-OTG + doosre profiles ki shared storage + MediaStore scan hota hai; --root sirf pehle-se-rooted phone par path/size deta hai. Ye tool phone ko root/exploit/lock-bypass kabhi nahi karta.',
        'Similar-content chunk hash se banta hai: resize/recompress ki hui photo ya re-encode video nahi pakdi jaati (uske liye photos PC par copy karni padti, jo privacy ke liye nahi karte).',
        'Bluetooth se ADB scan possible hi nahi hai (Android me aisa transport nahi hai) — non-wired raasta Wi-Fi hai.',
        'Malware check heuristic hai (installer + permissions + known indicators). Antivirus guarantee nahi hai.',
        'Hardware "detected/responding" check hota hai. Camera photo, mic, speaker, touch jaise physical test haath se karne padte hain.',
        'Batterystats/usage ke number Android ke estimate hain aur OEM ke hisaab se badalte hain.',
        'Purane Android par kai commands hote hi nahi — wo hisse Untested + reason ke saath aate hain, jhootha pass nahi.',
      ],
    };
  }
}

// "−1h2m3s456ms" / "2h30m" / "45s" / "1d3h" → ms
function parseAndroidElapsed(v) {
  if (v == null) return null;
  const s = String(v).trim().replace(/^-/, '');
  if (!s || s === '0') return s === '0' ? 0 : null;
  if (/^\d+$/.test(s)) return parseInt(s, 10);
  const m = s.match(/^(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m(?!s))?(?:(\d+)s)?(?:(\d+)ms)?$/);
  if (!m || m.slice(1).every((x) => x == null)) return null;
  return ((+m[1] || 0) * 86400 + (+m[2] || 0) * 3600 + (+m[3] || 0) * 60 + (+m[4] || 0)) * 1000 + (+m[5] || 0);
}
function formatDuration(ms) {
  if (ms == null || !isFinite(ms)) return 'unknown';
  const s = Math.floor(ms / 1000);
  const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
  if (d) return `${d} din ${h} ghante`;
  if (h) return `${h} ghante ${m} min`;
  if (m) return `${m} min`;
  return `${s} sec`;
}
function psElapsedMs(v) {
  const m = String(v).match(/^(?:(\d+)-)?(?:(\d+):)?(\d{1,2}):(\d{2})$/);
  if (!m) return null;
  return (((+m[1] || 0) * 24 + (+m[2] || 0)) * 3600 + (+m[3] || 0) * 60 + (+m[4] || 0)) * 1000;
}
function psElapsed(v) { const ms = psElapsedMs(v); return ms == null ? v : formatDuration(ms); }

module.exports = { Scanner, CATEGORIES, RISK_INDICATORS, parseAndroidElapsed, formatDuration };
