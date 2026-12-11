'use strict';
// ADB transport — the ONLY place this program talks to the phone.
//
// Security design (see README "Security guarantees"):
//  * adb is always spawned with an argument ARRAY, never a PC shell
//    (shell mode is never enabled), so nothing from the phone or the command
//    line can inject PC commands.
//  * Device shell commands are fixed strings written in scan.js. The only
//    device-derived values ever substituted are package names and file
//    paths that passed strict allowlist regexes in util.js.
//  * Every SCAN command is READ-ONLY. This module refuses, by construction,
//    any adb verb that could change the phone (install/uninstall/push/
//    pull/reboot/root/remount/... are simply not in the allowlist).
//  * v2 exceptions, both explicit and narrow, neither can touch data:
//    - Connection management (pair/connect/disconnect/tcpip/usb) lives in a
//      SEPARATE allowlist and only runs when the user types a `wifi` command.
//      `tcpip` changes how adb listens, so CLI warns + confirms first and
//      `wifi off` puts it back. Scan code can never reach these verbs.
//    - Root mode (--root, phone pehle se rooted ho tabhi) may wrap ONLY a
//      handful of exact, fixed read-only listings in `su -c '...'`. The
//      general guard still refuses `su` and `dd` everywhere else.
//  * Every command actually run is recorded in an audit log the user can
//    read afterwards (serial masked unless --show-identifiers).

const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { isValidSerial, maskIdentifier, parseDevices } = require('./util');

// adb subcommands this program is allowed to run. All read-only.
const ALLOWED_ADB_VERBS = new Set(['devices', 'version', 'shell', 'get-state', 'start-server', 'kill-server']);
// Sirf `droid-scanner wifi ...` ke liye. Scan path se ye kabhi nahi chal sakte:
// run() inhe tabhi maanta hai jab caller explicitly {connection:true} de,
// aur wo sirf wifi.js karta hai.
const CONNECTION_ADB_VERBS = new Set(['pair', 'connect', 'disconnect', 'tcpip', 'usb']);

// Belt-and-braces: device shell strings must never contain a mutating verb.
// scan.js only passes fixed read-only strings, but if a future edit breaks
// that rule this guard turns it into a loud error instead of a silent write.
// \b matters: "dumpsys cpuinfo" is not `cp`, "install_non_market_apps" is not `install`.
const FORBIDDEN_SHELL = /(^|[\s;|&])(rm|mv|cp|dd|chmod|chown|mkdir|rmdir|touch|tee|install|uninstall|reboot|shutdown|kill|killall|setprop|stop|start|mount|umount|format|mkfs|flash|wipe|sqlite3|su|ln|truncate|shred|sed|rename)\b|(^|[\s;|&])pm\s+(install|uninstall|clear|disable|enable|hide|grant|revoke)\b|settings\s+put\b|appops\s+set\b|(^|[\s;|&])svc\s|(^|[\s;|&])input\s|(^|[\s;|&])am\s+(start|broadcast|force-stop|kill)\b|content\s+(insert|update|delete|call)\b|(^|\s)-(delete|fprint|fprintf|fls|ok|execdir)\b|>\s*\//;

function assertReadOnlyShell(cmd) {
  if (typeof cmd !== 'string' || !cmd.trim()) throw new Error('Empty device command refused');
  // Single-quoted hissa shell ke liye sirf text hai, command nahi — isliye
  // "how to install app.mp4" ya "my rm file.mp4" jaise naam guard ko
  // jhootha alarm nahi denge. Quote ke BAHAR ke saare shabd phir bhi check
  // hote hain, aur safe-path allowlist naam me ' aane hi nahi deta.
  const unquoted = cmd.replace(/'[^']*'/g, "''").replace(/2>\/dev\/null/g, '');
  if (FORBIDDEN_SHELL.test(unquoted)) throw new Error('Refusing non-read-only device command: ' + cmd);
  return cmd;
}

// Root mode ka poora scope, exact shapes me. Koi path/naam bahar se substitute
// nahi hota — sirf fixed /data/data listing aur `id` probe. Inner command ko
// pehle aam read-only guard se bhi guzarna padta hai (rm/dd/pm/settings sab
// wahi ruk jaate hain), phir in patterns me se ek se EXACT match chahiye.
const ROOT_INNER_COMMANDS = [
  /^id$/,
  /^find \/data\/data -type f -exec ls -ln \{\} \+ 2>\/dev\/null \| head -n \d+$/,
  /^find \/data\/data -type f 2>\/dev\/null \| head -n \d+$/,
];
function assertRootReadOnly(inner) {
  assertReadOnlyShell(inner); // su/dd/rm/pm install/settings put... sab yahin rukte hain
  if (typeof inner !== 'string' || !ROOT_INNER_COMMANDS.some((re) => re.test(inner)))
    throw new Error('Refusing root command outside exact read-only allowlist: ' + inner);
  return inner;
}

function candidateAdbPaths() {
  const root = path.join(__dirname, '..');
  const exe = process.platform === 'win32' ? 'adb.exe' : 'adb';
  const list = [
    path.join(root, 'tools', 'platform-tools', exe),
    path.join(root, 'tools', exe),
    path.join(root, 'platform-tools', exe), // user ne khud copy kiya ho (offline transfer)
  ];
  if (process.platform === 'win32') {
    const home = process.env.USERPROFILE || '';
    list.push(
      path.join(home, 'AppData', 'Local', 'Android', 'Sdk', 'platform-tools', 'adb.exe'),
      path.join(process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local'), 'Android', 'Sdk', 'platform-tools', 'adb.exe'),
      path.join(home, 'platform-tools', 'adb.exe'),
      path.join(home, 'Downloads', 'platform-tools', 'adb.exe'),
      path.join(home, 'Desktop', 'platform-tools', 'adb.exe'),
      'C:\\platform-tools\\adb.exe',
      'C:\\adb\\adb.exe',
      'C:\\Program Files\\Android\\platform-tools\\adb.exe',
    );
  } else {
    list.push(
      path.join(process.env.HOME || '', 'Android', 'Sdk', 'platform-tools', 'adb'),
      path.join(process.env.HOME || '', 'Library', 'Android', 'sdk', 'platform-tools', 'adb'),
      path.join(process.env.HOME || '', 'platform-tools', 'adb'),
      path.join(process.env.HOME || '', 'Downloads', 'platform-tools', 'adb'),
      '/usr/lib/android-sdk/platform-tools/adb',
      '/opt/homebrew/bin/adb', '/usr/local/bin/adb',
    );
  }
  return list;
}

// Find adb: explicit --adb path, then bundled tools/, then common spots, then PATH.
function findAdb(explicit) {
  if (explicit) {
    return fs.existsSync(explicit) ? { path: explicit, source: '--adb flag' } : null;
  }
  for (const p of candidateAdbPaths()) {
    try { if (fs.existsSync(p)) return { path: p, source: p.includes(path.join('tools')) ? 'bundled tools folder' : 'common location' }; } catch { /* ignore */ }
  }
  // PATH lookup without a shell
  const exe = process.platform === 'win32' ? 'adb.exe' : 'adb';
  for (const dir of String(process.env.PATH || '').split(path.delimiter)) {
    if (!dir) continue;
    const p = path.join(dir, exe);
    try { if (fs.existsSync(p)) return { path: p, source: 'system PATH' }; } catch { /* ignore */ }
  }
  return null;
}

class Adb {
  constructor(adbPath, opts = {}) {
    this.adbPath = adbPath;
    this.showIdentifiers = !!opts.showIdentifiers;
    this.audit = []; // {time, command, ok, ms}
    this.defaultTimeoutMs = opts.timeoutMs || 20000;
  }

  _auditCommand(args, opts = {}) {
    const shown = args.map((a, i) => {
      // Pairing code audit log me KABHI nahi — na mask, seedha gayab.
      if ((opts.auditRedact || []).includes(i)) return '******';
      if (i > 0 && args[i - 1] === '-s' && !this.showIdentifiers) return maskIdentifier(a);
      if ((opts.auditMask || []).includes(i) && !this.showIdentifiers) return maskIdentifier(a);
      return a;
    });
    return 'adb ' + shown.join(' ');
  }

  run(args, opts = {}) {
    // Verb ki jagah fixed hai: ya pehla arg, ya `-s <serial>` ke baad wala.
    // Shell string ke andar ke shabd kabhi verb nahi ban sakte.
    const verb = args[args[0] === '-s' ? 2 : 0];
    const allowed = opts.connection ? CONNECTION_ADB_VERBS : ALLOWED_ADB_VERBS;
    if (!allowed.has(verb))
      return Promise.reject(new Error(`Refusing adb command outside ${opts.connection ? 'connection' : 'read-only'} allowlist: ` + String(verb)));
    const timeout = opts.timeoutMs || this.defaultTimeoutMs;
    const started = Date.now();
    return new Promise((resolve) => {
      execFile(this.adbPath, args, {
        timeout, maxBuffer: opts.maxBuffer || 16 * 1024 * 1024,
        shell: false, windowsHide: true,
      }, (err, stdout, stderr) => {
        const ms = Date.now() - started;
        const out = String(stdout || '');
        const errText = String(stderr || '').trim();
        let ok = !err;
        let reason = null;
        if (err) {
          if (err.killed || err.code === 'ETIMEDOUT') reason = `timed out after ${Math.round(timeout / 1000)}s`;
          else reason = (errText || err.message || 'command failed').split('\n')[0].slice(0, 200);
          // adb shell often exits non-zero for a missing file but still prints
          // useful output; callers decide. We keep output either way.
        }
        // Device-side permission / missing errors printed on stdout
        this.audit.push({ time: new Date().toISOString(), command: this._auditCommand(args, opts), ok, ms, ...(reason ? { reason } : {}) });
        resolve({ ok, output: out, stderr: errText, reason, ms });
      });
    });
  }

  async version() {
    const r = await this.run(['version'], { timeoutMs: 10000 });
    return r.ok ? r.output.split('\n')[0].trim() : null;
  }

  async devices() {
    const r = await this.run(['devices', '-l'], { timeoutMs: 15000 });
    if (!r.ok && !r.output) return { devices: [], error: r.reason };
    return { devices: parseDevices(r.output), error: null };
  }

  // Run one fixed read-only shell command string on a validated serial.
  async shell(serial, cmd, opts = {}) {
    if (!isValidSerial(serial)) return { ok: false, output: '', reason: 'invalid device serial refused' };
    assertReadOnlyShell(cmd);
    return this._shellResult(await this.run(['-s', serial, 'shell', cmd], opts));
  }

  // --root mode, sirf pehle-se-rooted phone par, sirf exact allowlisted
  // read-only listings (assertRootReadOnly). Ye tool phone ko root NAHI
  // karta, exploit nahi chalata — su na mile to bas "nahi mila" bol deta hai.
  async rootShell(serial, inner, opts = {}) {
    if (!isValidSerial(serial)) return { ok: false, output: '', reason: 'invalid device serial refused' };
    assertRootReadOnly(inner);
    return this._shellResult(await this.run(['-s', serial, 'shell', `su -c '${inner}'`], opts));
  }

  _shellResult(r) {
    const out = r.output.replace(/\r\n/g, '\n');
    // Android prints these on stdout with exit 0 sometimes
    const first = out.trim().split('\n')[0] || '';
    if (r.ok && /^(Permission denied|.*: Permission denied|cmd: Can't find service|Unknown command|.*not found|Error:)/i.test(first) && out.trim().split('\n').length <= 2) {
      return { ok: false, output: out, reason: first.slice(0, 160) };
    }
    return { ...r, output: out };
  }
}

module.exports = {
  Adb, findAdb, candidateAdbPaths, assertReadOnlyShell, assertRootReadOnly,
  ALLOWED_ADB_VERBS, CONNECTION_ADB_VERBS,
};
