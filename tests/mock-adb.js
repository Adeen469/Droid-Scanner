#!/usr/bin/env node
'use strict';
// Mock ADB for tests. Scenarios: malicious (modern, default) | old | unauthorized | none | wifi
// Env: MOCK_ADB_SCENARIO, MOCK_ADB_LOG (JSON lines of every argv), MOCK_ADB_NOHASH=1,
//      MOCK_ADB_V2=1 (SD card + profile + duplicate categories), MOCK_ADB_ROOT=1 (su kaam karta hai)
const fs = require('node:fs');
const crypto = require('node:crypto');
const scenario = process.env.MOCK_ADB_SCENARIO || 'malicious';
const args = process.argv.slice(2);
if (process.env.MOCK_ADB_LOG) fs.appendFileSync(process.env.MOCK_ADB_LOG, JSON.stringify(args) + '\n');
const out = (s) => { fs.writeSync(1, s.endsWith('\n') ? s : s + '\n'); process.exit(0); }; // sync: bada output kate bhi nahi, code aage bhi na badhe
const fail = (s) => { process.stderr.write((s || 'cmd: not found') + '\n'); process.exit(1); };
const daysAgo = (n) => { const d = new Date(Date.now() - n * 864e5); return d.toISOString().slice(0, 10); };
const monthsAgo = (n) => { const d = new Date(); d.setMonth(d.getMonth() - n); return d.toISOString().slice(0, 10); };

if (args[0] === 'version') out('Android Debug Bridge version 1.0.41\nVersion 35.0.2-mock');
if (args[0] === 'devices') {
  if (scenario === 'none') out('List of devices attached\n');
  if (scenario === 'unauthorized') out('List of devices attached\nR5CX123ABC\tunauthorized usb:1-1 transport_id:2\n');
  if (scenario === 'disconnect' || scenario === 'garbage') out('List of devices attached\nMOCK123456\tdevice usb:1-1 product:x model:Mock_Phone device:x transport_id:1\n');
  if (scenario === 'wifi') out('List of devices attached\n192.168.1.5:42345\tdevice product:dm3q model:SM_S918B device:dm3q transport_id:3\nR5CX123ABC99\tdevice usb:1-1 product:x model:USB_Phone device:x transport_id:1\n');
  if (scenario === 'old') out('List of devices attached\n0123456789ABCDEF\tdevice usb:1-1 product:oldphone model:Old_Phone device:old transport_id:1\n');
  out('List of devices attached\nR5CX123ABC99\tdevice usb:1-1 product:dm3q model:SM_S918B device:dm3q transport_id:1\n');
}
// --- v2 connection verbs (wifi) ---
if (args[0] === 'pair') {
  if (args[2] === '123456') out('Successfully paired to ' + args[1] + ' [guid=adb-mock]');
  out('Failed: Wrong password or connection was dropped.');
}
if (args[0] === 'connect') out('connected to ' + args[1]);
if (args[0] === 'disconnect') out('disconnected ' + (args[1] || ''));
if (args.includes('tcpip')) out('restarting in TCP mode port: ' + args[args.length - 1]);
if (args[args.length - 1] === 'usb') out('restarting in USB mode');
const shellIdx = args.indexOf('shell');
if (shellIdx < 0) fail('unknown command');
const cmd = args[shellIdx + 1] || '';

if (cmd === 'dumpsys hangtest') { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 6000); out('late'); }
if (scenario === 'disconnect' && cmd !== 'getprop' && cmd !== 'getenforce')
  fail('error: device offline'); // cable beech scan me nikal gayi
if (scenario === 'garbage') {
  if (cmd === 'getprop') out('[ro.product.model]: [Garbage Phone]\n[ro.build.version.release]: [13]\n@@@ tooti hui line [[[\n[ro.build.version.sdk]: [33]');
  out('@@@ %%% toota hua OEM output [[[ ]]] \x01\x02\nRow: x _data=???\npackage:!!!\n- rw x y z not-a-size 2026-99-99 /nowhere/x\n'.repeat(3));
}

// ---------- hash commands (both scenarios that have a hash tool)
const DUP_HASHES = {
  '/sdcard/DCIM/Camera/VID_2026.mp4': 'a'.repeat(64),
  '/sdcard/WhatsApp/Media/WhatsApp Video/VID_2026.mp4': 'a'.repeat(64),
  '/sdcard/Download/VID_2026 (1).mp4': 'a'.repeat(64),
  '/sdcard/DCIM/Camera/IMG_1001.jpg': 'b'.repeat(64),
  '/sdcard/Pictures/IMG_1001.jpg': 'b'.repeat(64),
  '/sdcard/Documents/report-a.pdf': 'c'.repeat(64),
  '/sdcard/Documents/report-b.pdf': 'd'.repeat(64), // same size, DIFFERENT content
  // v2: naam bilkul alag, SD card par, lekin content VID_2026 wala hi
  '/storage/1234-ABCD/Backup/birthday-final.mp4': 'a'.repeat(64),
  '/storage/1234-ABCD/DCIM/IMG_1001 (1).jpg': 'b'.repeat(64),
  '/sdcard/DCIM/शादी-वीडियो.mp4': 'e'.repeat(64),
  '/sdcard/Download/शादी-वीडियो (1).mp4': 'e'.repeat(64),
};
if (/^(sha256sum|md5sum|toybox sha256sum) /.test(cmd) && !cmd.includes('--help')) {
  if (process.env.MOCK_ADB_NOHASH) fail('sha256sum: not found');
  const paths = [...cmd.matchAll(/'([^']+)'/g)].map((m) => m[1]);
  out(paths.filter((p) => !p.includes('gayab')) // scan ke beech delete ho gayi file
    .map((p) => `${DUP_HASHES[p] || crypto.createHash('sha256').update(p).digest('hex')}  ${p}`).join('\n'));
}
// --- v2 chunk fingerprints: tail -c +N 'path' | head -c 65536 | sha256sum; ... ---
if (cmd.startsWith('tail -c +')) {
  const h = (x) => crypto.createHash('sha256').update(x).digest('hex');
  const parts = [...cmd.matchAll(/tail -c \+(\d+) '([^']+)'/g)];
  out(parts.map(([, n, p]) => {
    const offset = Number(n) - 1;
    // trip.mp4 aur trip-trimmed.mp4: aakhri tukda chhod kar sab same
    if (/\/trip(-trimmed)?\.mp4$/.test(p))
      return ((p.includes('trimmed') && offset >= 16777216) ? h('trimmed-tail' + offset) : h('trip-content' + offset)) + '  -';
    return h(p + '@' + offset) + '  -';
  }).join('\n'));
}
// --- v2 root mode ---
if (cmd.startsWith("su -c '")) {
  if (!process.env.MOCK_ADB_ROOT) fail('su: Permission denied');
  if (cmd.includes("'id'")) out('uid=0(root) gid=0(root) groups=0(root) context=u:r:magisk:s0');
  if (cmd.includes('find /data/data')) {
    const f = (size, days, p) => `-rw------- 1 10123 10123 ${size} ${daysAgo(days)} 12:34 ${p}`;
    out([
      f(45000000, 1, '/data/data/com.whatsapp/databases/msgstore.db'),
      f(1200000, 2, '/data/data/com.whatsapp/shared_prefs/keystore.xml'),
      f(8000000, 3, '/data/data/com.instagram.android/cache/video.mp4'),
      f(52428800, 40, '/data/data/com.sbi.kyc.update/files/payload.mp4'), // VID jitna size: duplicates me NAHI aana chahiye
    ].join('\n'));
  }
  fail('su: unknown');
}
if (cmd.startsWith('command -v')) {
  if (process.env.MOCK_ADB_NOHASH || scenario === 'old') fail('');
  out('/system/bin/' + cmd.split(' ').pop());
}
if (cmd.includes('--help')) fail('unknown');

if (scenario === 'old') oldAndroid(cmd); else modern(cmd);
fail('sh: ' + cmd.split(' ')[0] + ': not found');

function modern(c) {
  const M = {
    'getprop': `
[ro.product.brand]: [samsung]
[ro.product.manufacturer]: [samsung]
[ro.product.model]: [SM-S918B]
[ro.product.device]: [dm3q]
[ro.build.version.release]: [14]
[ro.build.version.sdk]: [34]
[ro.build.version.security_patch]: [${monthsAgo(1)}]
[ro.build.id]: [UP1A.231005.007]
[ro.build.fingerprint]: [samsung/dm3q/dm3q:14/UP1A.231005.007/S918B:user/release-keys]
[ro.build.type]: [user]
[ro.build.tags]: [release-keys]
[ro.product.cpu.abi]: [arm64-v8a]
[ro.product.cpu.abilist]: [arm64-v8a,armeabi-v7a,armeabi]
[ro.soc.model]: [SM8550]
[ro.soc.manufacturer]: [QTI]
[ro.bootloader]: [S918BXXU1]
[ro.boot.verifiedbootstate]: [orange]
[ro.boot.vbmeta.device_state]: [unlocked]
[ro.crypto.state]: [encrypted]
[ro.crypto.type]: [file]
[service.adb.tcp.port]: [5555]
[gsm.sim.state]: [READY,READY]
[gsm.network.type]: [LTE]`,
    'getenforce': 'Enforcing',
    'cat /proc/uptime': '432000.00 900000.00',
    'cat /proc/cpuinfo': Array.from({ length: 8 }, (_, i) => `processor\t: ${i}\nmodel name\t: ARMv8 Processor`).join('\n') + '\nHardware\t: Qualcomm Technologies, Inc SM8550',
    'cat /sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq': '3360000',
    'cat /proc/meminfo': 'MemTotal:       11500000 kB\nMemFree:         900000 kB\nMemAvailable:    4200000 kB\nSwapTotal:       4000000 kB',
    'df -k': `Filesystem 1K-blocks Used Available Use% Mounted on
/dev/block/dm-5 240000000 150000000 90000000 63% /data
/dev/block/dm-1 8000000 7000000 1000000 88% /system
/dev/block/dm-2 2000000 1500000 500000 75% /vendor`,
    'dumpsys battery': `Current Battery Service state:
  AC powered: false
  USB powered: true
  status: 2
  health: 2
  level: 64
  voltage: 4123
  temperature: 435
  technology: Li-ion`,
    'cat /sys/class/power_supply/battery/cycle_count': '412',
    'wm size': 'Physical size: 1440x3088',
    'wm density': 'Physical density: 560',
    'dumpsys display': 'DisplayDeviceInfo{... refreshRate=120.0, ...} refreshRate 60.0',
    'dumpsys sensorservice': `Sensor List:
0x00000001) LSM6DSO Accelerometer | vendor
0x00000002) LSM6DSO Gyroscope
0x00000003) AK09918 Magnetometer
0x00000004) Proximity Sensor
0x00000005) Light Sensor
0x00000006) Gravity Sensor
0x00000007) Rotation Vector
0x00000008) Step Counter
0x00000009) Pressure Sensor
0x0000000a) Significant Motion`,
    'dumpsys media.camera': 'Number of camera devices: 4\nCamera ID: 0\nCamera ID: 1\nCamera ID: 2\nCamera ID: 3',
    'pm list features': ['android.hardware.nfc', 'android.hardware.fingerprint', 'android.hardware.location.gps',
      'android.hardware.bluetooth', 'android.hardware.bluetooth_le', 'android.hardware.wifi', 'android.hardware.telephony',
      'android.hardware.touchscreen', 'android.hardware.camera.flash', 'android.hardware.camera.front', 'android.hardware.microphone',
      'android.hardware.audio.output', 'android.hardware.usb.host', 'android.hardware.sensor.gyroscope', 'android.hardware.sensor.compass',
      'android.hardware.sensor.barometer', 'android.hardware.sensor.stepcounter'].map((f) => 'feature:' + f).join('\n'),
    'cat /proc/bus/input/devices': 'I: Bus=0018\nN: Name="sec_touchscreen"\nI: Bus=0019\nN: Name="gpio_keys"\nN: Name="hall"',
    'dumpsys audio': 'AudioFlinger: 12 tracks',
    'dumpsys usb': 'mConnected=true mConfigured=true adb current functions',
    'dumpsys thermalservice': 'Temperature{mValue=41.5} Temperature{mValue=52.0} Temperature{mValue=38.0}',
    'pm list packages -3 -f -i': [
      'package:/data/app/com.whatsapp-1/base.apk=com.whatsapp  installer=com.android.vending',
      'package:/data/app/com.instagram.android-1/base.apk=com.instagram.android  installer=com.android.vending',
      'package:/data/app/com.google.android.youtube-1/base.apk=com.google.android.youtube  installer=com.android.vending',
      'package:/data/app/com.sbi.kyc.update-1/base.apk=com.sbi.kyc.update  installer=null',
      'package:/data/app/com.topjohnwu.magisk-1/base.apk=com.topjohnwu.magisk  installer=null',
      'package:/data/app/com.free.vpn.proxy-1/base.apk=com.free.vpn.proxy  installer=com.android.packageinstaller',
      'package:/data/app/com.spotify.music-1/base.apk=com.spotify.music  installer=com.android.vending',
    ].join('\n'),
    'pm list packages -s': Array.from({ length: 180 }, (_, i) => 'package:com.android.sys' + i).join('\n'),
    'pm list packages -d': 'package:com.free.vpn.proxy',
    'dumpsys device_policy': 'Current Device Policy Manager state:\n  admin=ComponentInfo{com.sbi.kyc.update/com.sbi.kyc.update.AdminReceiver}',
    'pm list users': 'Users:\n\tUserInfo{0:Owner:c13} running\n\tUserInfo{10:Work profile:1030} running',
    'ls /data/misc/user/0/cacerts-added': 'a1b2c3d4.0',
    'dumpsys connectivity': 'NetworkAgentInfo{network{200}  type: VPN[] CONNECTED TRANSPORT_VPN}',
    'cat /proc/mounts': '/dev/block/dm-5 /data f2fs rw,seclabel 0 0\n/dev/block/dm-1 /system ext4 ro,seclabel 0 0',
    'dumpsys lock_settings': 'CredentialType: PIN\nisSecure=true',
    'dumpsys activity activities': 'topResumedActivity=ActivityRecord{abc u0 com.instagram.android/.MainActivity t12}',
    'dumpsys activity services': `
  * ServiceRecord{a1 u0 com.whatsapp/.messaging.MessageService}
    intent={act=...} createTime=-2d4h10m0s0ms startingBgTimeout=--
    lastActivity=-3m0s0ms
  * ServiceRecord{b2 u0 com.instagram.android/.push.PushService}
    createTime=-9h30m0s0ms lastActivity=-1m0s0ms isForeground=true foregroundId=7
  * ServiceRecord{c3 u0 com.sbi.kyc.update/.SyncService}
    createTime=-7h15m0s0ms lastActivity=-2m0s0ms isForeground=true foregroundId=3
  * ServiceRecord{d4 u0 com.spotify.music/.PlaybackService}
    createTime=-45m0s0ms lastActivity=-5m0s0ms`,
    'ps -A -o PID,ETIME,NAME': `PID ELAPSED NAME
1234 2-04:10:00 com.whatsapp
2345 09:30:00 com.instagram.android
3456 07:15:00 com.sbi.kyc.update
100 5-00:00:00 system_server
4567 00:45:00 com.spotify.music`,
    'dumpsys power': `mWakefulness=Awake
Wake Locks: size=2
  PARTIAL_WAKE_LOCK 'com.instagram.android:VideoWakeLock' ACQ=-2h15m0s0ms (uid=10145 pid=2345)
  PARTIAL_WAKE_LOCK 'com.sbi.kyc.update:Sync' ACQ=-1h40m0s0ms (uid=10210 pid=3456)`,
    'dumpsys jobscheduler': Array.from({ length: 14 }, (_, i) => `JOB #u0a145/${i}: com.instagram.android/.jobs.UploadJob`).join('\n')
      + '\nJOB #u0a123/1: com.whatsapp/.BackupJob\nJOB #u0a210/1: com.sbi.kyc.update/.BeaconJob',
    'dumpsys alarm': 'Alarm{abc type 2 com.instagram.android } Alarm{def type 2 com.whatsapp }',
    'dumpsys usagestats': `
  package=com.instagram.android lastTimeUsed="${daysAgo(0)} 11:00" totalTimeInForeground=19800000 mLaunchCount=142
  package=com.whatsapp lastTimeUsed="${daysAgo(0)} 10:30" totalTimeInForeground=10800000 mLaunchCount=98
  package=com.google.android.youtube lastTimeUsed="${daysAgo(1)} 22:00" totalTimeInForeground=7200000 mLaunchCount=31
  package=com.spotify.music lastTimeUsed="${daysAgo(0)} 09:00" totalTimeInForeground=3600000 mLaunchCount=12`,
    'dumpsys cpuinfo': `Load: 3.1 / 2.8 / 2.5
  32% 2345/com.instagram.android: 22% user + 10% kernel
  8% 3456/com.sbi.kyc.update: 6% user + 2% kernel
  5% 1234/com.whatsapp: 3% user + 2% kernel
  3% 100/system_server: 2% user + 1% kernel
  52% TOTAL: 36% user + 16% kernel`,
    'dumpsys meminfo': `Total PSS by process:
    890,123K: com.instagram.android (pid 2345)
    456,789K: com.whatsapp (pid 1234)
    210,000K: com.google.android.youtube (pid 2222)
    120,000K: com.sbi.kyc.update (pid 3456)`,
    'dumpsys diskstats': 'Package Names: ["com.whatsapp","com.instagram.android","com.google.android.youtube","com.spotify.music"]\n'
      + 'App Sizes: [120000000,180000000,150000000,90000000]\nUser Data Sizes: [4500000000,2100000000,800000000,1200000000]',
    'dumpsys netstats': 'ident=[{type=1}] uid=10145 set=DEFAULT rb=5200000000 tb=300000000\nuid=10123 set=DEFAULT rb=900000000 tb=200000000\nuid=10210 set=DEFAULT rb=40000000 tb=85000000',
    'dumpsys batterystats --charged': `
Battery History
Screen on: 6h 12m 3s (38.0%) 2x
Screen off: 10h 0m 0s
Wifi on: 14h 0m 0s
Wifi running: 9h 30m 0s
Mobile radio active: 3h 45m 0s
GPS: 1h 20m 0s
Signal scanning time: 42m 0s
Estimated power use (mAh):
  Capacity: 5000, Computed drain: 2100
  Uid u0a145: 820 ( cpu=520 wifi=140 screen=160 )
  Uid u0a123: 310 ( cpu=140 wifi=90 )
  Uid u0a210: 260 ( cpu=180 gps=50 wifi=30 )
  Uid u0a130: 190 ( cpu=90 screen=100 )
  Screen: 640
  Cell standby: 120
  Wifi: 210
` + 'x'.repeat(300),
    'ss -tuln': `Netid State Recv-Q Send-Q Local Address:Port Peer
tcp LISTEN 0 50 0.0.0.0:5555 0.0.0.0:*
tcp LISTEN 0 50 127.0.0.1:5037 0.0.0.0:*
udp UNCONN 0 0 127.0.0.1:5353 0.0.0.0:*`,
  };
  const settings = {
    'secure enabled_accessibility_services': 'com.sbi.kyc.update/com.sbi.kyc.update.A11yService',
    'secure enabled_notification_listeners': 'com.sbi.kyc.update/com.sbi.kyc.update.NotifListener',
    'secure sms_default_application': 'com.google.android.apps.messaging',
    'secure default_input_method': 'com.google.android.inputmethod.latin/.LatinIME',
    'global install_non_market_apps': '0', 'secure install_non_market_apps': '0',
    'global package_verifier_enable': '1', 'secure lockscreen.disabled': '0',
    'global development_settings_enabled': '1', 'global adb_enabled': '1',
    'global http_proxy': ':0', 'global private_dns_mode': 'opportunistic',
    'global private_dns_specifier': 'null', 'secure location_mode': '3',
    'system screen_brightness': '230',
  };
  if (c.startsWith('settings get ')) out(settings[c.slice(13)] || 'null');
  if (M[c]) out(M[c]);
  // --- v2 storage discovery / MediaStore / wifi IP ---
  const V2 = !!process.env.MOCK_ADB_V2;
  if (c === 'ls /storage') out(V2 ? '1234-ABCD  emulated  self' : 'emulated  self');
  if (c === 'ls /storage/emulated') out(V2 ? '0  10' : '0');
  if (c === 'sm list-volumes all') out('private mounted null\npublic:179,1 mounted null');
  if (c.startsWith('ls /sdcard/') && c.includes('head -n 3')) {
    if (c.includes('/Android/') && !V2) out('');
    out('com.whatsapp\ncom.instagram.android');
  }
  if (c.startsWith('content query --uri content://media/external/file')) {
    out([
      'Row: 0 _data=/storage/emulated/0/DCIM/Camera/VID_2026.mp4, _size=52428800, date_modified=1765000000', // alias: wahi file
      'Row: 1 _data=/storage/emulated/0/Download/mediastore-only.txt, _size=5000, date_modified=1765000000',
      ...(V2 ? ['Row: 2 _data=/storage/1234-ABCD/Music/song.mp3, _size=4000000, date_modified=1765000000'] : []),
    ].join('\n'));
  }
  if (c.includes('addr show wlan0') || c === 'ifconfig wlan0')
    out('12: wlan0: <BROADCAST,MULTICAST,UP> mtu 1500\n    inet 192.168.1.5/24 brd 192.168.1.255 scope global wlan0');
  if (c.startsWith('find /data/local/tmp') && c.includes('-exec ls')) {
    const f = (size, days, p) => `-rw-r--r-- 1 2000 2000 ${size} ${daysAgo(days)} 12:34 ${p}`;
    out(V2 ? [f(2048, 10, '/data/local/tmp/debug.log'), f(7000000, 1, '/data/local/tmp/payload.apk')].join('\n')
           : f(2048, 10, '/data/local/tmp/debug.log'));
  }
  if (c.startsWith('find /storage/1234-ABCD') && c.includes('-exec ls')) {
    const f = (size, days, p) => `-rw-rw---- 1 1023 1023 ${size} ${daysAgo(days)} 12:34 ${p}`;
    out([
      f(52428800, 30, '/storage/1234-ABCD/Backup/birthday-final.mp4'), // VID_2026, naam alag
      f(2400000, 30, '/storage/1234-ABCD/DCIM/IMG_1001 (1).jpg'),
      f(4000000, 80, '/storage/1234-ABCD/Music/song.mp3'),
    ].join('\n'));
  }
  if (c.startsWith('find /storage/emulated/10') && c.includes('-exec ls')) {
    const f = (size, days, p) => `-rw-rw---- 1 1023 1023 ${size} ${daysAgo(days)} 12:34 ${p}`;
    out(f(900000, 12, '/storage/emulated/10/Download/work-notes.pdf'));
  }
  if (c.startsWith('ls -d /system')) out('/system/bin/su\n/data/adb/magisk');
  if (c.startsWith('ls /data/anr')) fail('/data/anr: Permission denied');
  if (c.startsWith('appops query-op') || c.startsWith('cmd appops query-op')) out('');
  if (c.startsWith('appops get com.sbi.kyc.update')) out('SYSTEM_ALERT_WINDOW: allow; time=+1h');
  if (c.startsWith('appops get')) out('SYSTEM_ALERT_WINDOW: ignore');
  if (c.startsWith('dumpsys package ')) {
    const pkg = c.split(' ').pop();
    const D = {
      'com.whatsapp': [10123, '2.24.1', 400, ['CAMERA', 'RECORD_AUDIO', 'READ_CONTACTS', 'RECEIVE_BOOT_COMPLETED'], ''],
      'com.instagram.android': [10145, '300.0', 380, ['CAMERA', 'ACCESS_FINE_LOCATION', 'READ_CONTACTS'], ''],
      'com.google.android.youtube': [10130, '19.0', 500, ['RECORD_AUDIO'], ''],
      'com.spotify.music': [10160, '8.9', 200, ['RECORD_AUDIO'], ''],
      'com.sbi.kyc.update': [10210, '1.2', 3, ['READ_SMS', 'RECEIVE_SMS', 'SEND_SMS', 'SYSTEM_ALERT_WINDOW', 'BIND_ACCESSIBILITY_SERVICE',
        'BIND_NOTIFICATION_LISTENER_SERVICE', 'BIND_DEVICE_ADMIN', 'REQUEST_INSTALL_PACKAGES', 'RECORD_AUDIO',
        'ACCESS_FINE_LOCATION', 'READ_CONTACTS', 'READ_CALL_LOG', 'MANAGE_EXTERNAL_STORAGE', 'RECEIVE_BOOT_COMPLETED'], 'DEBUGGABLE'],
      'com.topjohnwu.magisk': [10200, '27.0', 90, ['REQUEST_INSTALL_PACKAGES'], ''],
      'com.free.vpn.proxy': [10220, '3.1', 20, ['ACCESS_FINE_LOCATION', 'READ_PHONE_STATE', 'QUERY_ALL_PACKAGES'], ''],
    }[pkg];
    if (!D) fail('Unable to find package');
    out(`Package [${pkg}] (abc):
    userId=${D[0]}
    versionName=${D[1]}
    flags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ${D[4]} ]
    firstInstallTime=${daysAgo(D[2])} 10:00:00
    lastUpdateTime=${daysAgo(2)} 10:00:00
    requested permissions:
${D[3].map((p) => '      android.permission.' + p).join('\n')}
    runtime permissions:
${D[3].map((p) => `      android.permission.${p}: granted=true`).join('\n')}`);
  }
  if (c.startsWith('find /sdcard') && c.includes('-exec ls') && process.env.MOCK_ADB_MANY) {
    const n = parseInt(process.env.MOCK_ADB_MANY, 10);
    const lines = [];
    for (let i = 0; i < n; i++)
      lines.push(`-rw-rw---- 1 1023 1023 ${200000 + i * 1000} ${daysAgo(30)} 12:34 /sdcard/DCIM/Camera/IMG_${String(1000 + i)}.jpg`);
    out(lines.join('\n'));
  }
  if (c.startsWith('find /sdcard') && c.includes('-exec ls')) {
    const f = (size, days, p) => `-rw-rw---- 1 1023 1023 ${size} ${daysAgo(days)} 12:34 ${p}`;
    out([
      f(52428800, 40, '/sdcard/DCIM/Camera/VID_2026.mp4'),
      f(52428800, 39, '/sdcard/WhatsApp/Media/WhatsApp Video/VID_2026.mp4'),
      f(52428800, 38, '/sdcard/Download/VID_2026 (1).mp4'),
      f(2400000, 60, '/sdcard/DCIM/Camera/IMG_1001.jpg'),
      f(2400000, 59, '/sdcard/Pictures/IMG_1001.jpg'),
      f(1000000, 20, '/sdcard/Documents/report-a.pdf'),
      f(1000000, 19, '/sdcard/Documents/report-b.pdf'),
      f(2048, 10, '/sdcard/Download/tiny.txt'),
      f(2048, 10, '/sdcard/Documents/tiny.txt'),
      f(8400000, 3, '/sdcard/Download/SBI-KYC-Update.apk'),
      f(6100000, 2, '/sdcard/WhatsApp/Media/family-photo.jpg.apk'),
      f(45000, 5, '/sdcard/.hidden/run.sh'),
      f(15000000, 90, '/sdcard/Download/old-app.apk'),
      f(900000000, 120, '/sdcard/Movies/big-movie.mkv'),
      f(3200000, 15, '/sdcard/DCIM/Camera/IMG_1002.jpg'),
      f(700000, 8, '/sdcard/Documents/aadhaar-notes.pdf'),
      ...(process.env.MOCK_ADB_V2 ? [
        f(800000, 14, '/sdcard/Documents/Invoice.pdf'),
        f(850000, 13, '/sdcard/Download/Invoice (1).pdf'),       // naam similar, content ALAG
        f(600000, 20, '/sdcard/Documents/contract-final.pdf'),
        f(620000, 18, '/sdcard/Documents/contract-finl.pdf'),    // spelling-galti wala near-naam
        f(20000000, 25, '/sdcard/Movies/trip.mp4'),
        f(19000000, 24, '/sdcard/Download/trip-trimmed.mp4'),    // 80% tukde same
        f(5000000, 2, '/sdcard/Android/data/com.whatsapp/files/backup.db'),
        f(300000, 2, '/sdcard/Android/media/com.whatsapp/WhatsApp/Media/voice.opus'),
        f(3000000, 15, '/sdcard/DCIM/शादी-वीडियो.mp4'),
        f(3000000, 14, '/sdcard/Download/शादी-वीडियो (1).mp4'),
        f(4100000, 9, '/sdcard/Download/📸 birthday photo.jpg'),
        f(3200000, 9, '/sdcard/Movies/movie [1080p].mkv'),
        f(3100000, 9, "/sdcard/Download/it's a file.mp4"),
        f(0, 9, '/sdcard/Download/khali.txt'),
        f(3000000, 9, '/sdcard/Download/how to install app.mp4'),
        f(2800000, 9, '/sdcard/Download/' + 'bahut-lamba-naam-'.repeat(12) + 'file.mp4'),
      ] : []),
    ].join('\n'));
  }
}

function oldAndroid(c) {
  const M = {
    'getprop': `
[ro.product.brand]: [Micromax]
[ro.product.manufacturer]: [Micromax]
[ro.product.model]: [Old Phone]
[ro.build.version.release]: [6.0.1]
[ro.build.version.sdk]: [23]
[ro.build.version.security_patch]: [2017-05-01]
[ro.build.type]: [user]
[ro.build.tags]: [release-keys]
[ro.product.cpu.abi]: [armeabi-v7a]
[ro.crypto.state]: [unencrypted]
[gsm.sim.state]: [READY]`,
    'getenforce': 'Enforcing',
    'cat /proc/uptime': '90000.00 1.00',
    'cat /proc/cpuinfo': 'processor\t: 0\nprocessor\t: 1\nHardware\t: MT6735',
    'cat /proc/meminfo': 'MemTotal:        1900000 kB\nMemFree:          200000 kB',
    'df': 'Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/block/mmc 12000000 11000000 1000000 92% /data',
    'dumpsys battery': '  status: 3\n  health: 2\n  level: 38\n  voltage: 3800\n  temperature: 320',
    'pm list packages -3': 'package:com.whatsapp\npackage:com.oldschool.torch',
    'pm list packages -s': 'package:android\npackage:com.android.settings',
    'ps': 'USER PID PPID VSIZE RSS NAME\nu0_a123 1234 200 900000 50000 com.whatsapp\nsystem 500 200 800000 90000 system_server',
  };
  if (c.startsWith('settings get ')) out('null');
  if (M[c]) out(M[c]);
  if (c.startsWith('dumpsys package ')) out('Package [x]:\n    userId=10123\n    versionName=1.0\n      android.permission.CAMERA');
  if (c.startsWith('find /sdcard') && c.includes('-exec ls')) fail('find: -exec not supported');
  if (c.startsWith('find /sdcard')) out('/sdcard/DCIM/IMG_1.jpg\n/sdcard/Download/app.apk\n/sdcard/Music/song.mp3');
  // Everything else: purana Android — command hi nahi hai
  fail('sh: ' + c.split(' ')[0] + ': not found');
}
