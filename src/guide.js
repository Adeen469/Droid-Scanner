'use strict';
// Interactive connection guide (droid-scanner bina argument ke chalao to).
//
// Flow, Bilal ke kehne par: pehle poochho wired ya wireless -> usi hisaab se
// step-by-step guide karo, phone ki asli haalat dekh kar react karo ->
// connection bante hi kaam (deep scan) khud chalu, menu me bhatkana nahi.
//
// Saari I/O bahar se aati hai (adb, ask, log, sleep) taaki ye logic mock ke
// saath test ho sake — asli phone ke bina bhi.

const { maskIdentifier } = require('./util');
const { parseHostPort, isValidPairingCode, loadLocalConfig, saveLastWifi,
  wifiPair, wifiConnect, wifiEnableTcpip, phoneWifiIp } = require('./wifi');

function parseChoice(input, valid) {
  const v = String(input == null ? '' : input).trim().toLowerCase();
  return valid.includes(v) ? v : null;
}

function createGuide(deps) {
  const adb = deps.adb;
  const ask = deps.ask;
  const log = deps.log || console.log;
  const opts = deps.opts || {};
  const rootDir = deps.rootDir;
  const sleep = deps.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
  const pollsBeforeHelp = deps.pollsBeforeHelp || 10;
  const eof = deps.eof || (() => false); // stdin band = latko mat, saaf band karo
  const shown = (d) => `${d.model || 'Android phone'} (${d.connection || 'USB'}, ${opts.showIdentifiers ? d.serial : maskIdentifier(d.serial)})`;

  async function chooseReady(devices) {
    if (devices.length === 1) return devices[0];
    log('\nEk se zyada phone connected hain:');
    devices.forEach((d, i) => log(`  ${i + 1}. ${shown(d)}`));
    for (;;) {
      const ans = await ask('Kaunsa number scan karu? ');
      if (ans === '') return null;
      const d = devices[parseInt(ans, 10) - 1];
      if (d) return d;
      log(`  1 se ${devices.length} ke beech number do.`);
    }
  }

  // ---------------------------------------------------------- wired (USB)
  async function wiredGuide() {
    log(`
WIRED (USB cable) — step by step:

  Step 1. Phone me USB debugging ON karo (sirf pehli baar):
          Settings > About phone > "Build number" par 7 baar tap karo
          (Samsung: About phone > Software information > Build number
           Xiaomi: About phone > MIUI/HyperOS version par 7 baar)
          Phir Settings > Developer options > USB debugging ON.
  Step 2. DATA wali USB cable se phone PC se lagao.
          (Kuch cable sirf charging wali hoti hain — unse phone dikhega hi nahi.)
  Step 3. Phone UNLOCK rakho. "Allow USB debugging?" aaye to Allow dabao.

  Main phone ka wait kar raha hu... cable lagte hi khud pakad lunga.`);
    let lastState = '';
    let polls = 0;
    for (;;) {
      const { devices } = await adb.devices();
      const usb = devices.filter((d) => (d.connection || 'USB') === 'USB');
      const ready = usb.filter((d) => d.state === 'device');
      if (ready.length) {
        log('  ✓ Phone mil gaya aur permission bhi hai.');
        return chooseReady(ready);
      }
      const state = usb.some((d) => d.state === 'unauthorized') ? 'unauthorized'
        : usb.some((d) => d.state === 'offline') ? 'offline' : 'none';
      if (state !== lastState) {
        lastState = state; polls = 0;
        if (state === 'unauthorized')
          log('\n  ✓ Phone mil gaya! Ab PHONE KI SCREEN par dekho — "Allow USB debugging?" hoga.\n    "Always allow from this computer" tick karke ALLOW dabao. Main wait kar raha hu...');
        else if (state === 'offline')
          log('\n  Phone dikha lekin OFFLINE hai. Cable nikaal kar dubara lagao, doosra USB port try karo, phone unlock rakho...');
        else if (devices.some((d) => d.connection === 'Wi-Fi'))
          log('\n  USB par phone nahi hai (ek Wi-Fi phone pehle se connected hai — wireless chahiye to neeche w dabana). Cable ka wait kar raha hu...');
        else log('  … abhi phone nahi dikha, cable lagao (phone unlock rakho)');
      }
      if (++polls >= pollsBeforeHelp) {
        polls = 0;
        log(`
  Abhi tak nahi mila. Ye check karo:
    - Cable DATA wali hai? Doosri cable try karo (sabse aam wajah yahi hai)
    - USB debugging sach me ON hai? Phone unlock hai?
    - Phone par USB notification aaye to "File transfer / MTP" chuno
    - Windows par phone maker ka USB driver chahiye ho sakta hai (Samsung/Xiaomi/etc)`);
        const ans = parseChoice(await ask('\n  Enter = aur wait karo | w = wireless try karo | b = peeche | q = band: '), ['', 'w', 'b', 'q']);
        if (!ans && eof()) return null;
        if (ans === 'w') return 'wireless';
        if (ans === 'b') return 'back';
        if (ans === 'q') return null;
        lastState = '';
      }
      await sleep(2000);
    }
  }

  // ------------------------------------------------------- wireless (Wi-Fi)
  async function askHostPort(question) {
    for (;;) {
      const v = await ask(question);
      if (['b', 'q', ''].includes(v.toLowerCase()) && v !== '') return null;
      if (v === '' && eof()) return null;
      if (v === '') { log('  Kuch likha nahi. Phone ki screen par jo IP:port hai wo likho, ya b dabao peeche jaane ke liye.'); continue; }
      const t = parseHostPort(v);
      if (t) return t.target;
      log(`  Ye IP:port sahi nahi lag raha: "${v.slice(0, 40)}"`);
      log('  Aise chahiye: 192.168.1.5:37123  (phone ki screen se exact, beech me colon)');
    }
  }

  async function connectedWifiDevice(target) {
    for (let i = 0; i < 5; i++) {
      const { devices } = await adb.devices();
      const ready = devices.filter((d) => d.state === 'device' && d.connection === 'Wi-Fi');
      const exact = ready.find((d) => d.serial === target);
      if (exact) return exact;
      if (ready.length && i >= 2) return chooseReady(ready);
      await sleep(1000);
    }
    return null;
  }

  async function doConnect(target) {
    log('  Connect kar raha hu...');
    const r = await wifiConnect(adb, target);
    if (!r.ok) {
      log(`  Connect nahi hua (${(r.output || 'koi jawab nahi').slice(0, 120)})`);
      log('  Check karo: dono EK HI Wi-Fi par hain? Wireless debugging ON hai?');
      log('  Port har baar badalta hai — phone ki ABHI wali screen ka IP:port use karo.');
      return null;
    }
    saveLastWifi(rootDir, r.target);
    const d = await connectedWifiDevice(r.target);
    if (d) log('  ✓ Wi-Fi se connection ban gaya.');
    return d;
  }

  async function pairGuide() {
    log(`
  Android 11+ — pehli baar pair karna:

  Step 1. Phone aur PC ek hi Wi-Fi par hon. SIRF apne ghar ka Wi-Fi.
  Step 2. Phone: Settings > Developer options > Wireless debugging ON.
          (Developer options nahi hai? About phone > Build number par 7 tap.)
  Step 3. "Pair device with pairing code" dabao. Phone par IP:port aur
          6-digit code dikhega. Wo screen KHULI rakho — code jaldi expire hota hai.`);
    for (let attempt = 0; attempt < 3; attempt++) {
      const target = await askHostPort('\n  Pairing wala IP:port likho (b = peeche): ');
      if (!target) return 'back';
      let code = '';
      while (!isValidPairingCode(code)) {
        code = await ask('  6-digit code (save/log nahi hoga): ');
        if (code.toLowerCase() === 'b') return 'back';
        if (!isValidPairingCode(code)) log('  Code 6 digit ka hota hai, sirf number. Phone ki screen se dubara dekho.');
      }
      log('  Pair kar raha hu...');
      const r = await wifiPair(adb, target, code);
      code = '';
      if (!r.ok) {
        log(`  Pair nahi hua (${(r.output || 'koi jawab nahi').slice(0, 120)})`);
        log('  Aam wajah: code expire ho gaya, galat code, ya alag Wi-Fi.');
        log('  Phone par dubara "Pair device with pairing code" kholo — NAYA IP:port + code aayega.');
        continue;
      }
      log(`
  ✓ Pair ho gaya!
  Step 4. Ab phone ki Wireless debugging wali MAIN screen par jao.
          Wahan "IP address & Port" hoga — ye pairing wale se ALAG hota hai.`);
      const connectTarget = await askHostPort('  Wo IP:port likho (b = peeche): ');
      if (!connectTarget) return 'back';
      const d = await doConnect(connectTarget);
      if (d) return d;
    }
    log('  Teen baar nahi hua. Wi-Fi check karke dubara try karo, ya cable se kar lo — wo hamesha chalta hai.');
    return 'back';
  }

  async function oldAndroidGuide() {
    log(`
  Purana Android (<11): wireless debugging hota hi nahi, isliye ek baar
  cable se wireless ON karna padega. Uske baad cable hata sakte ho.`);
    const device = await wiredGuide();
    if (!device || typeof device === 'string') return device === 'wireless' ? 'back' : device;
    log(`
  ⚠️  Ye phone ka ADB port 5555 network par khol dega — us Wi-Fi par jo bhi
      hai, wo bina password phone ka shell le sakta hai. Sirf ghar ke Wi-Fi par,
      aur kaam hote hi "droid-scanner wifi off" chalana. Phone restart se bhi band ho jaata hai.`);
    const ans = (await ask('  Wireless ON karu? (yes/no) ')).toLowerCase();
    if (!['yes', 'y', 'haan', 'ha'].includes(ans)) { log('  Theek hai, kuch nahi kiya. Cable se hi scan kar lete hain.'); return device; }
    const ip = await phoneWifiIp(adb, device.serial);
    await wifiEnableTcpip(adb, device.serial, 5555);
    if (!ip) {
      log('  Phone ka Wi-Fi IP khud nahi mila. Settings > About phone > Status > IP address dekho.');
      const t = await askHostPort('  IP:5555 likho (b = peeche): ');
      return t ? (await doConnect(t)) || 'back' : 'back';
    }
    await sleep(1500);
    const d = await doConnect(`${ip}:5555`);
    if (d) log('  Ab USB cable hata sakte ho. Kaam ke baad ZAROOR: droid-scanner wifi off');
    return d || device;
  }

  async function wirelessGuide() {
    for (;;) {
      const last = loadLocalConfig(rootDir).lastWifi;
      log(`
WIRELESS (Wi-Fi) — bina cable. Phone aur PC ek hi (ghar ke) Wi-Fi par hon.

  1. Pehli baar hai — pair karna hai (Android 11+)
  2. Pehle se paired hai — IP:port se connect karo${last ? `\n  3. Last wala phone dubara jodo (${opts.showIdentifiers ? last.target : maskIdentifier(last.target)})` : ''}
  4. Purana Android (<11) — ek baar cable se wireless ON
  b. Peeche (wired/wireless phir se chuno)`);
      const valid = last ? ['1', '2', '3', '4', 'b', 'q'] : ['1', '2', '4', 'b', 'q'];
      let choice = null;
      while (!choice) {
        const raw = await ask('\nNumber dabao: ');
        if (raw === '' && eof()) return null;
        choice = parseChoice(raw, valid);
        if (!choice) log('  Samajh nahi aaya — upar wale number me se ek dabao, ya b peeche ke liye.');
      }
      if (choice === 'b') return 'back';
      if (choice === 'q') return null;
      let result = 'back';
      if (choice === '1') result = await pairGuide();
      else if (choice === '4') result = await oldAndroidGuide();
      else if (choice === '3') {
        log('  Last phone se jod raha hu... (port badal gaya ho to 2 wala raasta lo)');
        result = (await doConnect(last.target)) || 'back';
      } else {
        log('\n  Phone: Settings > Developer options > Wireless debugging ON.');
        log('  Main screen par "IP address & Port" dikhega.');
        const t = await askHostPort('  Wo IP:port likho (b = peeche): ');
        result = t ? (await doConnect(t)) || 'back' : 'back';
      }
      if (result && result !== 'back') return result;
      if (result === null) return null;
      // 'back' = wireless menu phir se
    }
  }

  // Pehla sawaal, phir guide, phir device. Return: device ya null (band).
  async function connectInteractive(preselected) {
    let mode = preselected || null;
    for (;;) {
      if (!mode) {
        log(`
Phone kaise connect karna hai?

  1. Wired (USB cable)   — tez aur sabse bharosemand
  2. Wireless (Wi-Fi)    — bina cable, Android 11+ best
  q. Band karo`);
        let choice = null;
        while (!choice) {
          const raw = await ask('\nNumber dabao (1/2): ');
          if (raw === '' && eof()) return null;
          choice = parseChoice(raw, ['1', '2', 'q', 'wired', 'wireless', 'usb', 'wifi']);
          if (!choice) log('  1 ya 2 dabao (q = band).');
        }
        if (choice === 'q') return null;
        mode = ['1', 'wired', 'usb'].includes(choice) ? 'wired' : 'wireless';
      }
      const result = mode === 'wired' ? await wiredGuide() : await wirelessGuide();
      if (result && typeof result === 'object') return result;
      if (result === null) return null;
      mode = result === 'wireless' ? 'wireless' : null; // 'back' = phir se poochho
    }
  }

  return { connectInteractive, wiredGuide, wirelessGuide, shown };
}

module.exports = { createGuide, parseChoice };
