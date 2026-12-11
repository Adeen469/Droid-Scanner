# Droid Scanner v2

Android phone ka **complete deep inspection USB ya Wi-Fi se**, tumhare apne PC se.
Sirf CLI hai — **koi website nahi, Docker nahi, admin rights nahi, npm install nahi.**
**100% read-only** (phone ka data delete/change kar hi nahi sakta), **100% offline**
scan, terminal par **live green progress** har file/app ke status ke saath —
(secured) / (suspicious) / (infected). Chalao, wired ya wireless chuno, guide
connection banayega aur deep scan khud chalu ho jayega.

Ye check karta hai:

- **Hardware hai ya nahi, chal raha hai ya nahi** — CPU/SoC, RAM, storage, battery
  (level/health/temperature/cycles), display + refresh rate, saare sensors,
  cameras, NFC, fingerprint, GPS, Bluetooth, Wi-Fi, IR blaster, touchscreen,
  audio, USB, thermals, SIM state
- **Malicious apps** — har app kahan se aaya (Play Store ya sideloaded APK),
  dangerous permissions, aur danger combos (Accessibility + SMS + Overlay =
  banking trojan pattern), device admin, notification listener (OTP padhne wala),
  default SMS/keyboard hijack, root/Magisk/Xposed/Frida/spyware indicators,
  har app ka risk score **wajah ke saath**
- **System security** — lock screen, bootloader unlocked?, verified boot,
  SELinux, security patch kitna purana, proxy, private DNS, user CA certificates,
  VPN, ADB-over-WiFi, root ke nishaan, writable system partition
- **Files** — storage me pade APK, scripts, hidden files, double-extension
  (`photo.jpg.apk`), KYC/bank/refund style scam APK, sabse badi files
- **Duplicate files, 3 category me** — exact (content bilkul same, **naam chahe
  alag ho**), similar naam (content same ya alag, label ke saath), aur similar
  content (trim/edit ki hui copy, tukdon ke hash se, % ke saath). Naam, size,
  **saare path**, wasted space sab
- **Permissions / Access report** — internal + SD card + USB-OTG + doosre
  profiles + MediaStore; kya scan hua, kya band hai aur **kyun**
- **Background activity** — abhi background me kya chal raha hai, **kitni der se**,
  wakelocks (phone ko sone kaun nahi de raha), scheduled jobs, alarms,
  sabse zyada use hone wale apps, sabse zyada CPU / RAM / storage / network
- **Battery q consume ho rahi hai** — ranked main wajah, saboot ke saath, aur fix
- **Network** — khule hue ports (5555 = ADB over Wi-Fi jaisi khatarnak cheez)

Report: **HTML + TXT + JSON + audit log**, sirf tumhare PC par.

---

## Pehli baar chalana (Windows)

Node.js chahiye (18 ya upar). Folder unzip karo, us folder me CMD kholo
(folder me Shift + Right click → "Open in Terminal" / "Open command window here"):

```
droid-scanner.cmd doctor
```

Agar `ADB: NAHI MILA` aaye to ek baar ye chalao. Ye **sirf official Google** se
ADB laata hai, isi folder ke `tools\` me rakhta hai, aur pehle tumse `yes` poochta hai:

```
droid-scanner.cmd setup-adb
```

Phir bas:

```
droid-scanner.cmd
```

**Pehle ye poochhega: wired (USB) ya wireless (Wi-Fi)?** Tumhare decision ke
hisaab se **step-by-step guide karega** — cable lagao, phone par Allow dabao,
ya Wi-Fi pairing code dalo — phone ki asli haalat dekh kar batata rahega ki
ab kya karna hai. **Connection bante hi deep scan khud chalu ho jayega**,
menu me bhatkana nahi padega. Scan ke baad menu milega (duplicates, battery,
dobara scan...). Pehle menu chahiye to `droid-scanner.cmd --menu`, pehla sawaal
skip karna hai to `--wired` ya `--wireless`.

### Terminal par live scan, green me

Jo scan ho gaya wo green line ban kar upar, jo abhi ho raha hai wo bright
green me neeche, poore path ke saath — aur side me status:

```
scanned: /sdcard/Download/a.txt  [1/8500]  (secured)
scanned: /sdcard/Download/kyc-update.apk  [2/8500]  (infected) scam-style APK
scanned app: com.whatsapp  [4/120]  (secured)
scanned app: com.sbi.kyc.update  [5/120]  (infected) risk 100/100, sideloaded
scanning: /sdcard/DCIM/c.jpg  [3/8500]
```

- **(secured)** green = is scan me koi risk nahi mila. **Ye 100% guarantee
  nahi hai** — koi tool wo nahi de sakta, isliye hum bolte bhi nahi.
- **(suspicious)** peela = kuch gadbad hai (sideloaded APK, khatarnak
  permissions, hidden executable) lekin pakka nahi — khud dekho.
- **(infected)** laal = mazboot malicious pattern (banking-trojan combo
  Accessibility+SMS+Overlay, stalkerware, photo ke bhesh me APK, KYC/bank
  scam) — turant action lo.

Magisk/root tool aam tor par (suspicious) aata hai, (infected) nahi — tinkerer
ke liye wo jaan-boojh kar lagaya hota hai. Tumne root nahi kiya tha to use
infected jitna hi serious lo. Hazaaron files par terminal slow lage to
`--quiet` (sirf section lines), rang band karna hai to `--no-color`.

> Linux/Mac par: `./droid-scanner` ya `node src/cli.js`

### Phone par USB debugging ON karna (ek baar)

1. **Settings → About phone → Build number** par **7 baar tap** karo.
   - Samsung: Settings → About phone → Software information → Build number
   - Xiaomi/Redmi: Settings → About phone → **MIUI/HyperOS version** par 7 baar
   - Purana Android (4–7): Settings → About phone → Build number, wahi milega
2. **Settings → Developer options → USB debugging ON**.
   - Xiaomi par "USB debugging" ke saath kabhi-kabhi "Install via USB" nahi chahiye —
     ye tool kuch install karta hi nahi.
3. Phone unlock rakho, **data wali** USB cable lagao (kuch cable sirf charging wali hoti hain).
4. Phone par **"Allow USB debugging?"** aayega → **Allow** dabao.
   Yahi tumhari permission hai; bina iske tool phone ko chhu bhi nahi sakta.

Device nahi dikha to `droid-scanner.cmd devices` chalao — tool khud batayega kya gadbad hai
(unauthorized = phone par Allow dabao, offline = cable dubara lagao, kuch nahi =
debugging/driver/cable check karo). Windows par kabhi-kabhi phone maker ka USB driver
chahiye hota hai.

**Scan ke baad USB/wireless debugging band kar do:** Settings → Developer options →
USB debugging OFF. "Revoke USB debugging authorizations" bhi dabao to best.

---

## Commands

```
droid-scanner                     Interactive: USB lagao, device dikhega, menu se chuno
droid-scanner devices             Connected devices        (--watch = lagataar)
droid-scanner doctor              Node / ADB / device sab theek hai?
droid-scanner setup-adb           Official Google ADB (sirf tumhare yes par)
droid-scanner scan                DEEP SCAN sab kuch
droid-scanner scan --quick        Jaldi wala scan
droid-scanner hardware            Sirf hardware
droid-scanner apps                Apps + malware heuristics
droid-scanner security            System security
droid-scanner files               Suspicious files
droid-scanner duplicates          Duplicate files 3 category me
droid-scanner duplicates --similar --min-size 2MB
droid-scanner wifi                Bina cable: Wi-Fi steps (pair/connect/enable/off)
droid-scanner activity            Background activity + usage
droid-scanner battery             Battery q consume ho rahi hai
```

Options: `--wired` / `--wireless` / `--menu`, `--root` (neeche dekho),
`--similar`, `--max-files <n>`, `--quiet`, `--no-color`, `--serial <id>`
(do phone lage hon), `--out <folder>`, `--show-identifiers`, `--adb <path>`, `--help`

Direct command (`scan`, `duplicates`...) wired/wireless nahi poochhta — phone
connected hai to seedha kaam, nahi hai to guide ki taraf ishara kar dega.

---

## Permissions: poora phone scan hota hai kya? Sach ye hai

ADB shell **legally jahan-jahan pahunch sakta hai, wo poora** scan hota hai:

- Internal storage poori (Download, DCIM, WhatsApp, `Android/data`,
  `Android/media`, `Android/obb` sab)
- **SD card aur USB-OTG** volumes, doosre user/profile ki shared storage
- `/data/local/tmp`, aur **MediaStore cross-check** (listing se chooti files)
- `/sdcard` = `/storage/emulated/0` ek hi jagah hai — alias dedupe hota hai,
  warna har file apni hi duplicate ban jaati

**Band kya hai, aur kyun:** `/data/data` (har app ka private data — chats ke
database, login tokens) bina root ke **koi app ya tool nahi padh sakta**, hum
bhi nahi. Yahi Android ki sabse badi security hai. Keystore/fingerprint data
root ke saath bhi nahi nikalta. Report me **Permissions / Access** section me
saaf likha aata hai kya mila (har jagah kitni files), kya band hai aur kyun —
"poora phone 100%" ka jhootha daava koi tool imaandari se nahi kar sakta.

**`--root` mode:** phone **pehle se rooted** hai to `--root` se `/data/data`
ka bhi sirf **path/size/date** dikh sakta hai — content kabhi nahi, database
kabhi nahi, hash tak nahi, duplicates me bhi nahi. Ye tool phone ko **root
nahi karta, exploit nahi chalata**. Default OFF hai, pehle warn + confirm karta hai.

## Offline: internet chahiye hi nahi

Ek baar ADB setup ho gaya, uske baad **hamesha offline** — scan code me
network module hi nahi hai (test isse verify karta hai). Pehli baar ADB ke liye
ya to internet se `setup-adb` (official Google), **ya doosre PC se
`platform-tools` folder pen-drive se laa kar `tools\` ke andar rakh do** —
tool khud dhoondh lega (Android Studio, Downloads, PATH bhi dekhta hai).
`droid-scanner doctor` batata hai: **Offline ready: HAAN/NAHI**. Wi-Fi scan me
bhi sirf ghar ke network par phone se baat hoti hai, internet nahi chahiye.
(Google ke ADB binaries zip me bundle nahi kiye — SDK license ki wajah se.)

## Wireless (bina cable) — aur Bluetooth kyun nahi

**Bluetooth se ye scan possible hi nahi hai.** Android ke ADB me Bluetooth ka
raasta hai hi nahi; Bluetooth sirf file bhejna/headphones ke liye hai — apps,
hardware, system, background activity us se kisi tool ko nahi mil sakti.
Jhootha "Bluetooth scan" banane ke bajaye asal non-wired raasta diya hai: **Wi-Fi**,
scan bilkul USB jaisa (thoda slow).

- **Android 11+:** Developer options > Wireless debugging ON > "Pair device
  with pairing code" → tool IP:port + 6-digit code poochhega (code kabhi
  save/log nahi hota), phir main screen wala IP:port. Last phone is PC par
  yaad rehta hai, `wifi reconnect` se ek tap me.
- **Purana Android:** ek baar cable se wireless ON (`wifi enable`, port 5555).
  ⚠️ Ye us Wi-Fi par kisi ko bhi shell de sakta hai — sirf ghar ke Wi-Fi par,
  kaam hote hi `droid-scanner wifi off`.
- Sirf apne ghar ka Wi-Fi. Kaam ke baad Wireless debugging OFF.

## Duplicates ke 3 type

1. **Exact** — poora hash same. `VID_2026.mp4` aur SD card par
   `birthday-final.mp4` ek hi video hai to pakda jayega, naam matter nahi karta.
2. **Similar naam** — `Invoice.pdf` / `Invoice (1).pdf`, `- Copy`, `_1`,
   spelling-galti (`contract-final` / `contract-finl`). Label batata hai
   content **same, alag ya mixed** — "alag" wali bina khole delete mat karna.
   `IMG_1001` aur `IMG_1002` agli photo hai, noise group nahi banta.
3. **Similar content** — tukdon (chunks) ke hash phone par hi bante hain;
   trim ki hui video 80% same dikhegi. **Limit:** resize/recompress ki hui
   photo aur re-encode video ke tukde bilkul badal jaate hain, wo nahi
   dikhegi — uske liye photos PC par copy karni padti, privacy ke liye hum
   wo karte hi nahi. Deep scan me ye check hota hai; `duplicates --similar`
   se zyada files par.

Delete kabhi nahi hota — teeno category me sirf suggestion milti hai.

Report default me isi folder ke **`reports\`** me banta hai:
`droid-scanner-report-YYYYMMDD-HHMMSS.html` (browser me kholo), `.txt`, `.json`,
aur `-audit.txt`.

Deep scan me kuch minute lag sakte hain — har app ki detail aur file hashing
phone par hoti hai. Progress screen par dikhta rahega. Ctrl+C se kabhi bhi band.

---

## Security guarantees (completely secure — ye design ka core hai)

1. **100% READ-ONLY phone par.** Kuch install, uninstall, delete ya change nahi hota.
   Settings nahi badalti, root exploit nahi, lock bypass nahi. Code me adb ke sirf
   read-only verbs allow hain (`devices`, `version`, `shell`, `get-state`) aur ek guard
   har device command ko check karta hai — `rm`, `dd` (likhne wala ho ya padhne wala),
   `su`, `pm install`, `settings put`, `find -delete`, `content delete`, `reboot`
   jaisi koi bhi cheez chalne se pehle rok di jaati hai. Do tang, saaf exception hain,
   dono data ko chhu nahi sakte: (a) Wi-Fi connection verbs (`pair/connect/tcpip/usb`)
   alag allowlist me, sirf jab tum `wifi` command/guide chalao — `tcpip` se pehle
   warning + confirm, `wifi off` wapas kar deta hai; (b) `--root` mode me sirf exact
   fixed read-only `/data/data` listing `su -c` ke andar — database padhna tak guard
   rok deta hai.
2. **Audit log.** Har scan ke saath `-audit.txt` banta hai jisme **exact har command**
   likhi hai jo phone par chali. Khud padh kar verify kar sakte ho ki sab read-only tha.
3. **100% offline scan.** Scan ke time **zero network call** — no telemetry, no cloud,
   no upload. Program ka eklauta network step `setup-adb` hai, jo sirf tumhare `yes`
   par hardcoded official Google URL (`dl.google.com`, HTTPS only) se ADB laata hai,
   size cap aur zip-slip protection ke saath.
4. **Personal content kabhi nahi.** Photos, messages, contacts, call logs, documents —
   kuch padha ya copy nahi hota. File/duplicate scan sirf **naam, path, size, date**
   dekhta hai, aur hash **phone par hi** banta hai. File ka content PC par kabhi nahi aata.
   Suspicious file kabhi download ya execute nahi hoti.
5. **Privacy by default.** IMEI, phone number, Wi-Fi ka naam, remote IP —
   **collect hi nahi hote.** Serial, proxy, DNS masked rehte hain
   (`R5***99`) jab tak tum khud `--show-identifiers` na do. Usage/battery data
   sensitive hota hai, isliye wo sirf tumhari local report me rehta hai — app ke naam
   aur time, koi content nahi. Report kisi ko bhejne se pehle soch lena.
6. **Koi shell injection nahi.** ADB hamesha argument array se chalta hai, PC shell
   kabhi nahi. Serial, package naam aur file path strict allowlist se pass hone par hi
   command me jaate hain; special character wale file naam skip ho jaate hain, escape
   karke risk nahi liya jaata.
7. **Phone ka data untrusted hai.** HTML report me sab kuch escape hota hai
   (malicious app naam se XSS nahi ho sakta), report me koi external font/script/image
   nahi hai, aur report sirf chune hue output folder ke andar likhi jaati hai.
8. **Zero dependencies.** Sirf Node.js standard library. `npm install` hi nahi hai,
   to supply-chain attack ka raasta hi nahi. Admin rights bhi nahi chahiye.
9. **Consent.** Sirf apna ya saaf permission wala phone scan karo. Phone par
   "Allow USB debugging" dabana hi consent gate hai — locked phone par ye tool
   kuch nahi kar sakta, aur karne ki koshish bhi nahi karta.

---

## Honest limitations (jhootha pass kabhi nahi)

- **"All Android versions" ka matlab:** tool har version par chalne ki koshish karta
  hai, command ke purane/naye dono variant try karta hai. Jo cheez us version ya OEM
  par ADB se milti hi nahi, wo **Untested + reason** ban kar aati hai — crash nahi,
  aur jhootha "OK" bhi nahi. Purane Android (6/7/8) par usage stats, batterystats,
  thermal, file sizes jaise hisse limited rahenge.
- **Bina root ke** `/data/data` (app-private data), doosre user/work profile ke apps
  aur kuch system hisse Android kisi ko nahi padhne deta. Ye Android ki security hai;
  ye tool root ya exploit use nahi karta. Isi liye verdict **"CLEAN-ISH"** hota hai,
  kabhi "100% virus free" nahi.
- **Malware check heuristic hai** — installer source + permission combos + known
  indicators. Antivirus guarantee nahi hai. "Flagged" ka matlab hai *khud dekho*,
  proven virus nahi. Root tools tinkerer ke liye normal hain, mummy-papa ke phone
  par red flag.
- **Hardware "detected/responding" check hota hai** — system ko sensor/camera dikh
  raha hai ya nahi. Camera se asli photo, mic, speaker, touch ke kone, buttons,
  charging speed — ye physical test haath se karne padte hain, isliye Untested aate hain.
- **Duplicates** accessible storage me dikhte hain (internal + SD card + USB-OTG +
  profiles + MediaStore). App-private folders nahi — root mode me bhi private
  files duplicates me nahi jaatin (unka hash tak nahi banta). Tool **delete kabhi
  nahi karta**. Hash tool na ho (bahut purana Android) to "possible duplicates"
  saaf likha aata hai. Similar-content recompress/resize wali copy nahi pakadta
  (upar wajah). Hindi/emoji/bracket wale naam chalte hain; quote (`'`) wale naam
  safety ke liye hash nahi hote, report me note aata hai.
- **(secured) ka matlab "is scan me risk nahi mila" hai**, 100% virus-free ka
  certificate nahi. (infected) mazboot pattern hai, lekin final faisla tumhara —
  report me har status ki wajah likhi hoti hai.
- **Bug-free ka imaandaar matlab:** mock phones par 64 tests (disconnect beech
  scan me, garbage OEM output, 5000 files, Unicode naam, timeout, Ctrl+C...) sab
  pass hain, lekin **asli phone par abhi test nahi hua**. Har company (Samsung/
  Xiaomi/Oppo...) ka `dumpsys` format thoda alag hota hai, isliye pehle real scan
  me kuch sections Untested aa sakte hain ya parser tweak maang sakte hain.
  Kuch gadbad ho to tool seedhi bhasha me batayega (stack trace nahi), technical
  detail local `droid-scanner-error.log` me hogi.
- **Battery/usage number Android ke estimate hain**, meter reading nahi, aur har OEM
  ka format alag hota hai. Jahan per-app mAh nahi milta, wajah CPU + wakelock + usage
  se banayi jaati hai aur ye report me likha hota hai. Percentage invent nahi hote.
- Bade phone par caps lagte hain (files/apps/hashing) taaki scan latka na rahe —
  cap laga to report me saaf likha aata hai.

---

## Agar kuch serious mile

Critical app (banking trojan pattern) mile to order ye rakho:
pehle phone ka internet band karo → Settings → Accessibility aur Device admin se
us app ki power hatao → uninstall karo → **doosre saaf phone/PC se** bank aur email
ka password badlo → bank ko inform karo. Bootloader unlocked + root ke nishaan
milein aur tumne khud nahi kiya tha, to stock firmware kisi trusted service centre
se karwana sabse saaf raasta hai.

## Tests

```
node tests/run-tests.js
```

Mock ADB ke saath poora suite chalta hai — **64 tests**: malicious modern phone,
purana Android 6, SD card/profile/MediaStore, 3 duplicate category, root mode
(denied + active), Wi-Fi pair/connect/enable, interactive guide ke state
transitions, live green display + (status), disconnect beech scan me, garbage
OEM output, 5000 files, Hindi/emoji naam, timeout, Ctrl+C, injection/XSS/
zip-slip/read-only guards. Koi real phone ya network nahi chahiye.
