# CONTEXT.md — Droid Scanner

Project ki poori kahaani ek jagah: kya bana hai, kya baaki hai, aur kaunse
faisle kyun liye gaye. Naya session/agent yahin se shuru kare.

## Kya hai ye

Android phone ka deep inspection PC se, sirf CLI. Bilal ke Windows PC ke liye
bana (Node.js standard library only, zero dependencies, no Docker, no website,
no admin rights). Phone USB ya Wi-Fi se ADB ke zariye judta hai. Report local
HTML/TXT/JSON + audit log.

**Naam ki kahaani:** ye pehle "Phone Inspector CLI" (`phone-scan`) ke naam se
bana tha; 2026-12-11 ko Bilal ne final naam **Droid Scanner** chuna
(repo: `Adeen469/Droid-Scanner`). Launcher ab `droid-scanner.cmd` /
`droid-scanner` hai, reports `droid-scanner-report-*`, local config
`.droid-scanner-local.json` (purani `.phone-inspector-local.json` sirf
padhne ke fallback me hai, taaki yaad kiya Wi-Fi phone na khoye).
`phone-scan.cmd` / `phone-scan` chhote alias ke tor par bache hain jo seedha
naye launcher ko chalate hain — README sirf naya naam sikhata hai.
(Muse ki machine par disk folder abhi `~/workspace/phone-inspector-cli/`
hi hai, paths na tootein isliye; andar sab kuch Droid Scanner hai.)

## Kya ban chuka hai

### v1 (2026-12-11)
- ADB transport: argument-array spawn, read-only verb allowlist + shell guard,
  audit log har command ka, masked serial
- Device identity/boot, hardware detected/responding, apps + malware
  heuristics (risk score wajah ke saath), system security, suspicious files,
  hash-confirmed duplicates, background activity + usage + battery drain ki
  ranked wajah, runtime/network ports
- Verdict CLEAN-ISH / NEEDS ATTENTION / HIGH RISK, Untested hamesha reason ke saath
- `doctor`, `setup-adb` (official Google, sirf user ke yes par), mock-ADB tests

### v2 (2026-12-11)
- **Interactive guide:** pehle wired ya wireless poochhta hai, usi hisaab se
  step-by-step guide (phone ki asli haalat par react karta hai — unauthorized
  par "ALLOW dabao", offline par cable tips, galat code/IP par re-prompt),
  **connection bante hi deep scan khud chalu**, scan ke baad menu.
  `--wired` / `--wireless` / `--menu`; direct commands prompt nahi thopte
- **Live green terminal display:** `scanned: <poora path> [n/total] (status)`
  upar, `scanning:` bright green neeche in-place; apps, hashing, chunk checks,
  hardware/security checks sab. `--quiet`, `--no-color`, NO_COLOR, pipe-safe
- **Status har file/app par:** (secured) green / (suspicious) peela /
  (infected) laal — thresholds `src/status.js` me, legend report me, summary counts
- **Maximum storage coverage:** internal + SD card + USB-OTG + doosre profiles
  + `/data/local/tmp` + MediaStore cross-check, alias dedupe (`/sdcard` =
  `/storage/emulated/0`), **Permissions/Access section** (kya mila, kya band,
  kyun). Optional `--root`: sirf pehle-se-rooted phone, sirf path/size
- **Duplicates 3 category:** exact (content, naam chahe alag), similar naam
  (same/alag/mixed label, spelling-galti bhi, IMG_1001/1002 noise nahi),
  similar content (chunk fingerprints phone par, % ke saath)
- **Wireless Wi-Fi ADB:** Android 11+ pair/connect, last phone yaad (local
  file, gitignored), purana Android `wifi enable` warning ke saath, `wifi off`
- **Fully offline** scan (static test: network module sirf setup-adb me),
  `doctor` me "Offline ready: HAAN/NAHI", platform-tools manual copy bhi chalta hai
- **Hardening pass:** disconnect beech scan me, garbage OEM output, 5000 files,
  Hindi/emoji/bracket naam, gayab file, timeout, Ctrl+C, friendly errors
  (stack trace user ko nahi, local log me). **64 mock tests, sab pass** (rename test samet)

## Kya baaki hai

- **Asli phone par pehla real test** (Bilal ke PC par) — sabse zaroori. OEM
  `dumpsys` formats alag hote hain; pehle real report/audit dekh kar parsers
  tune karne pad sakte hain. Tab tak "bug-free on real hardware" ka daava NAHI
- Uske baad soch sakte hain: perceptual photo matching (sirf explicit opt-in,
  kyunki photos PC par laani padti), Mac/Linux real-device check, agent release
  packaging, LICENSE choose karna (abhi nahi chuna)

## Faisle aur boundaries (ye kabhi mat todo)

1. **Phone ka data delete/change kabhi nahi.** Read-only by construction:
   verb allowlist + guard (`rm`/`dd`/`su`/`pm install`/`settings put`/
   `find -delete`/`content delete` sab rukte hain). Do tang exception, dono
   data nahi chhute: Wi-Fi connection verbs alag allowlist me (sirf user ke
   `wifi` command/guide se), aur `--root` me exact fixed read-only listing.
2. **Completely secure / offline:** zero telemetry, zero cloud, scan me zero
   internet. Eklauta network step `setup-adb` (hardcoded official Google,
   user ke yes par). Personal content (photo/message/contacts) kabhi nahi
   padha/copy hota — sirf naam/path/size/hash, hash phone par hi. IMEI/number/
   Wi-Fi naam collect hi nahi; serial/IP masked default. Pairing code kabhi
   store/log nahi.
3. **No rooting, no exploit, no lock bypass.** `--root` sirf pehle-se-rooted
   phone par, metadata only. Bina root `/data/data` band hai — ye Android ki
   security hai, report me saaf likha aata hai.
4. **Bluetooth se scan impossible hai** (Android ADB me aisa transport nahi).
   Jhootha feature nahi banaya; non-wired raasta Wi-Fi hai.
5. **Imaandari:** heuristic ≠ antivirus. (secured) = "is scan me risk nahi
   mila", 100% guarantee nahi. Jo check na ho sake wo Untested + reason.
   Physical hardware test (camera photo, mic, touch) haath se hota hai.
   Similar-content recompress/resize wali copy nahi pakadta.
6. **Zero dependencies, Node stdlib only.** Supply-chain risk hi nahi.
7. Bilal Roman Hindi/Hinglish me baat karta hai — CLI, report aur README ki
   bhasha waisi hi simple Hinglish rakho.

## Structure

```
src/cli.js         commands, interactive flow, friendly errors
src/guide.js       wired/wireless guide (I/O bahar se — testable)
src/adb.js         eklauta phone transport + saare guards
src/scan.js        scan engine (fixed read-only commands)
src/duplicates.js  naam normalise, edit distance, chunk maths
src/status.js      (secured)/(suspicious)/(infected) thresholds
src/progress.js    live green terminal lines
src/wifi.js        Wi-Fi ADB (validation, pair/connect/tcpip)
src/report.js      HTML/TXT/JSON/audit, sab escaped, offline
src/setup-adb.js   eklauta network step (official Google)
src/util.js        allowlists, masking, parsers
tests/             mock ADB + 64 tests (node tests/run-tests.js)
sample-report/     nakli mock phone ki sample report (real data nahi)
```
