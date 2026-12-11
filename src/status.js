'use strict';
// Har file/app ke side me status: (secured) / (suspicious) / (infected).
//
// Teen state isliye, do nahi: heuristic scan har cheez ko 100% "safe" ya
// 100% "virus" nahi bol sakta, aur bolna jhooth hoga. Isliye:
//   (secured)    green — is scan me koi risk nahi mila
//   (suspicious) peela — kuch gadbad hai, pakka nahi; khud dekho
//   (infected)   laal  — mazboot malicious pattern; turant action lo

const STATUS_LEGEND =
  '(secured) = is scan me koi risk nahi mila — ye 100% guarantee NAHI hai, koi tool wo nahi de sakta. ' +
  '(suspicious) = kuch gadbad hai (sideloaded APK, khatarnak permissions, hidden executable) lekin pakka nahi — khud dekho, pehchante ho ya nahi. ' +
  '(infected) = mazboot malicious pattern (banking-trojan combo, stalkerware, photo ke bhesh me APK, KYC/bank scam) — turant action lo, report ke findings padho.';

// App thresholds, existing explainable risk score se (scan.js):
//   infected   : risk >= 75 (trojan combo wali range) ya known stalkerware/
//                critical indicator, score kuch bhi ho
//   suspicious : risk >= 25, ya Play Store ke bahar se aaya (sideloaded) —
//                sideloaded app ko "secured" bolna galat hoga, chahe permissions kam hon
//   secured    : baaki sab
// Note: Magisk/root tool aam tor par (suspicious) aayega, (infected) nahi —
// tinkerer ke liye wo jaan-boojh kar lagaya hota hai. Tumne root nahi kiya tha
// to uske liye wo infected jitna hi serious hai; report me wajah likhi hoti hai.
function classifyApp(app) {
  if (!app) return 'secured';
  if (app.riskScore >= 75 || (app.indicator && app.indicator.severity === 'critical')) return 'infected';
  if (app.riskScore >= 25 || app.sideloaded) return 'suspicious';
  return 'secured';
}

// File thresholds, scanFiles ke flags se:
//   infected   : double-extension (photo.jpg.apk) ya scam-style executable
//                (KYC/bank/refund/remote-access naam wala APK) — inka koi
//                masoom kaaran lagbhag hota hi nahi
//   suspicious : storage me pada APK/script/executable, hidden executable,
//                Download/WhatsApp/Telegram me APK
//   secured    : baaki sab (photo, video, document, music...)
function classifyFile(flags, isSuspicious) {
  const f = flags || [];
  if (f.some((x) => x.includes('DOUBLE EXTENSION') || x.includes('scam-style'))) return 'infected';
  if (isSuspicious) return 'suspicious';
  return 'secured';
}

// Terminal rang: progress.js ki severity
function statusSeverity(status) {
  return status === 'infected' ? 'bad' : status === 'suspicious' ? 'warn' : 'ok';
}

function countStatuses(list, get = (x) => x.status) {
  const c = { secured: 0, suspicious: 0, infected: 0 };
  for (const x of list || []) { const s = get(x); if (c[s] != null) c[s]++; }
  return c;
}

module.exports = { classifyApp, classifyFile, statusSeverity, countStatuses, STATUS_LEGEND };
