'use strict';
// Duplicate helpers (v2): similar-name normalisation, small edit distance,
// and chunk-fingerprint maths. Pure functions, no I/O, no phone access —
// scan.js does the (read-only, on-device) hashing and feeds results here.
//
// Teen category saaf alag hain, kabhi milayi nahi jaatin:
//   1. Exact duplicate   = content bilkul same (hash), naam kuch bhi ho
//   2. Similar name      = naam lagbhag same, content same ya alag — label hota hai
//   3. Similar content   = tukdon (chunks) ke hash zyadatar match, pura same nahi

function splitName(name) {
  const m = String(name || '').match(/^(.*)\.([A-Za-z0-9]{1,8})$/);
  return m ? { stem: m[1], ext: m[2].toLowerCase() } : { stem: String(name || ''), ext: '' };
}

// "VID_2026 (1).mp4", "VID_2026 - Copy.mp4", "Copy of VID_2026.mp4",
// "IMG-20261211-WA0001(1).jpg", "photo_1.jpg" -> same normalised stem.
// Careful: IMG_1001 ka _1001 nahi katega (sirf 1-2 digit ka copy-suffix
// katata hai), warna saari camera photos ek group ban jaati.
function normalizeStem(name) {
  let { stem } = splitName(name);
  stem = stem.toLowerCase();
  stem = stem.replace(/^(copy of|copy_of|copy-)\s*/, '');
  // WhatsApp/Telegram re-save noise at the end
  stem = stem.replace(/[-_ ]?(thumb|thumbnail|compressed|edited|edit|final copy)$/i, '');
  let before;
  do {
    before = stem;
    stem = stem
      .replace(/\s*\(\d{1,3}\)\s*$/, '')              // (1)  (2)
      .replace(/\s*[-_ ]\s*copy(\s*\(\d{1,3}\))?\s*$/, '') // - Copy, _copy (2)
      .replace(/\s+copy\s*$/, '');
  } while (stem !== before);
  // Ek hi baar numeric copy-suffix: photo_1, file-2, "video 1".
  // Loop me kiya to Telegram ke photo_2026-12-11_10-30-00 ki date hi kat
  // jaati aur saal bhar ki photos ek group ban jaatin. IMG_1001 safe hai
  // (4 digit, ye pattern 1-2 digit ka hai).
  stem = stem.replace(/[-_ ]\d{1,2}$/, '');
  // Separator/punctuation differences are not real name differences.
  return stem.replace(/[._\-+]+/g, ' ').replace(/[^a-z0-9 ]/g, '').replace(/\s+/g, ' ').trim();
}

// Levenshtein, but gives up as soon as the answer must exceed `max`
// (ye sirf "lagbhag same naam" ke liye hai, poora dictionary match nahi).
function editDistance(a, b, max = 2) {
  a = String(a); b = String(b);
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    let rowMin = i;
    for (let j = 1; j <= b.length; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      rowMin = Math.min(rowMin, cur[j]);
    }
    if (rowMin > max) return max + 1;
    prev = cur;
  }
  return prev[b.length];
}

const CHUNK_BYTES = 64 * 1024;

// Absolute offsets, same scheme for similar-sized files, so chunks line up
// even when one copy has a bit appended/trimmed at the end. Step is a power
// of two (min 256 KB) chosen from size, max 12 chunks — hashing 64 KB per
// chunk on the phone is fast even for GB files.
function chunkOffsets(size) {
  if (!size || size < CHUNK_BYTES) return [0];
  let step = 256 * 1024;
  while (step * 8 < size && step < 256 * 1024 * 1024) step *= 2;
  const out = [];
  for (let o = 0; o < size && out.length < 12; o += step) out.push(o);
  return out;
}

// fingerprints: Map offset->hash. Only common offsets count; need at least
// 3 in common before we say anything at all.
function chunkSimilarity(a, b) {
  const common = [...a.keys()].filter((o) => b.has(o));
  if (common.length < 3) return null;
  const matched = common.filter((o) => a.get(o) === b.get(o)).length;
  return { percent: Math.round((matched / common.length) * 100), matched, common: common.length };
}

module.exports = { splitName, normalizeStem, editDistance, chunkOffsets, chunkSimilarity, CHUNK_BYTES };
