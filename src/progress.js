'use strict';
// Live terminal progress — Bilal ki maang, bilkul usi style me:
//
//   scanned: /sdcard/Download/a.txt  [1/8500]  (secured)
//   scanned: /sdcard/Download/kyc.apk  [2/8500]  (infected) — scam-style APK
//   scanning: /sdcard/DCIM/c.jpg  [3/8500]
// Verdict sirf scanned hone par aata hai — scanning line par nahi, kyunki
// tab tak pata hi nahi hota. (secured) green, (suspicious) peela,
// (infected) laal bold. Thresholds aur imaandari: status.js
//
// Jo ho gaya wo green line ban kar upar reh jaata hai, jo abhi ho raha hai
// wo bright green me sabse neeche, wahi jagah update hota hai (carriage
// return + clear line) — flicker/spam nahi. Apps ke liye "scanning app:".
//
// Rang sirf asli terminal par: NO_COLOR, --no-color, ya pipe/file me
// output ho to koi escape code nahi jaata. Windows 10+ ke CMD/Terminal me
// Node ANSI khud chala deta hai; purane par --no-color hai.
// --quiet / --progress=summary = sirf section lines, per-file nahi (fast).

const GREEN = '\x1b[32m';
const BRIGHT_GREEN = '\x1b[1;92m';
const YELLOW = '\x1b[33m';
const RED = '\x1b[1;91m';
const DIM = '\x1b[2m';
const RESET = '\x1b[0m';
const CLEAR_LINE = '\r\x1b[2K';

class Progress {
  constructor(opts = {}) {
    this.stream = opts.stream || process.stdout;
    this.isTTY = opts.isTTY != null ? !!opts.isTTY : !!this.stream.isTTY;
    this.quiet = !!opts.quiet;
    this.color = opts.color != null ? !!opts.color
      : this.isTTY && !process.env.NO_COLOR && process.env.TERM !== 'dumb';
    this.width = opts.width || this.stream.columns || 100;
    this.current = null; // {verb, doneVerb, text, counter}
  }

  _c(code, text) { return this.color ? code + text + RESET : text; }
  _write(s) { this.stream.write(s); }

  // Section/phase line. Live line chal rahi ho to pehle use saaf karo.
  phase(text) {
    if (this.current && this.isTTY) this._write(CLEAR_LINE);
    this._write(this._c(DIM, '  … ' + text) + '\n');
    if (this.current && this.isTTY) this._renderLive();
  }

  // Ek item shuru: begin('/sdcard/x.jpg', {counter:'3/8500'})
  // Apps: begin('com.whatsapp', {verb:'scanning app', doneVerb:'scanned app'})
  // Hashing: begin(path, {verb:'hashing', doneVerb:'hashed'})
  begin(text, opts = {}) {
    if (this.quiet) return;
    if (this.current) this.end(); // pichla item line ban kar upar, phir naya neeche
    this.current = {
      verb: opts.verb || 'scanning',
      doneVerb: opts.doneVerb || 'scanned',
      text: String(text),
      counter: opts.counter || '',
    };
    if (this.isTTY) this._renderLive();
    // Pipe/file me live line ka matlab nahi — sirf final scanned lines jaati hain.
  }

  _renderLive() {
    if (!this.current) return;
    const { verb, text, counter } = this.current;
    let line = `${verb}: ${text}${counter ? '  [' + counter + ']' : ''}`;
    // Live line terminal se lambi ho to kaat do (warna wrap ho kar in-place
    // update toot jaata hai). Final scanned line me poora path aayega.
    // Array.from: emoji/Hindi akshar beech se na katein (surrogate pair safe)
    const chars = Array.from(line);
    if (chars.length > this.width - 1) line = chars.slice(0, Math.max(10, this.width - 2)).join('') + '…';
    this._write(CLEAR_LINE + this._c(BRIGHT_GREEN, line));
  }

  // Item ho gaya: permanent green line. tag = '⚠ suspicious' jaisa, severity
  // 'warn' (peela) ya 'bad' (laal).
  end(tag, severity) {
    if (this.quiet || !this.current) { this.current = null; return; }
    const { doneVerb, text, counter } = this.current;
    this.current = null;
    let line = this._c(GREEN, `${doneVerb}: ${text}${counter ? '  [' + counter + ']' : ''}`);
    if (tag) line += '  ' + this._c(severity === 'bad' ? RED : severity === 'warn' ? YELLOW : severity === 'ok' ? BRIGHT_GREEN : DIM, tag);
    this._write((this.isTTY ? CLEAR_LINE : '') + line + '\n');
  }

  // Kaam adhoora chhodna pade (error/Ctrl+C) to live line latki na rahe.
  clear() {
    if (this.current && this.isTTY) this._write(CLEAR_LINE);
    this.current = null;
  }
}

module.exports = { Progress, GREEN, BRIGHT_GREEN, CLEAR_LINE };
