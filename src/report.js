'use strict';
// Reports: TXT + JSON + HTML, local only. Phone se aaya har string UNTRUSTED hai,
// isliye HTML me sab kuch escape hota hai. Koi external font/script/image nahi —
// report offline khulta hai aur kahin phone-home nahi karta.

const fs = require('node:fs');
const path = require('node:path');
const { escapeHtml: e, humanBytes, nowStamp } = require('./util');

function flat(obj, prefix = '', out = []) {
  if (obj == null || typeof obj !== 'object') return out;
  for (const [k, v] of Object.entries(obj)) {
    if (v == null || v === '' || k === 'all') continue;
    const key = prefix ? prefix + '.' + k : k;
    if (Array.isArray(v)) {
      if (v.length && typeof v[0] !== 'object') out.push([key, v.join(', ')]);
    } else if (typeof v === 'object') flat(v, key, out);
    else out.push([key, /Bytes$/.test(k) ? `${humanBytes(v)} (${v} bytes)` : String(v)]);
  }
  return out;
}

function renderText(r) {
  const L = [];
  const line = (c = '=') => L.push(c.repeat(74));
  line(); L.push(`DROID SCANNER v${r.version} — ${r.mode.toUpperCase()} SCAN`); line();
  L.push(`Device : ${r.device.model || 'Android phone'}  (serial ${r.device.serial})`);
  L.push(`Time   : ${r.generatedAt}`);
  L.push(`Verdict: ${r.verdict}   Score: ${r.overallScore}/100`);
  L.push(r.verdictLine);
  L.push('');
  L.push('Category scores: ' + Object.entries(r.categoryScores).map(([k, v]) => `${k} ${v}`).join(' | '));
  L.push('Findings: ' + Object.entries(r.counts).map(([k, v]) => `${k} ${v}`).join(', '));
  if (r.caps.length) { L.push(''); L.push('Caps / limits is scan me:'); r.caps.forEach((c) => L.push('  - ' + c)); }
  L.push(''); line('-'); L.push('FINDINGS (pehle critical)'); line('-');
  for (const f of r.findings) {
    L.push(`[${f.severity.toUpperCase()}] (${f.category}) ${f.title}`);
    if (f.evidence) L.push('    ' + f.evidence.replace(/\n/g, '\n    '));
    if (f.fix) L.push('    Fix: ' + f.fix);
  }
  const S = r.sections;
  const section = (title, obj) => {
    if (!obj) return;
    L.push(''); line('-'); L.push(title); line('-');
    for (const [k, v] of flat(obj)) L.push(`  ${k}: ${v}`);
  };
  section('DEVICE', S.identity);
  section('HARDWARE (detected/responding via system)', S.hardware && { ...S.hardware, storage: undefined, features: S.hardware.features && { ...S.hardware.features, all: undefined } });
  if (S.hardware && S.hardware.storage) for (const s of S.hardware.storage) L.push(`  storage ${s.mount}: ${humanBytes(s.freeBytes)} free / ${humanBytes(s.totalBytes)}`);

  if (S.apps) {
    L.push(''); line('-'); L.push('APPS'); line('-');
    L.push(`  Third-party: ${S.apps.thirdPartyCount} | System: ${S.apps.systemCount} | Sideloaded: ${S.apps.sideloadedCount}`);
    L.push(`  Accessibility ON: ${(S.apps.accessibilityServices || []).join(', ') || 'none'}`);
    L.push(`  Device admins: ${(S.apps.deviceAdmins || []).join(', ') || 'none'}`);
    L.push(`  Notification listeners: ${(S.apps.notificationListeners || []).join(', ') || 'none'}`);
    L.push('  ' + (S.apps.note || ''));
    if (S.apps.statusCounts) L.push(`  Status: ${S.apps.statusCounts.secured} (secured) | ${S.apps.statusCounts.suspicious} (suspicious) | ${S.apps.statusCounts.infected} (infected)`);
    if (S.apps.statusLegend) L.push('  ' + S.apps.statusLegend);
    for (const a of (S.apps.thirdParty || [])) {
      L.push(`  [risk ${String(a.riskScore).padStart(3)}] ${a.name}  (${a.status || 'secured'})  (${a.installerLabel}${a.firstInstallTime ? ', installed ' + a.firstInstallTime : ''})`);
      if (a.riskReasons && a.riskReasons.length) L.push('         ' + a.riskReasons.join('; '));
    }
  }
  section('SYSTEM SECURITY', S.security);

  if (S.files) {
    L.push(''); line('-'); L.push('FILES'); line('-');
    L.push(`  Total files listed: ${S.files.totalFiles} | APKs: ${S.files.apkCount || 0} | Suspicious: ${S.files.suspiciousCount || 0}`);
    L.push('  ' + (S.files.note || ''));
    if (S.files.statusCounts) L.push(`  Status: ${S.files.statusCounts.secured} (secured) | ${S.files.statusCounts.suspicious} (suspicious) | ${S.files.statusCounts.infected} (infected)`);
    if (S.files.statusLegend) L.push('  ' + S.files.statusLegend);
    for (const x of (S.files.suspicious || []))
      L.push(`  ! ${x.path}  (${x.status || 'suspicious'})  (${x.size != null ? humanBytes(x.size) : 'size unknown'}${x.modified ? ', ' + x.modified : ''}) — ${x.flags.join('; ')}${x.hash ? '\n      hash: ' + x.hash : ''}`);
    if (S.files.largest) { L.push('  Sabse badi files:'); S.files.largest.forEach((x) => L.push(`    ${humanBytes(x.size).padStart(9)}  ${x.path}`)); }
  }

  if (S.access) {
    const a = S.access;
    L.push(''); line('-'); L.push('PERMISSIONS / ACCESS — kya scan hua, kya band hai aur kyun'); line('-');
    L.push('  ' + a.note);
    L.push(`  Mode: ${a.mode} | Total files seen: ${a.totalFilesSeen} | Cap: ${a.fileCap}` +
      (a.aliasOverlapRemoved ? ` | Alias overlap hataaya: ${a.aliasOverlapRemoved} (wahi file doosre raaste se)` : ''));
    L.push('  Scan hui jagah:');
    a.areasScanned.forEach((x) => L.push(`    ${x.path} — ${x.files} files [${x.status}]  (${x.label})`));
    if (a.importantSubAreas.length) {
      L.push('  Zaroori folders:');
      a.importantSubAreas.forEach((x) => L.push(`    ${x.path} — ${x.files} files [${x.status}]`));
    }
    if (a.aliasesSkipped.length) L.push('  Alias skip (wahi jagah, doosra naam): ' + a.aliasesSkipped.join('; '));
    L.push(`  MediaStore cross-check: ${a.mediaStore.status}` +
      (a.mediaStore.filesSeen ? ` (${a.mediaStore.filesSeen} files, ${a.mediaStore.extraFiles} listing se extra mile)` : ''));
    L.push(`  Root mode: ${a.rootMode.active ? 'ON — /data/data ke ' + a.rootMode.files + ' files, sirf path/size' : a.rootMode.requested ? 'maanga tha, lekin ' + (a.rootMode.reason || 'su nahi mila') : 'OFF (default; pehle-se-rooted phone par --root)'}`);
    L.push('  Band jagah (aur kyun — ye Android ki security hai):');
    a.areasBlocked.forEach((x) => { L.push('    X ' + x.path); L.push('      ' + x.reason); });
    L.push('  System partitions: ' + a.systemPartitions);
  }

  if (S.duplicates) {
    const d = S.duplicates;
    L.push(''); line('-'); L.push('DUPLICATE FILES — 3 category'); line('-');
    L.push('  ' + (d.categories || ''));
    L.push(''); L.push('  === 1. EXACT DUPLICATES (content bilkul same, naam chahe alag ho) ===');
    L.push(`  Method: ${d.method || 'n/a'} | Minimum size: ${humanBytes(d.minSizeBytes)}`);
    L.push(`  ${d.groups.length} group(s), ${d.duplicateFiles || 0} extra copy(ies), TOTAL WASTED: ${d.totalWastedHuman || '0 B'} (${d.totalWastedBytes} bytes)`);
    if (d.capped) L.push('  ' + d.capped);
    L.push('  ' + d.note);
    d.groups.forEach((g, i) => {
      L.push('');
      L.push(`  ${i + 1}. ${g.names.join(' / ')}  —  ${g.count} copies × ${g.sizeHuman} (${g.sizeBytes} bytes each)  |  WASTED: ${g.wastedHuman}${g.cacheOrThumbnailNoise ? '  [cache/thumbnail]' : ''}`);
      if (g.hash) L.push(`     hash: ${g.hash}`);
      g.paths.forEach((p) => L.push('     - ' + p));
      L.push('     Suggestion: ' + g.suggestion);
    });
    L.push(''); L.push('  === 2. SIMILAR NAAM (content same ya alag — label padho) ===');
    if (!(d.similarNames || []).length) L.push('    Koi similar-naam group nahi mila.');
    (d.similarNames || []).forEach((g, i) => {
      L.push(`  ${i + 1}. ${g.names.join(' / ')} — ${g.count} files, total ${g.totalHuman}  [${g.contentLabel}]`);
      g.files.forEach((x) => L.push(`     - ${x.path}  (${x.sizeHuman}, ${x.sizeBytes} bytes)`));
      L.push('     ' + g.suggestion);
    });
    L.push(''); L.push('  === 3. SIMILAR CONTENT (trim/edit wali copies, exact nahi) ===');
    const sc = d.similarContent || { pairs: [] };
    if (sc.note) L.push('  ' + sc.note);
    if (sc.skipped) L.push('  ' + sc.reason);
    if (sc.capped) L.push('  ' + sc.capped);
    if (!sc.pairs.length && !sc.skipped) L.push('    Koi similar-content jodi nahi mili (ya check Untested raha — findings dekho).');
    sc.pairs.forEach((x, i) => {
      L.push(`  ${i + 1}. ${x.similarityPercent}% same (${x.chunksMatched})`);
      L.push(`     - ${x.a.path}  (${x.a.sizeHuman})`);
      L.push(`     - ${x.b.path}  (${x.b.sizeHuman})`);
      L.push('     ' + x.suggestion);
    });
  }

  if (S.activity) {
    const a = S.activity;
    L.push(''); line('-'); L.push('BACKGROUND ACTIVITY, USAGE AUR BATTERY'); line('-');
    L.push('  ' + a.note);
    if (a.foregroundApp) L.push(`  Abhi screen par: ${a.foregroundApp}`);
    L.push(`  Background services: ${a.backgroundServiceCount != null ? a.backgroundServiceCount : a.backgroundServices.length} | Processes: ${a.processCount || 0} | Scheduled jobs: ${a.scheduledJobTotal || 0}`);
    L.push('  Background me kya chal raha hai (sabse purana pehle):');
    a.backgroundServices.slice(0, 30).forEach((s) => L.push(`    ${s.package} ${s.service} — ${s.runningFor} se${s.foregroundService ? ' [foreground service]' : ''}`));
    if (a.wakelocks.length) { L.push('  Wakelocks (phone ko sone kaun nahi de raha):'); a.wakelocks.forEach((w) => L.push(`    ${w.package || w.name} — ${w.name}${w.heldFor ? ' (' + w.heldFor + ' se)' : ''}`)); }
    const top = (title, rows, fmt) => { if (rows && rows.length) { L.push('  ' + title + ':'); rows.forEach((x, i) => L.push(`    ${i + 1}. ${fmt(x)}`)); } };
    top('Sabse zyada use hone wale apps (screen time)', a.topUsage, (x) => `${x.package} — ${x.foregroundTime}${x.launches ? ', ' + x.launches + ' baar khula' : ''}${x.lastUsed ? ', last: ' + x.lastUsed : ''}`);
    top('Sabse zyada CPU (abhi)', a.topCpu, (x) => `${x.process} — ${x.cpuPercent}%`);
    top('Sabse zyada RAM', a.topRam, (x) => `${x.process} — ${x.ramHuman}`);
    top('Sabse zyada storage (app + data)', a.topStorage, (x) => `${x.package} — ${x.totalHuman}`);
    top('Sabse zyada network', a.topNetwork, (x) => `${x.package} — ${x.human}`);
    top('Per-app battery estimate (Android ka estimate)', a.batterystats && a.batterystats.perApp, (x) => `${x.package} — ~${x.estimatedMah} mAh ${x.detail || ''}`);
    if (a.batterystats && Object.keys(a.batterystats.hints).length) {
      L.push('  Battery hints:'); Object.entries(a.batterystats.hints).forEach(([k, v]) => L.push(`    ${k}: ${v}`));
    }
    if (a.brightnessPercent != null) L.push(`  Brightness: ${a.brightnessPercent}%`);
    L.push(''); L.push('  *** BATTERY Q CONSUME HO RAHI HAI — main wajah, order me ***');
    if (!a.batteryCauses.length) L.push('    Is scan se koi saaf wajah nahi nikli (data limited tha — Untested findings dekho).');
    a.batteryCauses.forEach((c, i) => { L.push(`    ${i + 1}. ${c.cause}`); L.push(`       Saboot: ${c.evidence}`); L.push(`       Fix: ${c.fix}`); });
  }
  section('RUNTIME & NETWORK', S.runtime && { ...S.runtime, listeningPorts: undefined });
  if (S.runtime && S.runtime.listeningPorts) S.runtime.listeningPorts.forEach((p) => L.push(`  listening ${p.port}/${p.proto} — ${p.scope}`));

  L.push(''); line('-'); L.push('HONEST LIMITATIONS'); line('-');
  r.limitations.forEach((x) => L.push('  - ' + x));
  L.push(''); L.push('Audit log (exact read-only commands) alag file me hai: *-audit.txt');
  L.push('Scan ke baad USB/wireless debugging band kar do: Settings > Developer options > USB debugging OFF.');
  return L.join('\n') + '\n';
}

function renderHtml(r) {
  const sevColor = { critical: '#fc100d', high: '#d3494e', medium: '#b8860b', low: '#5a6b7a', info: '#0e8f48', untested: '#8a8a8a' };
  const table = (heads, rows) => rows.length
    ? `<div class="wrap"><table><tr>${heads.map((h) => `<th>${e(h)}</th>`).join('')}</tr>${rows.map((row) => `<tr>${row.map((c) => `<td>${e(c)}</td>`).join('')}</tr>`).join('')}</table></div>` : '<p class="muted">Data nahi mila (Untested findings dekho).</p>';
  const kv = (obj) => table(['Cheez', 'Value'], flat(obj || {}));
  const S = r.sections; const a = S.activity; const d = S.duplicates;
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Droid Scanner — ${e(r.device.model)}</title><style>
body{font-family:system-ui,Segoe UI,Roboto,Arial,sans-serif;background:#fcf9f0;color:#0a071f;margin:0;padding:24px;line-height:1.5}
main{max-width:980px;margin:auto}h1{margin:.2em 0}h2{margin-top:1.6em;border-bottom:2px solid #0a071f;padding-bottom:4px}
.card{background:#fff;border:1px solid #e4ddc8;border-radius:12px;padding:16px 20px;margin:14px 0}
.verdict{font-size:1.5em;font-weight:800}.muted{color:#666}.wrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:.92em}td,th{border-bottom:1px solid #eee5cf;padding:6px 8px;text-align:left;vertical-align:top;word-break:break-word}
.badge{display:inline-block;color:#fff;border-radius:6px;padding:1px 8px;font-size:.78em;font-weight:700;text-transform:uppercase}
pre{white-space:pre-wrap;word-break:break-word;background:#f6f1e2;padding:10px;border-radius:8px;font-size:.88em}
@media(prefers-color-scheme:dark){body{background:#0a071f;color:#fcf9f0}.card{background:#161233;border-color:#2c2560}td,th{border-color:#2c2560}pre{background:#161233}h2{border-color:#fcf9f0}}
</style></head><body><main>
<p class="muted">Droid Scanner v${e(r.version)} · ${e(r.mode)} scan · ${e(r.generatedAt)} · read-only, offline, local report</p>
<h1>${e(r.device.model || 'Android phone')}</h1>
<div class="card"><div class="verdict">${e(r.verdict)} — ${e(r.overallScore)}/100</div><p>${e(r.verdictLine)}</p>
<p>${Object.entries(r.categoryScores).map(([k, v]) => `<b>${e(k)}</b> ${e(v)}`).join(' &nbsp;·&nbsp; ')}</p>
${r.caps.length ? `<p class="muted">${r.caps.map(e).join('<br>')}</p>` : ''}</div>

<h2>Findings</h2>
${r.findings.map((f) => `<div class="card"><span class="badge" style="background:${sevColor[f.severity] || '#555'}">${e(f.severity)}</span> <b>${e(f.title)}</b> <span class="muted">(${e(f.category)})</span>${f.evidence ? `<pre>${e(f.evidence)}</pre>` : ''}${f.fix ? `<p><b>Fix:</b> ${e(f.fix)}</p>` : ''}</div>`).join('')}

${S.identity ? `<h2>Device</h2><div class="card">${kv(S.identity)}</div>` : ''}
${S.hardware ? `<h2>Hardware</h2><div class="card"><p class="muted">${e(S.hardware.note)}</p>${kv({ ...S.hardware, note: undefined, storage: undefined, features: S.hardware.features && { ...S.hardware.features, all: undefined } })}
${S.hardware.storage ? table(['Partition', 'Free', 'Total'], S.hardware.storage.map((s) => [s.mount, humanBytes(s.freeBytes), humanBytes(s.totalBytes)])) : ''}</div>` : ''}
${S.apps ? `<h2>Apps (${e(S.apps.thirdPartyCount)} third-party, ${e(S.apps.sideloadedCount)} sideloaded)</h2><div class="card"><p class="muted">${e(S.apps.note)}</p>
<p>${S.apps.statusCounts ? `<b>${e(S.apps.statusCounts.secured)} (secured) · ${e(S.apps.statusCounts.suspicious)} (suspicious) · ${e(S.apps.statusCounts.infected)} (infected)</b><br>` : ''}<span class="muted">${e(S.apps.statusLegend || '')}</span></p>
${table(['Status', 'Risk', 'App', 'Kahan se aaya', 'Installed', 'Wajah'], (S.apps.thirdParty || []).map((x) => ['(' + (x.status || 'secured') + ')', x.riskScore + '/100', x.name, x.installerLabel, x.firstInstallTime || '', (x.riskReasons || []).join('; ')]))}</div>` : ''}
${S.security ? `<h2>System security</h2><div class="card">${kv(S.security)}</div>` : ''}
${S.files ? `<h2>Files</h2><div class="card"><p class="muted">${e(S.files.note)}</p><p>${e(S.files.totalFiles)} files · ${e(S.files.apkCount || 0)} APK · ${e(S.files.suspiciousCount || 0)} suspicious</p>
<p>${S.files.statusCounts ? `<b>${e(S.files.statusCounts.secured)} (secured) · ${e(S.files.statusCounts.suspicious)} (suspicious) · ${e(S.files.statusCounts.infected)} (infected)</b><br>` : ''}<span class="muted">${e(S.files.statusLegend || '')}</span></p>
${table(['Status', 'Path', 'Size', 'Date', 'Flags', 'Hash'], (S.files.suspicious || []).map((x) => ['(' + (x.status || 'suspicious') + ')', x.path, x.size != null ? humanBytes(x.size) : '?', x.modified || '', x.flags.join('; '), x.hash || '']))}
<h3>Sabse badi files</h3>${table(['Size', 'Path'], (S.files.largest || []).map((x) => [humanBytes(x.size), x.path]))}</div>` : ''}
${S.access ? `<h2>Permissions / Access — kya scan hua, kya band hai</h2><div class="card"><p class="muted">${e(S.access.note)}</p>
<p>${e(S.access.mode)} · <b>${e(S.access.totalFilesSeen)} files seen</b> · cap ${e(S.access.fileCap)}${S.access.aliasOverlapRemoved ? ' · alias overlap hataaya ' + e(S.access.aliasOverlapRemoved) : ''}</p>
${table(['Jagah', 'Files', 'Status', 'Kya hai'], S.access.areasScanned.map((x) => [x.path, x.files, x.status, x.label]))}
${S.access.importantSubAreas.length ? table(['Zaroori folder', 'Files', 'Status'], S.access.importantSubAreas.map((x) => [x.path, x.files, x.status])) : ''}
<p><b>MediaStore:</b> ${e(S.access.mediaStore.status)}${S.access.mediaStore.filesSeen ? ' (' + e(S.access.mediaStore.filesSeen) + ' files, ' + e(S.access.mediaStore.extraFiles) + ' extra)' : ''}<br>
<b>Root mode:</b> ${e(S.access.rootMode.active ? 'ON, sirf path/size' : S.access.rootMode.requested ? (S.access.rootMode.reason || 'su nahi mila') : 'OFF (default)')}</p>
<h3>Band jagah, aur kyun</h3>${table(['Jagah', 'Kyun band hai'], S.access.areasBlocked.map((x) => [x.path, x.reason]))}
<p class="muted">${e(S.access.systemPartitions)}</p></div>` : ''}
${d ? `<h2>Duplicate files — ${e(d.totalWastedHuman || '0 B')} wasted (exact)</h2><div class="card"><p class="muted">${e(d.note)}<br>Method: ${e(d.method || 'n/a')}${d.capped ? '<br>' + e(d.capped) : ''}</p>
<p>${e(d.categories || '')}</p><h3>1. Exact duplicates (content bilkul same, naam chahe alag ho)</h3>
${d.groups.map((g, i) => `<div class="card"><b>${i + 1}. ${e(g.names.join(' / '))}</b> — ${e(g.count)} copies × ${e(g.sizeHuman)} (${e(g.sizeBytes)} bytes) · <b>wasted ${e(g.wastedHuman)}</b>${g.cacheOrThumbnailNoise ? ' · cache/thumbnail' : ''}${g.hash ? `<br><span class="muted">hash ${e(g.hash)}</span>` : ''}<pre>${e(g.paths.join('\n'))}</pre><p>${e(g.suggestion)}</p></div>`).join('') || '<p>Koi exact duplicate nahi mila.</p>'}
<h3>2. Similar naam (label padho — content same ya alag)</h3>
${(d.similarNames || []).map((g, i) => `<div class="card"><b>${i + 1}. ${e(g.names.join(' / '))}</b> — ${e(g.count)} files, ${e(g.totalHuman)}<br><b>${e(g.contentLabel)}</b><pre>${e(g.files.map((x) => x.path + '  (' + x.sizeHuman + ')').join('\n'))}</pre><p>${e(g.suggestion)}</p></div>`).join('') || '<p>Koi similar-naam group nahi mila.</p>'}
<h3>3. Similar content (trim/edit wali copies)</h3>
<p class="muted">${e((d.similarContent || {}).note || '')}${(d.similarContent || {}).skipped ? '<br>' + e(d.similarContent.reason) : ''}${(d.similarContent || {}).capped ? '<br>' + e(d.similarContent.capped) : ''}</p>
${((d.similarContent || {}).pairs || []).map((x, i) => `<div class="card"><b>${i + 1}. ${e(x.similarityPercent)}% same</b> (${e(x.chunksMatched)})<pre>${e(x.a.path + '  (' + x.a.sizeHuman + ')\n' + x.b.path + '  (' + x.b.sizeHuman + ')')}</pre><p>${e(x.suggestion)}</p></div>`).join('') || '<p>Koi similar-content jodi nahi mili.</p>'}
</div>` : ''}
${a ? `<h2>Background activity, usage aur battery</h2><div class="card"><p class="muted">${e(a.note)}</p>
<p>${a.foregroundApp ? 'Abhi screen par: <b>' + e(a.foregroundApp) + '</b> · ' : ''}Background services ${e(a.backgroundServiceCount != null ? a.backgroundServiceCount : a.backgroundServices.length)} · Processes ${e(a.processCount || 0)} · Jobs ${e(a.scheduledJobTotal || 0)}${a.brightnessPercent != null ? ' · Brightness ' + e(a.brightnessPercent) + '%' : ''}</p>
<h3>Background me kya chal raha hai, kitni der se</h3>${table(['App', 'Service', 'Kitni der se'], a.backgroundServices.slice(0, 40).map((s) => [s.package, s.service, s.runningFor]))}
<h3>Wakelocks</h3>${table(['App', 'Wakelock', 'Kitni der se'], a.wakelocks.map((w) => [w.package || '', w.name, w.heldFor || '']))}
<h3>Sabse zyada use hone wale apps</h3>${table(['App', 'Screen time', 'Baar khula', 'Last used'], a.topUsage.map((x) => [x.package, x.foregroundTime, x.launches || '', x.lastUsed || '']))}
<h3>Sabse zyada CPU / RAM / Storage / Network</h3>
${table(['CPU app', 'CPU %'], a.topCpu.map((x) => [x.process, x.cpuPercent + '%']))}
${table(['RAM app', 'RAM'], a.topRam.map((x) => [x.process, x.ramHuman]))}
${table(['Storage app', 'Total'], a.topStorage.map((x) => [x.package, x.totalHuman]))}
${table(['Network app', 'Data'], a.topNetwork.map((x) => [x.package, x.human]))}
<h3>Per-app battery estimate (Android ka estimate)</h3>${table(['App', 'Estimate', 'Detail'], ((a.batterystats || {}).perApp || []).map((x) => [x.package, '~' + x.estimatedMah + ' mAh', x.detail || '']))}
<h3>Battery q consume ho rahi hai — main wajah</h3>
${a.batteryCauses.length ? a.batteryCauses.map((c, i) => `<div class="card"><b>${i + 1}. ${e(c.cause)}</b><p><b>Saboot:</b> ${e(c.evidence)}</p><p><b>Fix:</b> ${e(c.fix)}</p></div>`).join('') : '<p>Is scan se saaf wajah nahi nikli — Untested findings dekho.</p>'}
</div>` : ''}
${S.runtime ? `<h2>Runtime &amp; network</h2><div class="card">${kv({ ...S.runtime, listeningPorts: undefined })}${table(['Port', 'Scope'], (S.runtime.listeningPorts || []).map((p) => [p.port + '/' + p.proto, p.scope]))}</div>` : ''}
<h2>Honest limitations</h2><div class="card"><ul>${r.limitations.map((x) => `<li>${e(x)}</li>`).join('')}</ul>
<p><b>Scan ke baad USB debugging band kar do:</b> Settings &gt; Developer options &gt; USB debugging OFF.</p></div>
</main></body></html>`;
}

function saveReports(result, outDir) {
  const dir = path.resolve(outDir);
  fs.mkdirSync(dir, { recursive: true });
  const base = 'droid-scanner-report-' + nowStamp();
  const files = {
    txt: path.join(dir, base + '.txt'),
    html: path.join(dir, base + '.html'),
    json: path.join(dir, base + '.json'),
    audit: path.join(dir, base + '-audit.txt'),
  };
  // Reports hamesha chosen output dir ke andar hi — path traversal ka chance nahi.
  for (const p of Object.values(files)) if (!path.resolve(p).startsWith(dir + path.sep)) throw new Error('Refusing to write outside output folder');
  fs.writeFileSync(files.txt, renderText(result));
  fs.writeFileSync(files.html, renderHtml(result));
  fs.writeFileSync(files.json, JSON.stringify(result, null, 2));
  fs.writeFileSync(files.audit,
    'AUDIT LOG — is scan me phone par chali har command (sab read-only).\n' +
    'Khud check kar lo: koi install/uninstall/delete/settings-change command nahi hai.\n' +
    'Serial privacy ke liye masked hai (jab tak --show-identifiers na diya ho).\n\n' +
    result.auditLog.map((x) => `${x.time}  ${x.ok ? 'ok  ' : 'FAIL'}  ${x.ms}ms  ${x.command}${x.reason ? '   (' + x.reason + ')' : ''}`).join('\n') + '\n');
  return files;
}

module.exports = { renderText, renderHtml, saveReports };
