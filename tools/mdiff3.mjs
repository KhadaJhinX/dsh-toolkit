// mdiff3.mjs — 双端清单比对（修正 mdiff2 的三处缺陷）
// 用法: node mdiff3.mjs <cloudManifest> <localManifest>
// 清单格式: "<rawSha1> <lfSha1> ./<relPath>"（由 manifest-gen.mjs 生成）
//
// 相对 mdiff2 的修正：
//  1) profile 槽位按侧折叠：云端只把 profiles/web/ 折成 profiles/PROFILE/，本机只把
//     profiles/desktop/ 折成 profiles/PROFILE/。旧版两侧都折，本机自带的 profiles/web/
//     与 profiles/desktop/ 会撞成同一键（实测 pnpm-workspace.yaml 因此误报）。
//  2) 备份文件（*.bak-* / *.BAK / *.broken-*）整类排除并单独计数，不折成同一名字，
//     避免多份备份互相覆盖造成假差异。
//  3) 三档判等：raw 相同 = 完全一致；raw 不同但 lf 相同 = 仅换行差异（CRLF/LF）；
//     否则才是真差异。旧版只有 raw 一档，把 CRLF 差异误报成真差异。
import { readFileSync } from 'node:fs';

const [, , cloudFile, localFile] = process.argv;
if (!cloudFile || !localFile) {
  console.error('usage: node mdiff3.mjs <cloudManifest> <localManifest>');
  process.exit(2);
}

const parse = (file) => {
  const map = new Map();
  for (const line of readFileSync(file, 'utf8').split('\n')) {
    const s = line.trim();
    if (!s) continue;
    const parts = s.split(/\s+/);
    if (parts.length < 3) continue;
    const [raw, lf, ...rest] = parts;
    map.set(rest.join(' ').replace(/^\.\//, ''), { raw, lf });
  }
  return map;
};

// 备份/过期产物：不参与比对，单独统计
// 覆盖 .bak-<ts> / .BAK / .broken-<ts> / .win-bak-<ts> / 尾缀 .bak
const isBackup = (p) =>
  /(^|\/)[^/]*\.(bak|BAK|broken|win-bak)(-[^/]*)?$/i.test(p) || /(^|\/)\.bak$/i.test(p);

const makeNorm = (side) => {
  const active = side === 'cloud' ? 'web' : 'desktop';
  const other = side === 'cloud' ? 'desktop' : 'web';
  return (p) =>
    p
      .replace(new RegExp(`^profiles/${active}/`), 'profiles/PROFILE/')
      .replace(new RegExp(`^profiles/${other}/`), `profiles/@${other}/`);
};

const build = (src, norm) => {
  const map = new Map();
  const backups = [];
  const dup = [];
  for (const [p, v] of src) {
    if (isBackup(p)) {
      backups.push(p);
      continue;
    }
    const k = norm(p);
    if (map.has(k)) {
      dup.push(`${k}  <=  ${map.get(k).path}  |  ${p}`);
      continue;
    }
    map.set(k, { ...v, path: p });
  }
  return { map, backups, dup };
};

const cloudRaw = parse(cloudFile);
const localRaw = parse(localFile);
const cloud = build(cloudRaw, makeNorm('cloud'));
const local = build(localRaw, makeNorm('local'));

console.log(`files: cloud=${cloudRaw.size} local=${localRaw.size}`);
console.log(`compared: cloud=${cloud.map.size} local=${local.map.size}  (备份已排除: cloud=${cloud.backups.length} local=${local.backups.length})`);
if (cloud.dup.length || local.dup.length) {
  console.log(`归一化撞键: cloud=${cloud.dup.length} local=${local.dup.length}`);
  for (const d of cloud.dup.slice(0, 5)) console.log('  [cloud] ' + d);
  for (const d of local.dup.slice(0, 5)) console.log('  [local] ' + d);
}

const onlyLocal = [...local.map.keys()].filter((k) => !cloud.map.has(k));
const onlyCloud = [...cloud.map.keys()].filter((k) => !local.map.has(k));

const identical = [];
const crlfOnly = [];
const differ = [];
for (const k of local.map.keys()) {
  const c = cloud.map.get(k);
  if (!c) continue;
  const l = local.map.get(k);
  if (c.raw === l.raw) identical.push(k);
  else if (c.lf === l.lf) crlfOnly.push(k);
  else differ.push(k);
}

console.log(
  `\nidentical=${identical.length} crlf-only=${crlfOnly.length} differ=${differ.length} ` +
    `onlyLocal=${onlyLocal.length} onlyCloud=${onlyCloud.length}`,
);

if (crlfOnly.length) {
  console.log('\n=== CRLF-ONLY（内容一致，仅换行符不同）===');
  for (const k of crlfOnly) console.log('  ' + k);
}

console.log('\n=== DIFFER（真实差异）===');
for (const k of differ) {
  const l = local.map.get(k);
  const c = cloud.map.get(k);
  console.log(`  ${k}`);
  console.log(`      local=${l.raw.slice(0, 10)} cloud=${c.raw.slice(0, 10)}`);
}

const group = (keys) => {
  const g = new Map();
  for (const k of keys) {
    const top = k.split('/').slice(0, 2).join('/');
    g.set(top, (g.get(top) || 0) + 1);
  }
  return [...g.entries()].sort((a, b) => b[1] - a[1]);
};

const showList = (title, keys) => {
  console.log(`\n=== ${title} ===`);
  for (const [k, n] of group(keys)) console.log(`  ${n}\t${k}`);
  const flat = keys.filter((k) => !k.includes('/'));
  if (flat.length) {
    console.log('  -- 顶层文件 --');
    for (const k of flat) console.log('    ' + k);
  }
};

showList('ONLY LOCAL', onlyLocal);
showList('ONLY CLOUD', onlyCloud);
