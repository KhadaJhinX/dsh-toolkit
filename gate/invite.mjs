#!/usr/bin/env node
// 生成 / 查看 / 作废 云端 DSH 的临时一次性访问链接。
// 数据文件与 gate 共用：/opt/dsh/gate/invites.json（只存 token 的 sha256）
import fs from 'node:fs';
import crypto from 'node:crypto';

const FILE = '/opt/dsh/gate/invites.json';
const BASE = process.env.INVITE_BASE || 'https://<YOUR_HOST>:8000';

function load() {
  try {
    const raw = JSON.parse(fs.readFileSync(FILE, 'utf8'));
    return Array.isArray(raw.invites) ? raw.invites : [];
  } catch { return []; }
}
function save(list) {
  const tmp = `${FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify({ version: 1, invites: list }, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, FILE);
}
function parseDur(v, def) {
  if (!v) return def;
  const m = String(v).trim().match(/^(\d+)\s*([smhd])$/i);
  if (!m) return def;
  const n = Number(m[1]);
  const unit = m[2].toLowerCase();
  return n * ({ s: 1, m: 60, h: 3600, d: 86400 }[unit] || 1);
}
function fmt(ts) {
  if (!ts) return '-';
  return new Date(ts).toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai', hour12: false });
}
function dur(sec) {
  if (sec >= 86400) return `${Math.round(sec / 86400)} 天`;
  if (sec >= 3600) return `${(sec / 3600).toFixed(sec % 3600 ? 1 : 0)} 小时`;
  return `${Math.max(1, Math.round(sec / 60))} 分钟`;
}

const argv = process.argv.slice(2);
const cmd = argv[0] || 'help';
const opt = (name, def) => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : def;
};
const flag = (name) => argv.includes(`--${name}`);

if (cmd === 'new') {
  const count = Math.max(1, Math.min(Number(opt('count', 1)) || 1, 500));
  const uses = Math.max(1, Math.min(Number(opt('uses', 1)) || 1, 50));
  const ttl = parseDur(opt('ttl', '30d'), 30 * 86400);
  const note = opt('note', '');
  const outFile = opt('out', '');
  const list = load();
  const out = [];
  for (let i = 0; i < count; i++) {
    const token = crypto.randomBytes(24).toString('base64url').replace(/[-_]/g, (c) => (c === '-' ? 'a' : 'b'));
    const rec = {
      id: crypto.randomBytes(9).toString('hex'),
      hash: crypto.createHash('sha256').update(token, 'utf8').digest('hex'),
      createdAt: Date.now(),
      expireAt: Date.now() + ttl * 1000,
      maxUses: uses,
      used: 0,
      revoked: false,
      note: note || undefined,
      lastUsedAt: null,
      lastIP: null,
    };
    list.push(rec);
    out.push({ url: `${BASE}/i/${token}`, rec });
  }
  save(list);

  if (outFile) {
    const body = out.map((o) => o.url).join('\n') + '\n';
    fs.writeFileSync(outFile, body, { mode: 0o600 });
    try { fs.chmodSync(outFile, 0o600); } catch {}
    console.log(`已生成 ${out.length} 条一次性链接，已写入 ${outFile}（每条只能用一次，进页面后刷新即失效）`);
    process.exit(0);
  }

  console.log(`已生成 ${out.length} 条一次性链接（每条 ${uses} 次，用掉或刷新后即失效）\n`);
  out.forEach((o, i) => {
    console.log(`${i + 1}. ${o.url}`);
    console.log(`   id=${o.rec.id}${o.rec.note ? `  备注=${o.rec.note}` : ''}`);
  });
  console.log('\n发给对方后，点开链接要按一次「进入 DeepSeekRuntime」才生效（避免微信/QQ 预览把链接吃掉）。');
  console.log('进去之后刷新或关掉再打开都会失效，对方需要你再给一条新链接。');
  process.exit(0);
}

if (cmd === 'list') {
  const list = load().sort((a, b) => b.createdAt - a.createdAt);
  if (!list.length) { console.log('（没有任何临时链接）'); process.exit(0); }
  console.log('id       状态      已用/上限  创建时间            兜底到期            最后一次使用            备注');
  for (const r of list) {
    const now = Date.now();
    const st = r.revoked ? '已作废' : now > r.expireAt ? '已过期' : (r.used || 0) >= (r.maxUses || 1) ? '已用完' : '可用';
    console.log(
      `${r.id.padEnd(8)} ${st.padEnd(8)} ${String(r.used || 0).padStart(2)}/${String(r.maxUses || 1).padEnd(3)}  ` +
      `${fmt(r.createdAt).padEnd(20)}${fmt(r.expireAt).padEnd(20)}${fmt(r.lastUsedAt).padEnd(22)}${r.note || ''}`
    );
  }
  process.exit(0);
}

if (cmd === 'revoke') {
  const key = argv[1];
  if (!key) { console.error('用法: invite.mjs revoke <id 或 token>'); process.exit(1); }
  const list = load();
  const h = crypto.createHash('sha256').update(key, 'utf8').digest('hex');
  let hit = 0;
  for (const r of list) {
    if (r.id === key || r.id.startsWith(key) || r.hash === h) { r.revoked = true; hit++; }
  }
  save(list);
  console.log(hit ? `已作废 ${hit} 条` : '没找到匹配的链接');
  process.exit(hit ? 0 : 1);
}

if (cmd === 'purge') {
  const list = load();
  const keep = list.filter((r) => Date.now() <= (r.expireAt || 0) + 86400 * 1000 && r.id);
  save(keep);
  console.log(`清理了 ${list.length - keep.length} 条过期记录，保留 ${keep.length} 条`);
  process.exit(0);
}

console.log(`用法:
  invite.mjs new [--count 3] [--uses 1] [--note "给谁"] [--out links.txt] [--ttl 30d]
  invite.mjs list
  invite.mjs revoke <id 或 token>
  invite.mjs purge

  --uses     每条链接可进入的次数（默认 1，用完即废）
  --out      把链接写成文件（一行一条，权限 600），只在终端不打印
  --ttl      链接本身的兜底有效期（默认 30d，页面不显示）`);
