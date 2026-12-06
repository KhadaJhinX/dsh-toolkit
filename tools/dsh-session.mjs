#!/usr/bin/env node
/**
 * dsh-session — 管理本机 / 云端 DSH 的会话：查看、导出、迁移、备份、比对、清理。
 *
 * 查看
 *   list    [--all] [--ws 关键词] [--limit N] [--json] [--remote]
 *   show    <sessionId> [--tail N] [--turns a-b] [--full] [--json] [-o file]
 *                       [--no-tools] [--no-reasoning] [--max-chars N] [--remote]
 *   search  <关键词> [--deep] [--limit N] [--json] [--remote]
 *   status  <sessionId> [--local] [--json]
 *
 * 迁移
 *   export  <sessionId> [-o file.tgz]                          单会话 → 包
 *   backup  [-o file.tgz] [--limit N] [--hidden] [--remote]     整端 → 一个包
 *   verify  <file.tgz>                                         校验包内 sha256
 *   import  <file.tgz> [--workspace <id|title>] [--force] [--dry-run]
 *   pull    <sessionId> [--workspace …] [--force] [--dry-run]   云端 → 本机
 *   push    <sessionId> [--workspace …] [--force] [--dry-run]   本机 → 云端
 *
 * 清理
 *   remove  <sessionId> [--yes] [--remote]
 *   prune   [--pattern mnemon-] [--days 7] [--limit N] [--force] [--yes] [--json]
 *           [--remote | --both]
 *
 * DSH_HOME 决定读写哪个 .dsh（默认 ~/.dsh）。
 * 包内结构（version 2）：
 *   manifest.json
 *   sessions/<sid>/session/*.jsonl.zstd     会话日志与附属文件
 *   sessions/<sid>/projcache.json           侧边栏索引（可缺）
 *   attachments/objects/<aa>/<sha256>       历史图片/文件（内容寻址、去重）
 *   INDEX.md                                仅 backup 生成的人类可读清单
 * version 1 的旧包仍可 import / verify。
 *
 * 远端：ssh + docker exec 到沙箱 dsh 容器，默认值见 R，
 * 全部可用环境变量覆盖（DSH_REMOTE_SSH / _PORT / _KEY / _CONTAINER / _HOME / _TOOL）。
 */
import {
  readFileSync, writeFileSync, existsSync, mkdirSync, readdirSync, statSync,
  rmSync, mkdtempSync, renameSync, copyFileSync, openSync, closeSync,
} from 'node:fs';
import { join, dirname, basename, resolve as resolvePath } from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { zstdDecompressSync, zstdCompressSync } from 'node:zlib';
import { tmpdir, homedir } from 'node:os';

const HOME = process.env.DSH_HOME || join(process.env.USERPROFILE || homedir(), '.dsh');
const PATHS = {
  sessions: join(HOME, 'sessions'),
  projcache: join(HOME, 'storages', 'session_projcache', 'sessions'),
  workspace: join(HOME, 'storages', 'workspace.json'),
};

const die = (msg) => { console.error('error: ' + msg); process.exit(1); };
// die() 是 process.exit，会跳过 finally，暂存目录得靠 exit 钩子兜底，否则中途失败一次就留一堆垃圾
const TMP_DIRS = new Set();
const mkStage = (prefix) => { const d = mkdtempSync(join(tmpdir(), prefix)); TMP_DIRS.add(d); return d; };
const dropStage = (d) => { try { rmSync(d, { recursive: true, force: true }); } catch { /* 已被清理 */ } TMP_DIRS.delete(d); };
process.on('exit', () => { for (const d of TMP_DIRS) { try { rmSync(d, { recursive: true, force: true }); } catch { /* ignore */ } } });
const sha256 = (f) => createHash('sha256').update(readFileSync(f)).digest('hex');
const readJson = (f) => JSON.parse(readFileSync(f, 'utf8'));
const writeJson = (f, obj) => {
  const tmp = f + '.tmp-' + randomUUID().slice(0, 8);
  writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n');
  renameSync(tmp, f);
};
const human = (n) => {
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
  if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
  if (n >= 1024) return (n / 1024).toFixed(0) + ' KB';
  return n + ' B';
};

// Windows 下 GNU tar 会把 "C:\..." 里的 C: 当成远程主机（rsh 规格）→ "Cannot connect to C"，
// 必须加 --force-local 才能用盘符开头的绝对路径；但 Windows 自带的 bsdtar / BSD 的 tar 不认这个开关。
// 所以先探测是不是 GNU tar，再决定加不加（Git Bash = GNU，PowerShell 里的 tar.exe = bsdtar）。
let _gnuTar;
function isGnuTar() {
  if (_gnuTar === undefined) {
    const r = spawnSync('tar', ['--version'], { encoding: 'utf8' });
    _gnuTar = /GNU tar/i.test(`${r.stdout ?? ''}${r.stderr ?? ''}`);
  }
  return _gnuTar;
}
const tarLocalFlags = () => (process.platform === 'win32' && isGnuTar() ? ['--force-local'] : []);
// Windows 的 bsdtar 打包会写 SCHILY.fflags 扩展头，GNU tar 解包时刷一屏 "Ignoring unknown extended header"，
// 纯噪音；只有 GNU tar 认这个开关，别的实现不能带。
const tarQuietFlags = () => (isGnuTar() ? ['--warning=no-unknown-keyword'] : []);

// MSYS/Git-Bash 的 tar 会把参数里的反斜杠当转义序列（\<you> → 八进制 → 'w97'），
// 所以交给 tar 的所有路径一律转成正斜杠，再配 --force-local 就稳了。
const tarPath = (p) => (process.platform === 'win32' ? String(p).replace(/\\/g, '/') : String(p));

function tarDir(outFile, dir) {
  // --owner/--group 抹掉本机 uid/gid：Windows 的 uid 在 Linux 上 chown 会失败
  const r = spawnSync('tar', ['-czf', tarPath(outFile), '--owner=0', '--group=0', '--numeric-owner',
    ...tarLocalFlags(), '-C', tarPath(dir), '.'], { stdio: 'inherit' });
  if (r.status !== 0) die('tar 打包失败: ' + outFile);
}

/** DSH 的会话桶名 = 工作区绝对路径把 : \ / 换成 - ，两侧各加 -- */
function bucketFor(workspacePath) {
  return '--' + String(workspacePath).replace(/[:\\/]+/g, '-').replace(/^-+|-+$/g, '') + '--';
}

function listBuckets() {
  if (!existsSync(PATHS.sessions)) return [];
  return readdirSync(PATHS.sessions).filter((n) => statSync(join(PATHS.sessions, n)).isDirectory());
}

function findSessionDir(sessionId) {
  for (const b of listBuckets()) {
    const d = join(PATHS.sessions, b, sessionId);
    if (existsSync(d)) return d;
  }
  return null;
}

/** 允许写短 id：精确 → 自动补 session- 前缀 → 唯一子串匹配。 */
function resolveSessionDir(id) {
  const hit = findSessionDir(id) || findSessionDir('session-' + id);
  if (hit) return hit;
  const cands = [];
  for (const b of listBuckets()) {
    for (const n of readdirSync(join(PATHS.sessions, b))) {
      if (n.includes(id)) cands.push(join(PATHS.sessions, b, n));
    }
  }
  if (cands.length === 1) return cands[0];
  if (cands.length > 1) die(`"${id}" 命中 ${cands.length} 个会话，请写全 id：\n  ` + cands.map((p) => basename(p)).join('\n  '));
  return null;
}

function loadWorkspace() {
  if (!existsSync(PATHS.workspace)) die('找不到 ' + PATHS.workspace + '（DSH_HOME 对吗？）');
  return readJson(PATHS.workspace);
}

function workspaceOf(ws, sessionId) {
  for (const [id, w] of Object.entries(ws.tables?.workspaces ?? {})) {
    if ((w.sessionIds ?? []).includes(sessionId)) return { id, ...w };
  }
  return null;
}

const toMs = (v) => {
  if (v === null || v === undefined) return 0;
  if (typeof v === 'number') return v;
  const t = Date.parse(String(v));
  return Number.isNaN(t) ? 0 : t;
};

function projSummary(json) {
  const rows = json?.record?.rows ?? {};
  const tl = rows.contextTimeline?.val ?? {};
  const outline = rows.turnOutline?.val ?? {};
  const statTurns = rows.sessionStats?.val?.turns;
  const turns = typeof statTurns === 'number' ? statTurns : (outline.turns ?? []).length;
  const lastUser = String(tl.lastUser ?? '').trim();
  // 标题优先取「真实标题」行：改过名的会话才不会显示成最后一句提问
  const titled = String(rows.title?.val ?? '').trim();
  const title = titled || lastUser || String(outline.turns?.[0]?.prompt ?? '').trim() || '(空会话)';
  // 侧边栏是「最后提问时间」倒序，不是创建时间；这里必须同口径，否则列表顺序和界面不一致
  const at = rows.sessionListMetadata?.val?.lastPromptAt ?? json?.record?.identity?.createdAt ?? null;
  return { turns, title: title.replace(/\s+/g, ' ').slice(0, 60), updatedAt: toMs(at) };
}

/** 会话 log 是多帧 zstd 拼接，node 的 zstdDecompressSync 只解首帧，这里逐帧解。 */
function eachFrame(raw, fn) {
  const MAGIC = Buffer.from([0x28, 0xb5, 0x2f, 0xfd]);
  const offsets = [];
  for (let i = raw.indexOf(MAGIC, 0); i >= 0; i = raw.indexOf(MAGIC, i + 4)) offsets.push(i);
  if (!offsets.length) return;
  for (let k = 0; k < offsets.length; k++) {
    // 压缩数据里可能恰好出现魔数，解不开就把下一帧一起吞进来重试
    let end = k + 1 < offsets.length ? offsets[k + 1] : raw.length;
    let out;
    for (let tries = 0; tries < 4; tries++) {
      try { out = zstdDecompressSync(raw.subarray(offsets[k], end)); break; } catch {
        if (k + 2 + tries >= offsets.length) { out = null; break; }
        end = offsets[k + 2 + tries];
      }
    }
    if (out) fn(out.toString('utf8'));
  }
}

/** 会话引用的图片/文件附件 id（sha256 十六进制）。附件对象是内容寻址的，漏搬就会 ATTACHMENT_NOT_FOUND。 */
const ATTACH_RE = /"attachmentId"\s*:\s*"sha256:([0-9a-f]{64})"/g;
const attachPath = (home, sha) => join(home, 'attachments', 'v1', 'objects', sha.slice(0, 2), sha);

function scanLog(logFile) {
  const ids = new Set();
  let header = null;
  const raw = readFileSync(logFile);
  let carry = '';
  eachFrame(raw, (text) => {
    const chunk = carry + text;
    for (const m of chunk.matchAll(ATTACH_RE)) ids.add(m[1]);
    if (!header) {
      const line = chunk.split('\n')[0].trim();
      if (line) { try { header = JSON.parse(line); } catch { /* header 跨帧，留到下一帧再试 */ } }
    }
    carry = chunk.slice(-160);
  });
  return { ids, agentPreset: header?.agentPreset ?? null };
}

// ---------------------------------------------------------------- list
function collectList() {
  const ws = loadWorkspace();
  const rows = [];
  for (const b of listBuckets()) {
    const bdir = join(PATHS.sessions, b);
    for (const sid of readdirSync(bdir)) {
      const dir = join(bdir, sid);
      if (!statSync(dir).isDirectory()) continue;
      const logf = join(dir, 'session.v4.jsonl.zstd');
      const size = existsSync(logf) ? statSync(logf).size : 0;
      const p = join(PATHS.projcache, sid + '.json');
      const pj = existsSync(p) ? readJson(p) : null;
      const meta = pj ? projSummary(pj) : { turns: '?', title: '(无索引)', updatedAt: 0 };
      const w = workspaceOf(ws, sid);
      rows.push({ sid, bucket: b, size, ...meta, registered: !!w, ws: w ? w.title || w.path : '(未登记)' });
    }
  }
  rows.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
  return rows;
}

function cmdList(opts) {
  if (opts.remote) {
    const args = ['list'];
    if (opts.all) args.push('--all');
    if (opts.ws) args.push('--ws', opts.ws);
    if (opts.limit !== undefined) args.push('--limit', String(opts.limit));
    if (opts.json) args.push('--json');
    const r = remoteExec(['docker', 'exec', '-e', `DSH_HOME=${R.home}`, R.container, 'node', R.tool, ...args]);
    if (r.stderr?.length) process.stderr.write(r.stderr.toString('utf8'));
    if (r.status !== 0) die('远端 list 失败（云端工具是否已同步最新版？）');
    const out = r.stdout.toString('utf8');
    emit(opts.json ? out : out.replace(/^DSH_HOME=/m, '[云端] DSH_HOME='), opts);
    return;
  }

  const rows = collectList();
  const all = opts.all ? rows : rows.filter((r) => r.registered);
  const kw = opts.ws ? String(opts.ws).toLowerCase() : null;
  const filtered = kw ? all.filter((r) => `${r.ws} ${r.bucket} ${r.title}`.toLowerCase().includes(kw)) : all;
  const limit = opts.limit === undefined ? 30 : Number(opts.limit);
  const shown = limit === 0 ? filtered : filtered.slice(0, limit);

  if (opts.json) {
    emit(JSON.stringify({
      home: HOME,
      total: rows.length,
      listed: filtered.length,
      workspaceFilter: opts.ws ?? null,
      sessions: shown.map((r) => ({
        sessionId: r.sid, size: r.size, turns: r.turns, title: r.title,
        workspace: r.ws, bucket: r.bucket,
        updatedAt: r.updatedAt ? new Date(r.updatedAt).toISOString() : null,
      })),
    }, null, 2), opts);
    return;
  }

  console.log(`DSH_HOME=${HOME}`);
  console.log(kw
    ? `共 ${rows.length} 个会话，工作区含 "${opts.ws}" 的 ${filtered.length} 个`
    : `共 ${rows.length} 个会话${opts.all ? '' : `，${all.length} 个在界面上可见（--all 看全部，含插件派生的子会话）`}`);
  console.log('（按最后提问时间倒序，与侧边栏一致）\n');
  for (const r of shown) {
    console.log(`${r.sid}\n  ${human(r.size).padStart(8)}  ${String(r.turns).padStart(3)} 轮  ${r.ws}  |  ${r.title}`);
  }
  if (filtered.length > shown.length) console.log(`\n... 还有 ${filtered.length - shown.length} 个（--limit 0 看全部）`);
  if (!filtered.length) console.log('  没有匹配的会话（--all 含未登记会话，--ws 换关键词）');
}

// ------------------------------------------------------- stage / bundle
/**
 * 把一个会话的日志、索引、附件引用收集进暂存目录（包内固定布局）：
 *   sessions/<sid>/session/*   +   sessions/<sid>/projcache.json
 */
function stageSession(rawId, stageRoot, ws = null) {
  const dir = resolveSessionDir(rawId);
  if (!dir) die('本机没有这个会话: ' + rawId);
  const sid = basename(dir);                       // 目录名才是真 id（界面上复制的 id 可能带 session- 前缀）
  const files = readdirSync(dir).filter((n) => statSync(join(dir, n)).isFile() && n !== 'session.lock');
  if (!files.length) die('会话目录是空的: ' + dir);

  const rel = join('sessions', sid);
  const sdir = join(stageRoot, rel, 'session');
  mkdirSync(sdir, { recursive: true });
  const entry = { sessionId: sid, dir: rel.split('\\').join('/'), files: [], agentPreset: null };

  for (const f of files) {
    copyFileSync(join(dir, f), join(sdir, f));
    entry.files.push({ name: f, size: statSync(join(sdir, f)).size, sha256: sha256(join(sdir, f)) });
  }

  const w = workspaceOf(ws ?? loadWorkspace(), sid);
  entry.sourceWorkspace = w ? { id: w.id, path: w.path, title: w.title } : null;

  const p = join(PATHS.projcache, sid + '.json');
  if (existsSync(p)) {
    const dst = join(stageRoot, rel, 'projcache.json');
    copyFileSync(p, dst);
    entry.projcache = { size: statSync(dst).size, sha256: sha256(dst) };
    entry.sourceCwd = readJson(p)?.record?.identity?.cwd ?? null;
    entry.summary = projSummary(readJson(p));
  } else {
    entry.projcache = null;
    entry.sourceCwd = null;
    entry.summary = null;
  }

  const attachIds = new Set();
  for (const f of entry.files) {
    if (!f.name.endsWith('.jsonl.zstd')) continue;
    const sc = scanLog(join(dir, f.name));
    for (const id of sc.ids) attachIds.add(id);
    if (sc.agentPreset) entry.agentPreset = sc.agentPreset;
  }
  return { dir, entry, attachIds };
}

/** 附件按 sha256 内容寻址，多会话共用同一个对象目录，天然去重。 */
function writeAttachments(stageRoot, attachIds) {
  const out = [];
  const missing = [];
  for (const sha of [...attachIds].sort()) {
    const src = attachPath(HOME, sha);
    if (!existsSync(src)) { missing.push(sha); continue; }
    const dst = join(stageRoot, 'attachments', 'objects', sha.slice(0, 2), sha);
    mkdirSync(dirname(dst), { recursive: true });
    copyFileSync(src, dst);
    out.push({ id: sha, size: statSync(src).size });
  }
  return { attachments: out, missing };
}

function bundleManifest(entries, attachments, missing) {
  const m = {
    tool: 'dsh-session', version: 2, exportedAt: new Date().toISOString(),
    sourceHome: HOME, sessions: entries, attachments,
  };
  if (missing.length) m.missingAttachments = missing;
  return m;
}

function writeOneBundle(rawId, outFile) {
  const stage = mkStage('dshsx-');
  try {
    const { entry, attachIds } = stageSession(rawId, stage);
    const { attachments, missing } = writeAttachments(stage, attachIds);
    const manifest = bundleManifest([entry], attachments, missing);
    writeFileSync(join(stage, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
    tarDir(outFile, stage);
    return { entry, attachments, missing };
  } finally {
    dropStage(stage);
  }
}

// -------------------------------------------------------------- export
function cmdExport(opts) {
  const rawId = opts._[0] || die('用法: export <sessionId> [-o out.tgz]');
  const probe = resolveSessionDir(rawId);
  if (!probe) die('本机没有这个会话: ' + rawId);
  const sid = basename(probe);
  const out = opts.o || `${sid.replace(/[^\w.-]/g, '_')}.tgz`;
  const { entry, attachments, missing } = writeOneBundle(sid, out);
  console.log(`已导出 ${sid}`);
  console.log(`  文件: ${out}  (${human(statSync(out).size)})`);
  console.log(`  内容: ${entry.files.length} 个会话文件 + ${entry.projcache ? '索引' : '无索引'} + manifest`);
  console.log(`  附件: ${attachments.length} 个对象${missing.length ? `（源端自己也缺 ${missing.length} 个，已记入 manifest）` : ''}`);
  console.log(`  执行器预设: ${entry.agentPreset ?? '?'}`);
  if (missing.length) console.log('  注意: 缺的附件是源端历史里本来就找不到的，导入后对应图片读不出来。');
}

// -------------------------------------------------------------- backup
function stampName() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}`;
}

function cmdBackup(opts) {
  const out = opts.o || `dsh-backup-${stampName()}.tgz`;
  const limit = opts.limit === undefined ? 0 : Number(opts.limit);

  if (opts.remote) {
    const rd = `/tmp/dshbk-${Date.now()}`;
    const flags = ['-o', `${rd}/bundle.tgz`];
    if (limit > 0) flags.push('--limit', String(limit));
    if (opts.hidden) flags.push('--hidden');
    remoteExec(['docker', 'exec', R.container, 'mkdir', '-p', rd]);
    console.log('[云端] 正在云端打包…');
    // 用 capture 而不是 inherit：远端那套「已备份 / 恢复: import /tmp/...」是本机内部路径，露出来只会误导
    const r = remoteExec(['docker', 'exec', '-e', `DSH_HOME=${R.home}`, R.container, 'node', R.tool, 'backup', ...flags]);
    if (r.status !== 0) {
      remoteExec(['docker', 'exec', R.container, 'rm', '-rf', rd]);
      const err = String(r.stderr ?? '').trim().split('\n').filter(Boolean).pop() ?? '';
      die('远端备份失败' + (err ? '：' + err : ''));
    }
    remoteGetTo(`${rd}/bundle.tgz`, out);
    remoteExec(['docker', 'exec', R.container, 'rm', '-rf', rd]);
    console.log(`已取回备份 ${out}  (${human(statSync(out).size)})`);
    console.log(`  恢复: node dsh-session.mjs import ${out}`);
    return;
  }

  const allRows = collectList();
  const rows = allRows.filter((r) => opts.hidden || r.registered);
  const picked = limit > 0 ? rows.slice(0, limit) : rows;
  if (!picked.length) die('没有可备份的会话');
  const skippedCount = allRows.length - rows.length;

  const ws = loadWorkspace();
  const stage = mkStage('dshbk-');
  const entries = [];
  const allAtt = new Set();
  let attachments = [];
  let missing = [];
  try {
    for (const row of picked) {
      const { entry, attachIds } = stageSession(row.sid, stage, ws);
      entries.push(entry);
      for (const a of attachIds) allAtt.add(a);
    }
    ({ attachments, missing } = writeAttachments(stage, allAtt));
    writeFileSync(join(stage, 'manifest.json'),
      JSON.stringify(bundleManifest(entries, attachments, missing), null, 2) + '\n');

    // 人在解包时不用再翻 manifest
    const L = ['# DSH 会话备份清单', '',
      `- 来源: ${HOME}`, `- 时间: ${new Date().toLocaleString('zh-CN', { hour12: false })}`,
      `- 会话: ${entries.length} 个`, `- 附件: ${attachments.length} 个对象`, ''];
    if (missing.length) L.push(`- 源端缺附件: ${missing.length} 个`, '');
    L.push('| # | sessionId | 轮数 | 大小 | 最后提问 | 标题 |', '|---|---|---|---|---|---|');
    entries.forEach((e, i) => {
      const bytes = e.files.reduce((s, f) => s + f.size, 0);
      const at = e.summary?.updatedAt ? new Date(e.summary.updatedAt).toLocaleString('zh-CN', { hour12: false }) : '?';
      const title = String(e.summary?.title ?? '').replace(/\|/g, '\\|');
      L.push(`| ${i + 1} | ${e.sessionId} | ${e.summary?.turns ?? '?'} | ${human(bytes)} | ${at} | ${title} |`);
    });
    writeFileSync(join(stage, 'INDEX.md'), L.join('\n') + '\n');

    tarDir(out, stage);
  } finally {
    dropStage(stage);
  }

  const bytes = entries.reduce((s, e) => s + e.files.reduce((x, f) => x + f.size, 0), 0);
  console.log(`已备份 ${entries.length} 个会话`);
  console.log(`  文件: ${out}  (${human(statSync(out).size)}，原始 ${human(bytes)})`);
  console.log(`  附件: ${attachments.length} 个对象${missing.length ? `（源端缺 ${missing.length} 个，已记入 manifest）` : ''}`);
  if (skippedCount > 0 && !opts.hidden) console.log(`  未包含 ${skippedCount} 个插件派生的隐藏会话（--hidden 一并备份）`);
  console.log(`  清单: 包内 INDEX.md`);
  console.log(`  恢复: node dsh-session.mjs import ${out}`);
}

// -------------------------------------------------------------- verify
function readBundle(file) {
  if (!existsSync(file)) die('找不到文件: ' + file);
  const stage = mkStage('dshsi-');
  // --no-same-owner 让解包忽略包内 uid/gid（Windows 导出的包在 Linux 上会 chown 失败）
  const r = spawnSync('tar', ['--no-same-owner', ...tarQuietFlags(), ...tarLocalFlags(), '-xzf', tarPath(file), '-C', tarPath(stage)], { stdio: 'inherit' });
  if (r.status !== 0) die('解包失败: ' + file);
  const mf = join(stage, 'manifest.json');
  if (!existsSync(mf)) die('包里没有 manifest.json，不是本工具导出的会话包');
  const manifest = readJson(mf);
  if (manifest.tool !== 'dsh-session') die('manifest.tool 不是 dsh-session');
  return { stage, manifest, sessions: normalizeEntries(manifest) };
}

/** v2 = sessions[]；v1 = 根上单个会话。统一成同一形状，后面只走一套逻辑。 */
function normalizeEntries(m) {
  if (Array.isArray(m.sessions)) {
    return m.sessions.map((e) => ({
      ...e,
      root: `${e.dir}/session`,
      pj: `${e.dir}/projcache.json`,
      files: e.files ?? [],
    }));
  }
  return [{
    sessionId: m.sessionId,
    root: 'session',
    pj: 'projcache.json',
    sourceCwd: m.sourceCwd ?? null,
    sourceWorkspace: m.sourceWorkspace ?? null,
    summary: m.summary ?? null,
    agentPreset: m.executor?.agentPreset ?? null,
    files: m.files ?? [],
    projcache: m.projcache ?? null,
  }];
}

function cmdVerify(file) {
  const { stage, manifest, sessions } = readBundle(file);
  let ok = true;
  for (const e of sessions) {
    console.log(`会话 ${e.sessionId}`);
    for (const f of e.files) {
      const p = join(stage, e.root, f.name);
      if (!existsSync(p)) { console.log(`  MISSING ${f.name}`); ok = false; continue; }
      const h = sha256(p);
      const good = h === f.sha256;
      if (!good) ok = false;
      console.log(`  ${good ? 'OK  ' : 'BAD '} ${f.name}  ${human(statSync(p).size)}  ${h.slice(0, 16)}`);
    }
    if (e.projcache) {
      const p = join(stage, e.pj);
      const good = existsSync(p) && sha256(p) === e.projcache.sha256;
      if (!good) ok = false;
      console.log(`  ${good ? 'OK  ' : 'BAD '} projcache.json`);
    }
  }
  let attOk = 0;
  for (const a of manifest.attachments ?? []) {
    const p = join(stage, 'attachments', 'objects', a.id.slice(0, 2), a.id);
    const good = existsSync(p) && sha256(p) === a.id;
    if (!good) { ok = false; console.log(`  BAD  attachment ${a.id.slice(0, 16)}`); }
    else attOk++;
  }
  if ((manifest.attachments ?? []).length) console.log(`  OK   attachments ${attOk}/${manifest.attachments.length}`);
  if (manifest.missingAttachments?.length) console.log(`  注意 源端缺附件 ${manifest.missingAttachments.length} 个（包内本来就没有）`);
  console.log(`\n导出时间 ${manifest.exportedAt}  会话 ${sessions.length} 个  源端 ${manifest.sourceHome ?? '?'}`);
  dropStage(stage);
  console.log(ok ? '\n结果: 校验通过' : '\n结果: 校验失败');
  process.exit(ok ? 0 : 1);
}

// -------------------------------------------------------------- import
function rewriteStrings(value, from, to) {
  if (typeof value === 'string') return value.split(from).join(to);
  if (Array.isArray(value)) return value.map((v) => rewriteStrings(v, from, to));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = rewriteStrings(v, from, to);
    return out;
  }
  return value;
}

/** session.v4.jsonl.zstd 的第一行是会话 header，里面的 cwd 决定它归属哪个工作区。 */
function fixLogCwd(file, from, to) {
  if (from === to) return 'noop';
  const raw = readFileSync(file);
  // 这个文件是「多帧 zstd 拼接」（每帧一行，动辄上万帧）。node:zlib 的
  // zstdDecompressSync 只解第一帧，直接“解压→改→重压”会把整段历史压成只剩 header。
  // 正确做法：只替换第一帧，其余字节原样拼回去。
  const MAGIC = Buffer.from([0x28, 0xb5, 0x2f, 0xfd]);
  let cut = raw.indexOf(MAGIC, 4);
  if (cut < 0) cut = raw.length;
  let head;
  try {
    head = zstdDecompressSync(raw.subarray(0, cut));
  } catch (e) {
    return 'skip(' + e.code + ')';
  }
  const lines = head.toString('utf8').split('\n');
  let header;
  try {
    header = JSON.parse(lines[0]);
  } catch {
    return 'skip(header)';
  }
  // 源端没记 cwd（老会话 / 异常日志）：直接把 header 写成目标工作区，
  // 否则导进来的会话 cwd 为空，界面上归属不到任何工作区（此前会静默 noop）。
  if (!from) {
    if (header.cwd === to) return 'already';
    header.cwd = to;
    lines[0] = JSON.stringify(header);
    const newHead0 = zstdCompressSync(Buffer.from(lines.join('\n'), 'utf8'));
    writeFileSync(file, Buffer.concat([newHead0, raw.subarray(cut)]));
    return `filled(head ${cut}B→${newHead0.length}B, tail kept ${raw.length - cut}B)`;
  }
  if (header.cwd !== from) return 'already(' + header.cwd + ')';
  header.cwd = to;
  lines[0] = JSON.stringify(header);
  const newHead = zstdCompressSync(Buffer.from(lines.join('\n'), 'utf8'));
  writeFileSync(file, Buffer.concat([newHead, raw.subarray(cut)]));
  return `rewritten(head ${cut}B→${newHead.length}B, tail kept ${raw.length - cut}B)`;
}

function sessionExists(sid) {
  const d = findSessionDir(sid);
  return !!d && readdirSync(d).some((n) => n.startsWith('session.v4'));
}

/** 导入一个会话；返回 {sid, destDir, logState}。附件与工作区登记由外层统一处理。 */
function importOne(stage, entry, cwd, opts) {
  const sid = entry.sessionId;
  const destDir = join(PATHS.sessions, bucketFor(cwd), sid);
  if (opts.force && existsSync(destDir)) rmSync(destDir, { recursive: true, force: true });
  mkdirSync(destDir, { recursive: true });

  for (const f of entry.files) {
    const src = join(stage, entry.root, f.name);
    if (sha256(src) !== f.sha256) die('包内文件校验失败: ' + f.name);
    copyFileSync(src, join(destDir, f.name));
  }
  let logState = 'noop';
  for (const f of entry.files) {
    if (!f.name.endsWith('.jsonl.zstd')) continue;
    logState = fixLogCwd(join(destDir, f.name), entry.sourceCwd, cwd);
  }
  mkdirSync(PATHS.projcache, { recursive: true });
  if (entry.projcache && existsSync(join(stage, entry.pj))) {
    const pj = readJson(join(stage, entry.pj));
    const from = entry.sourceCwd;
    const fixed = from && from !== cwd ? rewriteStrings(pj, from, cwd) : pj;
    if (fixed.record?.identity) fixed.record.identity.cwd = cwd;
    writeJson(join(PATHS.projcache, sid + '.json'), fixed);
  }
  return { sid, destDir, logState };
}

function cmdImport(file, opts) {
  const { stage, manifest, sessions } = readBundle(file);
  const ws = loadWorkspace();
  const workspaces = ws.tables?.workspaces ?? {};
  const targetId = opts.workspace
    ? Object.keys(workspaces).find((id) => id === opts.workspace || workspaces[id].title === opts.workspace)
    : ws.global?.defaultWorkspaceId ?? Object.keys(workspaces)[0];
  if (!targetId && opts.workspace) {
    rmSync(stage, { recursive: true, force: true });
    die(`找不到工作区 "${opts.workspace}"。现有: ` + Object.values(workspaces).map((w) => w.title || w.path).join(' / '));
  }
  if (!targetId) die('目标 DSH 里没有任何工作区，先开一次界面创建');
  const target = workspaces[targetId];
  const cwd = target.path;

  const plan = sessions.map((e) => ({ e, exists: sessionExists(e.sessionId) }));
  const todo = plan.filter((p) => !p.exists);
  const collide = plan.filter((p) => p.exists);

  if (!todo.length && !opts.force) {
    dropStage(stage);
    die(`目标里已存在${sessions.length > 1 ? '这 ' + sessions.length + ' 个' : '这个'}会话（加 --force 覆盖）: ${collide.map((p) => p.e.sessionId).join(', ')}`);
  }

  if (opts['dry-run']) {
    console.log(`预演（未写入）　包内 ${sessions.length} 个会话`);
    for (const p of plan) {
      console.log(`  ${p.exists ? '覆盖' : '新增'}  ${p.e.sessionId}  ${p.e.summary?.turns ?? '?'} 轮  ${p.e.summary?.title ?? ''}`);
    }
    console.log(`  目标工作区: ${target.title || cwd}  (${cwd})`);
    console.log(`  附件: ${(manifest.attachments ?? []).length} 个对象`);
    dropStage(stage);
    return;
  }

  // 附件对象内容寻址、只增不改：目标已存在的直接跳过，不会覆盖也不会重复
  let attNew = 0;
  let attSkip = 0;
  for (const a of manifest.attachments ?? []) {
    const dst = attachPath(HOME, a.id);
    if (existsSync(dst)) { attSkip++; continue; }
    mkdirSync(dirname(dst), { recursive: true });
    copyFileSync(join(stage, 'attachments', 'objects', a.id.slice(0, 2), a.id), dst);
    attNew++;
  }

  const ids = target.sessionIds ?? (target.sessionIds = []);
  const done = [];
  for (const p of plan) {
    if (p.exists && !opts.force) { console.log(`  跳过 ${p.e.sessionId}（已存在，--force 覆盖）`); continue; }
    const r = importOne(stage, p.e, cwd, opts);
    if (!ids.includes(r.sid)) ids.push(r.sid);
    done.push(r);
  }
  target.updatedAt = new Date().toISOString();
  writeJson(PATHS.workspace, ws);
  dropStage(stage);

  console.log(`已导入 ${done.length} 个会话${done.length < sessions.length ? `（跳过 ${sessions.length - done.length} 个已存在）` : ''}`);
  console.log(`  工作区: ${target.title || cwd}  当前 ${ids.length} 个会话`);
  if (done.length === 1) {
    const d = done[0];
    console.log(`  会话目录: ${d.destDir}`);
    if (manifest.sessions?.[0]?.sourceCwd && manifest.sessions[0].sourceCwd !== cwd) {
      console.log(`  cwd 改写: ${manifest.sessions[0].sourceCwd} → ${cwd}`);
    }
    console.log(`  会话文件 header cwd: ${d.logState}`);
  } else {
    for (const d of done.slice(0, 10)) console.log(`  ${d.sid}  header ${d.logState}`);
    if (done.length > 10) console.log(`  …其余 ${done.length - 10} 个同理`);
  }
  if ((manifest.attachments ?? []).length) console.log(`  附件: 新增 ${attNew} 个，已存在跳过 ${attSkip} 个`);
  if (manifest.missingAttachments?.length) console.log(`  警告: 源端缺 ${manifest.missingAttachments.length} 个附件对象，这些历史图片会读不出来`);
  console.log('  提示：刷新页面即可（每次列会话都会重扫会话目录）；工作区登记有内存缓存，列表仍没有时重启一次 DSH。');
}

// -------------------------------------------------------------- remove
function cmdRemove(rawId, opts) {
  if (!rawId) die('用法: remove <sessionId> [--yes] [--remote]');
  if (opts.remote) {
    const args = ['remove', rawId];
    if (opts.yes) args.push('--yes');
    console.log('[云端]');
    const r = remoteTool(args);
    if (r.status !== 0) process.exit(r.status || 1);
    return;
  }
  const dir = resolveSessionDir(rawId);
  const sid = dir ? basename(dir) : rawId;
  const ws = loadWorkspace();
  const w = workspaceOf(ws, sid);
  if (!dir && !w) die('本机没有这个会话: ' + rawId);
  if (!opts.yes) {
    console.log(`将删除：${dir ?? '(无目录)'}  + 索引入口  + 工作区登记 (${w ? w.title || w.path : '无'})`);
    die('这是不可逆删除，确认后加 --yes 再跑一次');
  }
  if (dir) rmSync(dir, { recursive: true, force: true });
  const p = join(PATHS.projcache, sid + '.json');
  if (existsSync(p)) rmSync(p, { force: true });
  if (w) {
    ws.tables.workspaces[w.id].sessionIds = (ws.tables.workspaces[w.id].sessionIds ?? []).filter((x) => x !== sid);
    ws.tables.workspaces[w.id].updatedAt = new Date().toISOString();
    writeJson(PATHS.workspace, ws);
  }
  console.log(`已移除 ${sid}（目录 ${dir ? '已删' : '不存在'}，登记 ${w ? '已清' : '无'}）`);
}

// -------------------------------------------------------------- show
const clip = (s, n) => {
  const t = String(s ?? '');
  if (!n || t.length <= n) return t;
  return t.slice(0, n) + `\n…（已截断，原文 ${t.length} 字，--full 看全）`;
};

/** 把 message.content 数组折成纯文本；图片/文件折成占位符，别把 base64 塞进上下文。 */
function partsText(content, trunc) {
  const out = [];
  for (const p of content ?? []) {
    if (p.type === 'text') { if (p.text) out.push(clip(p.text, trunc)); }
    else if (p.type === 'image') {
      const a = p.attachment ?? {};
      out.push(`[图片 ${a.name ?? ''} ${a.width ?? '?'}×${a.height ?? '?'}${a.bytes ? '，' + Math.round(a.bytes / 1024) + 'KB' : ''} sha=${String(a.attachmentId ?? '').replace('sha256:', '').slice(0, 12)}]`);
    } else if (p.type === 'file') {
      const a = p.attachment ?? p;
      out.push(`[文件 ${a.name ?? ''}${a.bytes ? '，' + Math.round(a.bytes / 1024) + 'KB' : ''}]`);
    }
  }
  return out.filter(Boolean).join('\n');
}

function emit(text, opts) {
  if (opts.o) {
    const f = resolvePath(opts.o);
    writeFileSync(f, text);
    console.log(`已写入 ${f}（${human(Buffer.byteLength(text))}）`);
  } else process.stdout.write(text);
}

function cmdShow(sid, opts) {
  if (!sid) die('用法: show <sessionId> [--tail N] [--turns a-b] [--full] [--no-tools] [--no-reasoning] [--json] [-o file] [--remote]');

  if (opts.remote) {
    const args = ['show', sid];
    if (opts.tail) args.push('--tail', String(opts.tail));
    if (opts.turns) args.push('--turns', String(opts.turns));
    if (opts.full) args.push('--full');
    if (opts['no-reasoning']) args.push('--no-reasoning');
    if (opts['no-tools']) args.push('--no-tools');
    if (opts.json) args.push('--json');
    if (opts['max-chars']) args.push('--max-chars', String(opts['max-chars']));
    const r = remoteExec(['docker', 'exec', '-e', `DSH_HOME=${R.home}`, R.container, 'node', R.tool, ...args]);
    if (r.stderr?.length) process.stderr.write(r.stderr.toString('utf8'));
    if (r.status !== 0) die('远端 show 失败（会话 id 对吗？远端工具是否已同步最新版？）');
    emit(r.stdout.toString('utf8'), opts);
    return;
  }

  const dir = resolveSessionDir(sid);
  if (!dir) die('找不到会话 ' + sid + '（先 list 看看）');
  const logFile = join(dir, 'session.v4.jsonl.zstd');
  if (!existsSync(logFile)) die('会话目录里没有 session.v4.jsonl.zstd：' + dir);

  const raw = readFileSync(logFile);
  const events = [];
  eachFrame(raw, (t) => {
    for (const line of t.split('\n')) {
      if (!line.trim()) continue;
      try { events.push(JSON.parse(line)); } catch { /* 跨帧半行，下一帧会补齐 */ }
    }
  });
  if (!events.length) die('日志解不出任何事件：' + logFile);

  const trunc = opts.full ? 0 : (opts['max-chars'] ? Number(opts['max-chars']) : 1500);
  const toolTrunc = opts.full ? 0 : Math.min(trunc || 700, 700);

  const header = events.find((e) => e.type === 'session') ?? {};
  const titleEv = events.filter((e) => e.type === 'session/title');
  const title = titleEv.length ? titleEv[titleEv.length - 1].data?.title : '(无标题)';
  const modelEv = [...events].reverse().find((e) => e.type === 'model/selection' || e.type === 'request/header');
  const model = modelEv
    ? (modelEv.data?.provider ? `${modelEv.data.provider}/${modelEv.data.model}` : `${modelEv.data?.header?.config?.provider}/${modelEv.data?.header?.config?.model}`)
    : '';

  const turns = [];
  let cur = null;
  const seenCall = new Set();
  for (const e of events) {
    if (e.type === 'turn/start') { cur = { n: e.data?.turn ?? turns.length + 1, items: [], end: null }; turns.push(cur); continue; }
    if (e.type === 'turn/end') { if (cur) cur.end = e.data?.reason ?? null; continue; }
    if (!cur) { cur = { n: 0, items: [], end: null }; turns.push(cur); }
    const d = e.data ?? {};

    if (e.type === 'user/message') {
      const kind = d.source?.kind;
      if (kind && kind !== 'user') continue;           // 跳过 time-context / skills / runtime 注入
      const text = partsText(d.content, trunc);
      if (text) cur.items.push({ kind: 'user', text });
    } else if (e.type === 'command/run') {
      cur.items.push({ kind: 'user', text: `/${d.name ?? ''} ${d.args ?? ''}`.trim() });
    } else if (e.type === 'assistant/message') {
      const content = d.message?.content ?? [];
      const reason = content.filter((p) => p.type === 'reasoning').map((p) => p.text).filter(Boolean).join('\n');
      if (reason && !opts['no-reasoning']) cur.items.push({ kind: 'reasoning', text: clip(reason, Math.min(trunc || 700, 700)) });
      const text = partsText(content, trunc);
      if (text) cur.items.push({ kind: 'assistant', text });
      for (const p of content.filter((x) => x.type === 'tool-call')) {
        seenCall.add(p.id);
        if (!opts['no-tools']) cur.items.push({ kind: 'tool', id: p.id, name: p.name, args: clip(typeof p.arguments === 'string' ? p.arguments : JSON.stringify(p.arguments ?? {}), toolTrunc) });
      }
    } else if (e.type === 'tool/call') {
      if (!seenCall.has(d.callId)) {
        seenCall.add(d.callId);
        if (!opts['no-tools']) cur.items.push({ kind: 'tool', id: d.callId, name: d.name, args: clip(typeof d.arguments === 'string' ? d.arguments : JSON.stringify(d.arguments ?? {}), toolTrunc) });
      }
    } else if (e.type === 'tool/result') {
      if (!opts['no-tools']) {
        const text = partsText(d.message?.content ?? d.content, toolTrunc);
        if (text) cur.items.push({ kind: 'result', text });
      }
    }
  }

  let picked = opts.tail ? turns.slice(-Math.abs(Number(opts.tail))) : turns;
  let rangeNote = null;
  if (opts.turns) {
    const m = /^(\d+)(?:[-:](\d+))?$/.exec(String(opts.turns).trim());
    if (!m) die('--turns 格式应为 a-b（轮号从 1 开始），实际: ' + opts.turns);
    const from = Number(m[1]);
    const to = m[2] ? Number(m[2]) : from;
    if (from < 1 || to < from) die('--turns 范围不合法: ' + opts.turns);
    picked = turns.filter((t) => t.n >= from && t.n <= to);
    // 有的日志没有 turn/start（残段），t.n 会是 0，这时按序位兜底，别让用户拿到空结果
    if (!picked.length) picked = turns.slice(from - 1, to);
    if (!picked.length) die(`没有第 ${from}-${to} 轮（该会话共 ${turns.length} 轮）`);
    rangeNote = `- 仅第 ${from}-${to} 轮（共 ${turns.length} 轮）`;
  }

  if (opts.json) {
    emit(JSON.stringify({
      sessionId: header.id ?? sid,
      title,
      createdAt: header.createdAt ?? null,
      cwd: header.cwd ?? null,
      agentPreset: header.agentPreset ?? null,
      model,
      turns: picked.map((t) => ({ turn: t.n, end: t.end, items: t.items })),
    }, null, 2), opts);
    return;
  }

  const L = [];
  L.push(`# 会话 ${header.id ?? sid}`);
  L.push('');
  L.push(`- 标题：${title}`);
  L.push(`- 创建：${header.createdAt ? new Date(header.createdAt).toLocaleString('zh-CN', { hour12: false }) : '?'}`);
  L.push(`- 工作目录：${header.cwd ?? '?'}`);
  L.push(`- 预设：${header.agentPreset ?? '?'}${model ? '　最近模型：' + model : ''}`);
  L.push(`- 规模：${turns.length} 轮 / ${events.length} 事件 / ${human(raw.length)}`);
  L.push(`- 目录：${dir}`);
  if (opts.tail) L.push(`- 仅最后 ${picked.length} 轮（--tail ${opts.tail}）`);
  if (rangeNote) L.push(rangeNote);
  L.push('');
  for (const t of picked) {
    L.push('---');
    L.push('');
    L.push(`## 第 ${t.n} 轮`);
    L.push('');
    for (const it of t.items) {
      if (it.kind === 'user') L.push(`**用户**\n\n${it.text}\n`);
      else if (it.kind === 'assistant') L.push(`**助手**\n\n${it.text}\n`);
      else if (it.kind === 'reasoning') L.push(`> 思考：${it.text.replace(/\n/g, '\n> ')}\n`);
      else if (it.kind === 'tool') L.push(`▸ 调用 \`${it.name}\`\n\n\`\`\`\n${it.args}\n\`\`\`\n`);
      else if (it.kind === 'result') L.push(`↳ 结果\n\n\`\`\`\n${it.text}\n\`\`\`\n`);
    }
    if (t.end?.kind === 'error' || t.end?.error) {
      L.push(`⚠ 本轮中断：${t.end?.error?.message ?? t.end?.kind ?? '?'}\n`);
    }
  }
  emit(L.join('\n') + '\n', opts);
}

// -------------------------------------------------------------- search
/** 读 session_projcache 索引：标题 + 每轮提问/回复摘要，不用解压日志，500 个会话约 1 秒。 */
function loadProjIndex() {
  const out = [];
  if (!existsSync(PATHS.projcache)) return out;
  for (const f of readdirSync(PATHS.projcache)) {
    if (!f.endsWith('.json')) continue;
    try {
      const j = readJson(join(PATHS.projcache, f));
      const rows = j.record?.rows ?? {};
      const turns = rows.turnOutline?.val?.turns ?? [];
      out.push({
        sid: f.replace(/\.json$/, ''),
        title: String(rows.title?.val ?? ''),
        turns: turns.length,
        prompts: turns.map((t) => String(t.prompt ?? '')).filter(Boolean),
        responses: turns.map((t) => String(t.response ?? '')).filter(Boolean),
        at: rows.sessionListMetadata?.val?.lastPromptAt ?? j.record?.identity?.createdAt ?? 0,
      });
    } catch { /* 索引损坏就跳过，不影响其他会话 */ }
  }
  return out;
}

function snippet(text, q, width) {
  const i = text.toLowerCase().indexOf(q);
  if (i < 0) return text.slice(0, width);
  const a = Math.max(0, i - Math.floor(width / 2));
  return (a > 0 ? '…' : '') + text.slice(a, a + width).replace(/\s+/g, ' ') + (a + width < text.length ? '…' : '');
}

function cmdSearch(kw, opts) {
  if (!kw) die('用法: search <关键词> [--deep] [--limit N] [--remote]');
  if (opts.remote) {
    const args = ['search', kw];
    if (opts.deep) args.push('--deep');
    if (opts.limit) args.push('--limit', String(opts.limit));
    if (opts.json) args.push('--json');
    const r = remoteExec(['docker', 'exec', '-e', `DSH_HOME=${R.home}`, R.container, 'node', R.tool, ...args]);
    if (r.stderr?.length) process.stderr.write(r.stderr.toString('utf8'));
    if (r.status !== 0) die('远端 search 失败');
    emit(r.stdout.toString('utf8'), opts);
    return;
  }
  const q = String(kw).toLowerCase();
  const limit = opts.limit ?? 20;
  const rows = [];
  for (const s of loadProjIndex()) {
    const fields = [];
    if (s.title) fields.push({ where: '标题', text: s.title });
    s.prompts.forEach((p, i) => fields.push({ where: `第 ${i + 1} 轮提问`, text: p }));
    s.responses.forEach((p, i) => fields.push({ where: `第 ${i + 1} 轮回复`, text: p }));
    const hit = fields.filter((f) => f.text.toLowerCase().includes(q));
    if (!hit.length) continue;
    rows.push({ ...s, hit: hit.length, sample: `${hit[0].where}：${snippet(hit[0].text, q, 70)}` });
  }
  rows.sort((a, b) => (b.at || 0) - (a.at || 0));

  // --deep 额外解压日志数命中次数（只统计已命中的，避免全量扫盘）
  if (opts.deep) {
    for (const r of rows.slice(0, limit)) {
      const dir = findSessionDir(r.sid);
      if (!dir) continue;
      const f = join(dir, 'session.v4.jsonl.zstd');
      if (!existsSync(f) || statSync(f).size > 25 * 1024 * 1024) { r.deep = '跳过(过大)'; continue; }
      let n = 0;
      eachFrame(readFileSync(f), (t) => { n += t.toLowerCase().split(q).length - 1; });
      r.deep = n;
    }
  }

  if (opts.json) {
    emit(JSON.stringify({
      keyword: kw, deep: !!opts.deep, total: rows.length,
      hits: rows.slice(0, limit).map((r) => ({
        sessionId: r.sid, turns: r.turns, title: r.title || null,
        hits: r.hit, sample: r.sample, deepCount: r.deep ?? null,
        updatedAt: r.at ? new Date(toMs(r.at)).toISOString() : null,
      })),
    }, null, 2), opts);
    return;
  }

  console.log(`命中 ${rows.length} 个会话（关键词 "${kw}"${opts.deep ? '，含日志全文' : '，索引范围'}）`);
  for (const r of rows.slice(0, limit)) {
    console.log('');
    console.log(`${r.sid}  [${r.turns} 轮]  ${r.title || '(无标题)'}${opts.deep ? '  正文出现 ' + r.deep + ' 次' : ''}`);
    console.log(`  ${r.hit} 处命中　${r.sample}`);
  }
  if (rows.length > limit) console.log(`\n还有 ${rows.length - limit} 个未显示（--limit N 看更多）`);
  if (!rows.length) console.log('  换个关键词，或加 --deep 搜正文');
}

// -------------------------------------------------------------- prune
function dirBytes(d) {
  let n = 0;
  for (const x of readdirSync(d)) {
    const p = join(d, x);
    try { const st = statSync(p); n += st.isDirectory() ? dirBytes(p) : st.size; } catch { /* 无权限跳过 */ }
  }
  return n;
}

function cmdPrune(opts) {
  // 一条命令清两端：分别以「本机」「云端」跑同一个子命令，逻辑完全复用，不另写一套
  if (opts.both && !opts.remote) {
    const base = process.argv.slice(2).filter((a) => a !== '--both');
    const runOnce = (extra) => spawnSync(process.execPath, [process.argv[1], 'prune', ...base, ...extra], { encoding: 'utf8', maxBuffer: BIG });
    const a = runOnce([]);
    const b = runOnce(['--remote']);
    if (opts.json) {
      const parse = (r) => { try { return JSON.parse(r.stdout); } catch { return { error: String(r.stderr || '').trim().slice(-200) }; } };
      process.stdout.write(JSON.stringify({ local: parse(a), remote: parse(b) }, null, 2) + '\n');
    } else {
      process.stdout.write(a.stdout || '');
      if (a.stderr) process.stderr.write(a.stderr);
      if (!opts.yes) console.log('');
      process.stdout.write(b.stdout || '');
      if (b.stderr) process.stderr.write(b.stderr);
    }
    process.exit((a.status || b.status) ? 1 : 0);
  }

  if (opts.remote) {
    const args = ['prune'];
    for (const k of ['pattern', 'days', 'limit', 'min-age-min']) {
      if (opts[k] !== undefined) args.push('--' + k, String(opts[k]));
    }
    if (opts.force) args.push('--force');
    if (opts.yes) args.push('--yes');
    if (opts.json) args.push('--json');
    const r = remoteExec(['docker', 'exec', '-e', `DSH_HOME=${R.home}`, R.container, 'node', R.tool, ...args]);
    if (r.stderr?.length) process.stderr.write(r.stderr.toString('utf8'));
    if (r.status !== 0) die('远端 prune 失败');
    const out = r.stdout.toString('utf8');
    process.stdout.write(opts.json ? out : out.replace('[本机]', '[云端]'));
    return;
  }

  const pattern = String(opts.pattern ?? 'mnemon-');
  if (pattern.length < 3) die('--pattern 太短（至少 3 个字符），避免误删');
  const days = opts.days === undefined ? 7 : Number(opts.days);
  const max = opts.limit ?? 500;
  // 刚被写入过的会话一律不动：mnemon 的 run 会话在跑完前也可能命中 pattern，
  // 删掉正在写的目录会让服务端报错（此前 --days 0 时没有这层保护）。
  const minAgeMin = opts['min-age-min'] === undefined ? 10 : Number(opts['min-age-min']);
  const cutoff = Date.now() - days * 86400000;
  const activeCut = Date.now() - minAgeMin * 60000;

  const cands = [];
  let skippedActive = 0;
  for (const b of listBuckets()) {
    for (const n of readdirSync(join(PATHS.sessions, b))) {
      if (!n.includes(pattern)) continue;              // 只碰名字匹配的，普通会话不会被选中
      const d = join(PATHS.sessions, b, n);
      let st; try { st = statSync(d); } catch { continue; }
      if (!st.isDirectory()) continue;
      const lf = join(d, 'session.v4.jsonl.zstd');
      const m = existsSync(lf) ? statSync(lf).mtimeMs : st.mtimeMs;
      if (days > 0 && m > cutoff) continue;
      if (m > activeCut) { skippedActive++; continue; }
      cands.push({ sid: n, dir: d, mtime: m, bytes: dirBytes(d) });
    }
  }
  cands.sort((a, b) => a.mtime - b.mtime);

  const total = cands.length;
  const bytes = cands.reduce((s, c) => s + c.bytes, 0);
  const report = {
    home: HOME, pattern, days, minAgeMin, dryRun: !opts.yes,
    matched: total, bytes, skippedActive, removed: 0, freedBytes: 0,
  };

  if (!total) {
    if (opts.json) process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    else console.log(`[本机] 匹配 "${pattern}" 且早于 ${days} 天：0 个会话${skippedActive ? `（另有 ${skippedActive} 个刚写入过，跳过）` : ''}`);
    return;
  }

  if (!opts.json) {
    console.log(`[本机] 匹配 "${pattern}" 且早于 ${days} 天：${total} 个会话，共 ${human(bytes)}`);
    for (const c of cands.slice(0, 15)) {
      console.log(`  ${new Date(c.mtime).toLocaleString('zh-CN', { hour12: false })}  ${human(c.bytes).padStart(8)}  ${c.sid}`);
    }
    if (total > 15) console.log(`  …其余 ${total - 15} 个省略`);
    if (skippedActive) console.log(`  跳过 ${skippedActive} 个 ${minAgeMin} 分钟内还在写入的会话`);
  }

  if (total > max && !opts.force) {
    die(`超过单次上限 ${max} 个（共 ${total}）。确认无误后加 --force 或 --limit ${total}`);
  }
  if (!opts.yes) {
    if (opts.json) process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    else console.log(`\n预演（未删除）。确认后加 --yes 再跑一次。`);
    return;
  }

  const ws = loadWorkspace();
  const byWorkspace = new Map();
  for (const c of cands) {
    rmSync(c.dir, { recursive: true, force: true });
    rmSync(join(PATHS.projcache, c.sid + '.json'), { force: true });
    for (const [id, w] of Object.entries(ws.tables?.workspaces ?? {})) {
      if ((w.sessionIds ?? []).includes(c.sid)) {
        ws.tables.workspaces[id].sessionIds = w.sessionIds.filter((x) => x !== c.sid);
        ws.tables.workspaces[id].updatedAt = new Date().toISOString();
        byWorkspace.set(id, (byWorkspace.get(id) ?? 0) + 1);
      }
    }
    report.removed++;
    report.freedBytes += c.bytes;
  }
  writeJson(PATHS.workspace, ws);
  report.workspaceEntriesCleaned = [...byWorkspace.values()].reduce((a, b) => a + b, 0);

  if (opts.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    return;
  }
  console.log(`\n已删除 ${report.removed} 个会话，释放约 ${human(report.freedBytes)}`);
  if (report.workspaceEntriesCleaned) console.log(`  工作区登记清理 ${report.workspaceEntriesCleaned} 条`);
  console.log('  提示：界面刷新后才看不到；服务端有缓存时重启一次 DSH。');
}

// -------------------------------------------------------------- status
function statusLocal(sid) {
  const dir = resolveSessionDir(sid);
  if (!dir) return { found: false, id: sid };
  const log = join(dir, 'session.v4.jsonl.zstd');
  const bytes = existsSync(log) ? statSync(log).size : 0;
  const sha = existsSync(log) ? sha256(log).slice(0, 16) : '-';
  const pjFile = join(PATHS.projcache, basename(dir) + '.json');
  let turns = 0;
  let title = '';
  if (existsSync(pjFile)) {
    try {
      const s = projSummary(readJson(pjFile));
      turns = s.turns;                 // 与 list 同口径（sessionStats.turns 优先）
      title = s.title;
    } catch { /* 索引坏了不影响比对 */ }
  }
  return { found: true, id: basename(dir), bytes, sha, turns, title, dir };
}

function cmdStatus(sid, opts) {
  if (!sid) die('用法: status <sessionId> [--local] [--json]');
  const local = statusLocal(sid);
  if (opts.local) {
    if (opts.json) { process.stdout.write(JSON.stringify(local) + '\n'); return; }
    console.log(local.found ? `${local.id}  ${human(local.bytes)}  sha=${local.sha}  ${local.turns} 轮  ${local.title}` : '本机没有这个会话');
    return;
  }

  const r = remoteExec(['docker', 'exec', '-e', `DSH_HOME=${R.home}`, R.container, 'node', R.tool, 'status', sid, '--local', '--json']);
  // ssh / docker 本身失败时 stdout 是空的，不能当成「云端没有这个会话」——否则会误导人去 push 覆盖
  const unreachable = r.status !== 0 && !String(r.stdout ?? '').trim();
  let remote = { found: false, id: sid };
  if (!unreachable) {
    try { remote = JSON.parse(String(r.stdout).trim().split('\n').pop()); } catch { remote = { found: false, id: sid, error: '返回内容无法解析' }; }
  }

  const same = !unreachable && local.found && remote.found && local.sha === remote.sha;
  const verdict = unreachable ? '云端不可达，本次未比对（检查 ssh / 容器状态）'
    : same ? '两端一致'
      : (!local.found ? '仅云端有（可 pull）'
        : (!remote.found ? '仅本机有（可 push）' : '两端不一致（同 id 内容不同，覆盖前先 --dry-run）'));

  if (opts.json) {
    process.stdout.write(JSON.stringify({ sessionId: local.id ?? remote.id ?? sid, local, remote: unreachable ? null : remote, same, verdict }) + '\n');
    return;
  }

  const line = (name, x) => x?.found
    ? `| ${name} | 有 | ${human(x.bytes)} | ${x.sha} | ${x.turns} |`
    : `| ${name} | 无 | - | - | - |`;
  console.log(`会话 ${local.id ?? remote.id ?? sid}`);
  console.log('| 端 | 存在 | 日志大小 | sha256(前16) | 轮数 |');
  console.log('|---|---|---|---|---|');
  console.log(line('本地', local));
  console.log(line('云端', unreachable ? { found: false } : remote));
  console.log('');
  console.log('结论：' + verdict);
  if (unreachable && r.stderr?.length) console.log('云端报错：' + String(r.stderr).trim().split('\n').pop());
}

// ------------------------------------------------- remote (ssh + docker exec)
const R = {
  ssh: process.env.DSH_REMOTE_SSH || process.env.DSH_REMOTE_HOST || '<user>@<your-tunnel-host>',
  port: process.env.DSH_REMOTE_PORT || '22625',
  key: process.env.DSH_REMOTE_KEY || join(homedir(), '.ssh', 'sb_tunnel'),
  container: process.env.DSH_REMOTE_CONTAINER || 'dsh',
  home: process.env.DSH_REMOTE_HOME || '/opt/dsh/home',
  tool: process.env.DSH_REMOTE_TOOL || '/opt/dsh/home/tools/dsh-session.mjs',
};
const BIG = 1024 * 1024 * 1024;

function sshArgv() {
  return ['-o', 'StrictHostKeyChecking=no', '-o', 'ConnectTimeout=20', '-p', R.port, '-i', R.key, R.ssh];
}
function remoteExec(argv, extra = {}) {
  return spawnSync('ssh', [...sshArgv(), ...argv], { maxBuffer: BIG, ...extra });
}
/** 在远端（容器内）跑本工具；stdout/stderr 直接透传。 */
function remoteTool(args, extra = {}) {
  return remoteExec(
    ['docker', 'exec', '-e', `DSH_HOME=${R.home}`, R.container, 'node', R.tool, ...args],
    { stdio: 'inherit', ...extra },
  );
}
/** 流式传输：大包（几百 MB）不再走内存 buffer，直接落到文件描述符。 */
function remotePutFrom(path, localFile) {
  // sh -c 的参数带空格，必须自己带单引号，否则 ssh 把命令拆开
  const fd = openSync(localFile, 'r');
  const r = remoteExec(['docker', 'exec', '-i', R.container, 'sh', '-c', `'cat > ${path}'`], {
    stdio: [fd, 'inherit', 'inherit'],
  });
  closeSync(fd);
  if (r.status !== 0) die('写入远端失败: ' + path);
}
function remoteGetTo(path, localFile) {
  const fd = openSync(localFile, 'w');
  const r = remoteExec(['docker', 'exec', R.container, 'cat', path], {
    stdio: ['ignore', fd, 'inherit'],
  });
  closeSync(fd);
  if (r.status !== 0) die('读取远端失败: ' + path);
}
const remoteRmPath = (path) => remoteExec(['docker', 'exec', R.container, 'rm', '-rf', path]);

function passFlags(opts) {
  const out = [];
  if (opts.workspace) out.push('--workspace', opts.workspace);
  if (opts.force) out.push('--force');
  if (opts['dry-run']) out.push('--dry-run');
  return out;
}

/** 云端 → 本机：远端导出、取回、本机导入。 */
function cmdPull(rawId, opts) {
  if (!rawId) die('用法: pull <sessionId> [--force] [--dry-run]');
  const safe = rawId.replace(/[^\w.-]/g, '_');
  const remote = `/tmp/dsh-pull-${safe}.tgz`;
  const tmp = join(tmpdir(), `dsh-pull-${safe}.tgz`);
  const e = remoteExec(['docker', 'exec', '-e', `DSH_HOME=${R.home}`, R.container, 'node', R.tool, 'export', rawId, '-o', remote]);
  if (e.status !== 0) {
    const err = String(e.stderr ?? '').trim().split('\n').filter(Boolean).pop() ?? '';
    die('远端导出失败：确认会话 id 存在（list --remote 看看）' + (err ? '｜' + err : ''));
  }
  try {
    remoteGetTo(remote, tmp);
    console.log(`\n已取回 ${human(statSync(tmp).size)}`);
    cmdImport(tmp, opts);
  } finally {
    remoteRmPath(remote);
    rmSync(tmp, { force: true });
  }
}

/** 本机 → 云端：本机导出、推送、远端导入。 */
function cmdPush(rawId, opts) {
  if (!rawId) die('用法: push <sessionId> [--force] [--dry-run]');
  const probe = resolveSessionDir(rawId);
  if (!probe) die('本机没有这个会话: ' + rawId);
  const sid = basename(probe);
  const safe = sid.replace(/[^\w.-]/g, '_');
  const tmp = join(tmpdir(), `dsh-push-${safe}.tgz`);
  const remote = `/tmp/dsh-push-${safe}.tgz`;
  writeOneBundle(sid, tmp);
  try {
    remotePutFrom(remote, tmp);
    const r = remoteTool(['import', remote, ...passFlags(opts)]);
    if (r.status !== 0) die('远端导入失败');
  } finally {
    remoteRmPath(remote);
    rmSync(tmp, { force: true });
  }
  console.log('  提示：云端刷新页面即可看到；列表仍没有时重启一次云端 DSH。');
}

// ---------------------------------------------------------------- usage
function usage() {
  console.log('用法（DSH_HOME 决定操作哪一端，默认 ~/.dsh）：');
  console.log('');
  console.log('  查看');
  console.log('    list   [--all] [--ws 关键词] [--limit N] [--json] [--remote]');
  console.log('           列会话，按最后提问时间倒序（与侧边栏一致）；--ws 按工作区过滤');
  console.log('    show   <sessionId> [--tail N | --turns a-b] [--full] [--json] [-o file]');
  console.log('                       [--no-tools] [--no-reasoning] [--max-chars N] [--remote]');
  console.log('           按 id 导出对话上下文（markdown；给别的会话当参考用 -o 存文件）');
  console.log('    search <关键词> [--deep] [--limit N] [--json] [--remote]');
  console.log('           搜全部会话（索引秒级；--deep 连日志正文一起数）');
  console.log('    status <sessionId> [--local] [--json]');
  console.log('           两端同 id 比对：存在 / 大小 / sha256 / 轮数 + 结论');
  console.log('');
  console.log('  迁移');
  console.log('    export <sessionId> [-o out.tgz]          单个会话打包');
  console.log('    backup [-o out.tgz] [--limit N] [--hidden] [--remote]');
  console.log('           整端打包：默认全部「界面上可见」的会话 + 共用附件，包内含 INDEX.md');
  console.log('    verify <out.tgz>                         校验包内文件与附件 sha256');
  console.log('    import <out.tgz> [--workspace <id|title>] [--force] [--dry-run]');
  console.log('           恢复：单会话包/整端包都吃；批量里已存在的会跳过，--force 才覆盖');
  console.log('    pull   <sessionId> [--force] [--dry-run]    云端 → 本机');
  console.log('    push   <sessionId> [--force] [--dry-run]    本机 → 云端');
  console.log('');
  console.log('  清理');
  console.log('    remove <sessionId> [--yes] [--remote]');
  console.log('           删单个会话（目录 + 索引 + 工作区登记），无 --yes 只显示计划');
  console.log('    prune  [--pattern mnemon-] [--days 7] [--limit N] [--force] [--yes] [--json]');
  console.log('           [--remote | --both]');
  console.log('           批量清理：只删名字含 pattern 的会话，默认预演；--both 一次清两端；');
  console.log('           --min-age-min N 跳过 N 分钟内写入过的（默认 10）；超过 --limit 需 --force');
  console.log('');
  console.log('  远端可用环境变量覆盖：DSH_REMOTE_SSH/_PORT/_KEY/_CONTAINER/_HOME/_TOOL');
  console.log('  例：node dsh-session.mjs show e465be4c --turns 100-130 -o ctx.md');
}

// ---------------------------------------------------------------- main
const argv = process.argv.slice(2);
const cmd = argv.shift();
if (cmd === '-h' || cmd === '--help' || cmd === 'help') { usage(); process.exit(0); }

const opts = { _: [] };
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  const val = (name) => {
    const v = argv[++i];
    if (v === undefined) die(`${name} 需要一个值`);
    return v;
  };
  if (a === '-o') opts.o = val('-o');
  else if (a === '--workspace') opts.workspace = val('--workspace');
  else if (a === '--force') opts.force = true;
  else if (a === '--dry-run') opts['dry-run'] = true;
  else if (a === '--yes') opts.yes = true;
  else if (a === '--all') opts.all = true;
  else if (a === '--hidden') opts.hidden = true;
  else if (a === '--ws') opts.ws = val('--ws');
  else if (a === '--limit') opts.limit = Number(val('--limit'));
  else if (a === '--tail') opts.tail = Number(val('--tail'));
  else if (a === '--turns') opts.turns = val('--turns');
  else if (a === '--min-age-min') opts['min-age-min'] = Number(val('--min-age-min'));
  else if (a === '--max-chars') opts['max-chars'] = Number(val('--max-chars'));
  else if (a === '--full') opts.full = true;
  else if (a === '--no-reasoning') opts['no-reasoning'] = true;
  else if (a === '--no-tools') opts['no-tools'] = true;
  else if (a === '--json') opts.json = true;
  else if (a === '--remote') opts.remote = true;
  else if (a === '--both') opts.both = true;
  else if (a === '--deep') opts.deep = true;
  else if (a === '--local') opts.local = true;
  else if (a === '--pattern') opts.pattern = val('--pattern');
  else if (a === '--days') opts.days = Number(val('--days'));
  else if (a.startsWith('-')) die('未知参数 ' + a);
  else opts._.push(a);
}

if (cmd === 'list') cmdList(opts);
else if (cmd === 'export') cmdExport(opts);
else if (cmd === 'backup') cmdBackup(opts);
else if (cmd === 'import') cmdImport(opts._[0] || die('用法: import <file.tgz>'), opts);
else if (cmd === 'verify') cmdVerify(opts._[0] || die('用法: verify <file.tgz>'));
else if (cmd === 'remove') cmdRemove(opts._[0] || die('用法: remove <sessionId>'), opts);
else if (cmd === 'pull') cmdPull(opts._[0], opts);
else if (cmd === 'push') cmdPush(opts._[0], opts);
else if (cmd === 'show') cmdShow(opts._[0] || die('用法: show <sessionId> [--tail N] [--full] [--json] [-o file] [--remote]'), opts);
else if (cmd === 'search') cmdSearch(opts._.join(' ') || die('用法: search <关键词> [--deep] [--limit N] [--remote]'), opts);
else if (cmd === 'prune') cmdPrune(opts);
else if (cmd === 'status') cmdStatus(opts._[0] || die('用法: status <sessionId> [--local] [--json]'), opts);
else { usage(); process.exit(cmd ? 1 : 0); }
