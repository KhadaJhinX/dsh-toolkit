// manifest-gen.mjs — 生成双端可比清单
// 用法: node manifest-gen.mjs <root> [outFile]
// 输出: "<rawSha1> <lfSha1> ./<relPath>"
//   rawSha1 = 原始字节 sha1
//   lfSha1  = 去掉 CR 后的 sha1（用于识别 CRLF/LF 纯换行差异；二进制文件两者相同）
// 两侧（Windows 本机 / Linux 云端）用同一份脚本、同一套排除规则，保证可比。
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

const root = process.argv[2];
const outFile = process.argv[3];
if (!root) {
  console.error('usage: node manifest-gen.mjs <root> [outFile]');
  process.exit(2);
}

// 仅根目录下的这些一级目录整体排除（会话正文、缓存、依赖等，双端本就不比）
const EXCLUDE_ROOT_DIRS = new Set([
  'sessions', 'sessions-archive', 'rewind-snapshots', 'attachments', 'cache',
  'speech-to-text', 'logs', 'dsh-purge-community', 'dsh-purge-legacy', 'dsh-runtimes',
]);
// 任意层级的这些目录排除（依赖、日志；日志两端各写各的，比了没意义）
const EXCLUDE_ANY_DIR = new Set(['node_modules', 'logs']);
// Windows 保留设备名残留文件（`nul` 是 shell 重定向 `> nul` 造出来的，不是配置）
const EXCLUDE_ANY_FILE = new Set(['nul', 'NUL']);
// profile 内的历史备份快照 / 改名备份目录（web.bak-<ts>、desktop.bak-<tag> 等）整目录排除
const EXCLUDE_PREFIX = ['.backup-install-', '.backup-update-', '.backup-'];
const EXCLUDE_BACKUP_DIR_RE = /\.(bak|BAK|broken|win-bak)(-|$)/;

const sha1 = (buf) => createHash('sha1').update(buf).digest('hex');
const isBinary = (buf) => {
  const n = Math.min(buf.length, 8192);
  for (let i = 0; i < n; i += 1) if (buf[i] === 0) return true;
  return false;
};

const rows = [];
const walk = (dir, depth) => {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const ent of entries) {
    const full = join(dir, ent.name);
    if (ent.isSymbolicLink()) continue;
    if (ent.isDirectory()) {
      if (EXCLUDE_ANY_DIR.has(ent.name)) continue;
      if (depth === 0 && EXCLUDE_ROOT_DIRS.has(ent.name)) continue;
      if (EXCLUDE_PREFIX.some((p) => ent.name.startsWith(p))) continue;
      if (EXCLUDE_BACKUP_DIR_RE.test(ent.name)) continue;
      walk(full, depth + 1);
      continue;
    }
    if (!ent.isFile()) continue;
    if (EXCLUDE_ANY_FILE.has(ent.name)) continue;
    let buf;
    try {
      buf = readFileSync(full);
    } catch {
      continue;
    }
    const raw = sha1(buf);
    const lf = isBinary(buf) ? raw : sha1(Buffer.from(buf.toString('utf8').replace(/\r\n/g, '\n'), 'utf8'));
    const rel = './' + relative(root, full).split(sep).join('/');
    rows.push(`${raw} ${lf} ${rel}`);
  }
};

if (!statSync(root).isDirectory()) {
  console.error('not a directory:', root);
  process.exit(2);
}
walk(root, 0);
rows.sort((a, b) => (a.split(' ')[2] < b.split(' ')[2] ? -1 : 1));
const text = rows.join('\n') + '\n';
if (outFile) writeFileSync(outFile, text);
else process.stdout.write(text);
