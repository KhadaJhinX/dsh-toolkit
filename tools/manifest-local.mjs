// Local manifest counterpart of /tmp/manifest.sh (same exclusions), sha1 per file.
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';

const HOME = 'C:\\Users\\<you>\\.dsh';
const SKIP = [
  /^profiles[\\/][^\\/]+[\\/]node_modules[\\/]/,
  /^sessions[\\/]/,
  /^sessions-archive[\\/]/,
  /^rewind-snapshots[\\/]/,
  /^attachments[\\/]/,
  /^cache[\\/]/,
  /^speech-to-text[\\/]/,
  /^logs[\\/]/,
  /^dsh-purge-community[\\/]/,
  /^dsh-purge-legacy[\\/]/,
  /^dsh-runtimes[\\/]/,
  /^node_modules[\\/]/,
];

const out = [];
const walk = (dir, rel) => {
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    const r = rel ? `${rel}/${e.name}` : e.name;
    if (SKIP.some((rx) => rx.test(r))) continue;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) { walk(full, r); continue; }
    if (!e.isFile()) continue;
    try {
      const buf = readFileSync(full);
      out.push(`${createHash('sha1').update(buf).digest('hex')}  ./${r}`);
    } catch { /* unreadable */ }
  }
};
walk(HOME, '');
out.sort((a, b) => (a.split('  ')[1] < b.split('  ')[1] ? -1 : 1));
process.stdout.write(out.join('\n') + '\n');
