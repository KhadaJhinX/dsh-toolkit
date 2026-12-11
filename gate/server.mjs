#!/usr/bin/env node
// Single-port front door for DeepSeek Harness.
//   :8000 HTTPS -> password login page, then reverse proxy to the internal listener.
// The DSH launch token never reaches the browser: this process performs the token
// handshake itself and keeps the resulting session cookie server-side.
import https from 'node:https';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import zlib from 'node:zlib';

const CERT = process.env.GATE_CERT || '/opt/ops/tls/ip.crt';
const KEY = process.env.GATE_KEY || '/opt/ops/tls/ip.key';
const LOG = process.env.GATE_LOG || '/opt/dsh/dsh-web.log';
const PASS = process.env.GATE_PASS || '/opt/dsh/login/passwd';
const USER = process.env.GATE_USER || '/opt/dsh/login/user';
const SECRET_FILE = process.env.GATE_SECRET || '/opt/dsh/gate/secret';
const BRAND = process.env.GATE_BRAND || '/opt/dsh/gate/brand';
const BIND = process.env.GATE_BIND || '0.0.0.0';
const PORT = Number(process.env.GATE_PORT || 8000);
const UP_HOST = process.env.GATE_UP_HOST || '127.0.0.1';
const UP_PORT = Number(process.env.GATE_UP_PORT || 19000);
// 2026-12-11：对外地址的单一事实源 = /opt/dsh/gate/public-host（在 KhadaJhin 持久层里）。
// 换端口/换域名只改那个文件，再让 web+gate 重启即可；不要指望 docker restart 改 env ——
// 容器 env 是创建时烧死的，12-11 就是踩了这个坑（env 还写着 :5633 而文件已是 443）。
const PUBLIC_HOST = (() => {
  try {
    const v = fs.readFileSync('/opt/dsh/gate/public-host', 'utf8').trim();
    if (v) return v;
  } catch {}
  return process.env.GATE_PUBLIC_HOST || 'YOUR_DOMAIN:5633';
})();
const GATE_COOKIE = 'dsh_gate';   // 长期通行证，只在 mode=remember 时使用
const SESS_COOKIE = 'dsh_sess';   // 本次页面会话（子资源/WS 用），刷新后需要重新登录
const TICKET_COOKIE = 'dsh_tk';   // 一次性入场券：放在 cookie 里而不是 URL 里，兑一次就删
const REMEMBER_TTL = 30 * 24 * 3600;
const MODE_FILE = process.env.GATE_MODE_FILE || '/opt/dsh/gate/mode';
const RATE_MAX = 6;
const RATE_WIN = 60000;

const secret = fs.readFileSync(SECRET_FILE, 'utf8').trim();
const hits = new Map();
const logins = new Map();  // 登录凭据：id -> { used, ip, at }，与 DSH 的聊天会话无关
let dshCookie = null;
// ---- 静态资源 brotli 预压缓存（2026-11-26）----
// 上游只做 gzip（1.1MB 主包 -> 370KB）。brotli 可再降到 ~280KB，
// 跨境链路上每省 90KB 就是几百毫秒。首次访问压一次，之后走内存缓存。
const brCache = new Map();
const BR_MAX_ENTRIES = 96;
const BR_QUALITY = 9;
function isAssetPath(p) {
  return /^\/assets\/[^?]+\.(?:js|mjs|css|woff2?|ttf|otf|svg|png|jpg|jpeg|webp|avif|json|wasm)$/i.test(p);
}
function acceptsBr(req) {
  return /\bbr\b/.test(String(req.headers['accept-encoding'] || ''));
}

// ---- 传输层优化（2026-11-26）----
// 到上游（127.0.0.1:19000）复用 TCP，避免每个请求都新建连接+握手。
const upAgent = new http.Agent({
  keepAlive: true,
  keepAliveMsecs: 30000,
  maxSockets: 256,
  maxFreeSockets: 64,
});
// Node 默认启用 Nagle：小 chunk（流式 token）会被攒到 40ms 才发，
// 跨境链路上表现为「一顿一顿」。全局关掉。
function tuneSocket(sock) {
  if (!sock) return;
  try { sock.setNoDelay(true); } catch {}
  try { sock.setKeepAlive(true, 30000); } catch {}
}

// 模式由 /opt/dsh/gate/mode 控制，改完不用重启（每次请求都会读）：
//   always          每次打开/刷新页面都要重新输密码（默认）
//   timed <分钟>    登录后保持 N 分钟，例如 timed 120
//   remember        旧行为，保持 30 天
function gateMode() {
  let raw = 'always';
  try {
    const m = fs.readFileSync(MODE_FILE, 'utf8').trim().toLowerCase();
    if (m) raw = m;
  } catch {}
  if (raw === 'remember') return { always: false, ttl: REMEMBER_TTL, label: '30 天' };
  const timed = raw.match(/^timed\s+(\d+)$/);
  if (timed) {
    const mins = Math.max(1, Math.min(Number(timed[1]), 60 * 24 * 365));
    return { always: false, ttl: mins * 60, label: mins >= 60 ? `${Math.round(mins / 60)} 小时` : `${mins} 分钟` };
  }
  return { always: true, ttl: 0, label: '' };
}

function loginNew(ip) {
  const id = crypto.randomBytes(24).toString('hex');
  logins.set(id, { used: false, ip, at: Date.now() });
  if (logins.size > LOGIN_CAP) pruneLogins();
  return id;
}

function loginGet(id) {
  if (!id) return null;
  const s = logins.get(id);
  if (!s) return null;
  return s;
}

// 登录凭据不按时间过期：退出只有三条路——刷新、关页面再打开、关浏览器（cookie 没了）。
// 这里只做容量兜底：同时存在的凭据超过 LOGIN_CAP 条就丢最老的，防止无人回收的 Map 无限增长。
// 每条记录约 109 字节，100 条约 11 KB，单用户实际同时只有几条。
const LOGIN_CAP = 100;
function pruneLogins() {
  while (logins.size > LOGIN_CAP) {
    const oldest = logins.keys().next().value;
    if (oldest === undefined) break;
    logins.delete(oldest);
  }
}

const sha256 = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const hmac = (s) => crypto.createHmac('sha256', secret).update(s).digest('hex');

function expectedHash() {
  try { return fs.readFileSync(PASS, 'utf8').trim().toLowerCase(); } catch { return ''; }
}

// 单账号：用户名明文存一份，比对区分大小写
function expectedUser() {
  try { return fs.readFileSync(USER, 'utf8').trim(); } catch { return ''; }
}

function gateValue(ttl = REMEMBER_TTL) {
  const exp = Math.floor(Date.now() / 1000) + ttl;
  return `${exp}.${hmac(String(exp))}`;
}

function gateValid(raw) {
  if (!raw) return false;
  const dot = raw.indexOf('.');
  if (dot < 1) return false;
  const exp = raw.slice(0, dot);
  const sig = raw.slice(dot + 1);
  const want = hmac(exp);
  if (sig.length !== want.length) return false;
  if (!crypto.timingSafeEqual(Buffer.from(sig, 'utf8'), Buffer.from(want, 'utf8'))) return false;
  return Number(exp) * 1000 > Date.now();
}

function cookieMap(req) {
  const out = {};
  const raw = req.headers.cookie;
  if (!raw) return out;
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function launchToken() {
  try {
    const text = fs.readFileSync(LOG, 'utf8');
    const all = text.match(/token=[A-Za-z0-9_-]{16,}/g);
    if (!all || all.length === 0) return null;
    return all[all.length - 1].slice(6);
  } catch { return null; }
}

function loginUpstream() {
  return new Promise((resolve) => {
    const tok = launchToken();
    if (!tok) return resolve(false);
    const req = http.request(
      { host: UP_HOST, port: UP_PORT, path: `/?token=${tok}`, method: 'GET', headers: { host: PUBLIC_HOST } },
      (res) => {
        const sc = res.headers['set-cookie'];
        res.resume();
        if (sc && sc.length) {
          dshCookie = sc.map((c) => c.split(';')[0]).join('; ');
          resolve(true);
        } else {
          resolve(false);
        }
      },
    );
    req.on('error', () => resolve(false));
    req.end();
  });
}

function ensureCookie() {
  if (dshCookie) return Promise.resolve(true);
  return loginUpstream();
}

const BRAND_FILES = {
  '/favicon.ico': ['favicon.ico', 'image/x-icon'],
  '/favicon-32.png': ['icon-32.png', 'image/png'],
  '/icon-192.png': ['icon-192.png', 'image/png'],
  '/icon-512.png': ['icon-512.png', 'image/png'],
  '/apple-touch-icon.png': ['apple-touch-icon.png', 'image/png'],
  '/lvqr.jpg': ['lvqr.jpg', 'image/jpeg'],
  '/wbqr.jpg': ['wbqr.jpg', 'image/jpeg'],
};

function brandResponse(name) {
  const row = BRAND_FILES[name];
  if (!row) return null;
  const file = path.join(BRAND, row[0]);
  if (!fs.existsSync(file)) return null;
  return { body: fs.readFileSync(file), type: row[1] };
}

const MANIFEST = JSON.stringify({
  name: 'DeepSeek Harness',
  short_name: 'DSH',
  start_url: '/',
  display: 'standalone',
  background_color: '#ffffff',
  theme_color: '#4D6BFE',
  icons: [
    { src: '/icon-192.png?v=3', sizes: '192x192', type: 'image/png' },
    { src: '/icon-512.png?v=3', sizes: '512x512', type: 'image/png' },
  ],
});

// 所有门卫页面（登录 / 临时链接 / 失效提示）共用同一套样式，保证风格一致
const COMMON_CSS = `  *,*::before,*::after{box-sizing:border-box}
  html,body{height:100%}
  body{
    margin:0;
    font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;
    color:#1F2329;background:#FFFFFF;
    background-image:
      radial-gradient(900px 420px at 50% -140px, #EAF0FF 0%, rgba(234,240,255,0) 70%),
      radial-gradient(700px 300px at 100% 0%, #F3F6FF 0%, rgba(243,246,255,0) 65%);
    display:flex;align-items:center;justify-content:center;padding:40px 20px;
  }
  .wrap{width:100%;max-width:404px}
  .brand{display:flex;align-items:center;gap:10px;justify-content:center;margin-bottom:30px}
  .brand img{display:block;width:32px;height:32px;border-radius:9px;object-fit:cover;background:#fff}
  .wordmark{font-size:25px;font-weight:700;letter-spacing:-.7px;color:#111827}
  .badge{background:#17181A;color:#fff;font-size:10px;font-weight:600;padding:3px 6px;border-radius:4px;letter-spacing:.4px;line-height:1.3;transform:translateY(1px)}
  .card{background:#fff;border:1px solid #EDEFF3;border-radius:16px;box-shadow:0 1px 2px rgba(16,24,40,.04),0 14px 40px -12px rgba(16,24,40,.14);padding:30px 28px 26px}
  h1{margin:0 0 6px;font-size:20px;font-weight:600;letter-spacing:-.2px}
  /* 标题后直接跟表单时（登录页没有副标题）留出呼吸空间 */
  h1+form{margin-top:18px}
  .sub{margin:0 0 22px;font-size:13px;color:#8A8F99}
  label{display:block;font-size:12.5px;font-weight:500;color:#5A6069;margin-bottom:7px}
  label.mt{margin-top:16px}
  input{width:100%;height:44px;padding:0 13px;font-size:14px;color:#1F2329;background:#FDFDFE;border:1px solid #DCDFE5;border-radius:10px;outline:none;transition:border-color .15s,box-shadow .15s,background .15s}
  input::placeholder{color:#B4B9C2}
  input:focus{background:#fff;border-color:#4D6BFE;box-shadow:0 0 0 3px rgba(77,107,254,.13)}
  button{width:100%;height:44px;margin-top:18px;border:0;border-radius:10px;background:#4D6BFE;color:#fff;font-size:14.5px;font-weight:600;letter-spacing:.5px;cursor:pointer;transition:background .15s,transform .06s}
  button:hover{background:#3F5BF2}
  button:active{transform:translateY(1px)}
  .note{margin:14px 0 0;font-size:12.5px;line-height:1.5;border-radius:8px;padding:9px 11px}
  .note.bad{color:#C2301C;background:#FEF3F1;border:1px solid #FBDCD6}
  .note.ok{color:#0F6B45;background:#F0FAF5;border:1px solid #CDEEDF}
  .foot{margin:18px 0 0;font-size:12px;color:#9AA0AA;text-align:center;line-height:1.6}
  .copyright{margin:22px 0 0;text-align:center;font-size:11.5px;color:#B7BCC5}
  ul{margin:0 0 20px;padding-left:18px;font-size:13px;line-height:1.9;color:#5A6069}
  ul li{margin:0 0 2px}
  ul b{font-weight:600;color:#1F2329}
`;

function page(message, isError) {
  const note = message ? `<p class="note ${isError ? 'bad' : 'ok'}">${message}</p>` : '';
  const mode = gateMode();
  const foot = mode.always
    ? '每次打开或刷新页面都需要重新输入密码。'
    : `登录状态保持 ${mode.label}，无需重复输入。`;
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>登录 · DeepSeek Harness</title>
<link rel="icon" href="/favicon.ico?v=3" sizes="any">
<link rel="apple-touch-icon" href="/apple-touch-icon.png?v=3">
<style>${COMMON_CSS}</style>
</head>
<body>
  <div class="wrap">
    <div class="brand">
      <img src="/icon-192.png" alt="logo">
      <span class="wordmark">DeepSeek</span>
      <span class="badge">开放平台</span>
    </div>
    <div class="card">
      <h1>登录 · DeepSeek Harness</h1>
      <form method="post" action="/login" autocomplete="on">
        <label for="u">账号</label>
        <input id="u" name="u" type="text" placeholder="请输入账号" autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" autofocus>
        <label for="p" class="mt">密码</label>
        <input id="p" name="p" type="password" placeholder="请输入密码" autocomplete="current-password">
        <button type="submit">登 录</button>
      </form>
      <p class="foot">${foot}</p>
    </div>
    <p class="copyright">© 2026 DeepSeek Harness</p>
  </div>
</body>
</html>`;
}

function send(res, status, body, headers = {}) {
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'x-frame-options': 'DENY',
    'referrer-policy': 'no-referrer',
    'strict-transport-security': 'max-age=31536000',
    ...headers,
  });
  res.end(body);
}

// 限流只统计「密码错误」的次数，连续输错 RATE_MAX 次后，60 秒内不再受理。
// 登录成功会把计数清零，所以正常使用永远不会被自己挡住。
function rateBlocked(ip) {
  const now = Date.now();
  const row = hits.get(ip);
  if (!row || now > row.resetAt) return false;
  return row.count >= RATE_MAX;
}

function rateFail(ip) {
  const now = Date.now();
  const row = hits.get(ip);
  if (!row || now > row.resetAt) hits.set(ip, { count: 1, resetAt: now + RATE_WIN });
  else row.count += 1;
}

function rateClear(ip) {
  hits.delete(ip);
}

function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 8192) req.destroy(); });
    req.on('end', () => resolve(data));
    req.on('error', () => resolve(''));
  });
}

// Keep the shell icon identical to the other sites on this box.

// 登录后带着一次性票据进来，页面地址里的 ?__gk=... 用注入脚本立刻抹掉，
// 免得刷新/分享时把票据带出去。

function rebrand(html, cleanTicket) {
  let out = html.replace(/<link rel="icon"[^>]*>/g, '<link rel="icon" href="/favicon.ico?v=3" sizes="any">');
  out = out.replace(/<link rel="apple-touch-icon"[^>]*>/g, '<link rel="apple-touch-icon" href="/apple-touch-icon.png?v=3">');
  out = out.replace(/<link rel="manifest"[^>]*>/g, '<link rel="manifest" href="/manifest.webmanifest?v=3">');
  return out;
}

function forward(req, res, retry, opts = {}) {
  const headers = { ...req.headers };
  headers.host = PUBLIC_HOST;
  headers.cookie = dshCookie || '';
  headers['x-forwarded-proto'] = 'https';
  headers['x-real-ip'] = (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
  const isShell = req.method === 'GET' && (req.url === '/' || req.url.startsWith('/?'));
  if (isShell) headers['accept-encoding'] = 'identity';
  // 静态资源同样取明文：上游 gzip 后无法再压，先拿原文自己走 brotli
  const assetPath = String(req.url || '').split('?')[0];
  if (isAssetPath(assetPath) && acceptsBr(req)) headers['accept-encoding'] = 'identity';

  // 一次性票据不传给上游，避免出现在它自己的日志/引用里
  let upPath = req.url;
  if (opts.stripTicket) {
    const u = new URL(req.url, `https://${BIND}:${PORT}`);
    u.searchParams.delete('__gk');
    upPath = u.pathname + u.search;
  }

  const up = http.request({ host: UP_HOST, port: UP_PORT, path: upPath, method: req.method, headers, agent: upAgent }, (upRes) => {
    if (upRes.statusCode === 401 && retry && req.method === 'GET') {
      upRes.resume();
      dshCookie = null;
      ensureCookie().then((ok) => {
        if (ok) forward(req, res, false, opts);
        else send(res, 503, page('服务正在启动，请稍后重试。', true));
      });
      return;
    }
    const type = String(upRes.headers['content-type'] || '');
    if (isShell && type.includes('text/html')) {
      const chunks = [];
      upRes.on('data', (c) => chunks.push(c));
      upRes.on('end', () => {
        const html = rebrand(Buffer.concat(chunks).toString('utf8'), !!opts.stripTicket);
        const buf = Buffer.from(html, 'utf8');
        const out = { ...upRes.headers };
        delete out['set-cookie'];
        delete out['content-encoding'];
        out['content-length'] = String(buf.length);
        // 上游是 chunked（没有 content-length）；这里重写了 body 所以必须用 CL，
        // 因此要把上游的 transfer-encoding 删掉 —— 两个头并存会让任何 HTTP 反代
        // （nginx 等）在解析响应头阶段判为非法并返回 502。
        delete out['transfer-encoding'];
        out['content-type'] = 'text/html; charset=utf-8';
        // 页面本体一律不缓存：避免浏览器拿缓存/前进后退缓存直接还原界面而绕过登录
        out['cache-control'] = 'no-store, no-cache, must-revalidate, max-age=0';
        // 入场券已兑换，立刻从浏览器删除，地址栏里从头到尾没有它
        if (opts.clearTicket) out['set-cookie'] = `${TICKET_COOKIE}=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax`;
        res.writeHead(upRes.statusCode || 200, out);
        res.end(buf);
      });
      return;
    }
    const out = { ...upRes.headers };
    delete out['set-cookie'];

    // 静态资源：brotli 压缩 + 一年 immutable 缓存。
    // 文件名带 content hash，内容变了 URL 就变，长缓存不会读到旧版。
    if (req.method === 'GET' && upRes.statusCode === 200 &&
        isAssetPath(assetPath) && acceptsBr(req) &&
        /(?:javascript|text\/css|font|image\/svg)/.test(String(out['content-type'] || ''))) {
      // 2026-11-27 修复：本节自己设置 content-length，必须同时删掉上游 chunked 的
      // transfer-encoding。两个头并存时 nginx 判非法并断开连接，导致前端 JS/CSS
      // 全部加载失败（表现为登录后白屏/卡死）。与上方 HTML 分支的处理保持一致。
      delete out['transfer-encoding'];
      const key = assetPath;
      const hit = brCache.get(key);
      if (hit) {
        delete out['content-encoding'];
        delete out['content-length'];
        out['content-encoding'] = 'br';
        out['content-length'] = String(hit.buf.length);
        out['cache-control'] = 'public, max-age=31536000, immutable';
        out['vary'] = 'accept-encoding';
        res.writeHead(200, out);
        return res.end(hit.buf);
      }
      const parts = [];
      upRes.on('data', (c) => parts.push(c));
      upRes.on('end', () => {
        const plain = Buffer.concat(parts);
        zlib.brotliCompress(plain, {
          params: {
            [zlib.constants.BROTLI_PARAM_QUALITY]: BR_QUALITY,
            [zlib.constants.BROTLI_PARAM_SIZE_HINT]: plain.length,
          },
        }, (err, br) => {
          if (err || !br) {
            delete out['content-encoding'];
            out['content-length'] = String(plain.length);
            out['cache-control'] = 'public, max-age=31536000, immutable';
            res.writeHead(200, out);
            return res.end(plain);
          }
          if (brCache.size >= BR_MAX_ENTRIES) brCache.clear();
          brCache.set(key, {
            buf: br,
            type: String(out['content-type'] || ''),
          });
          delete out['content-encoding'];
          delete out['content-length'];
          out['content-encoding'] = 'br';
          out['content-length'] = String(br.length);
          out['cache-control'] = 'public, max-age=31536000, immutable';
          out['vary'] = 'accept-encoding';
          res.writeHead(200, out);
          res.end(br);
        });
      });
      upRes.on('error', () => { try { res.destroy(); } catch {} });
      return;
    }
    // 非压缩路径的静态资源，至少给长缓存
    if (req.method === 'GET' && upRes.statusCode === 200 && isAssetPath(assetPath)) {
      out['cache-control'] = 'public, max-age=31536000, immutable';
    }
    // 流式响应（SSE / chunked 增量）必须让中间层立刻转发，不许攒包。
    const ctype = String(upRes.headers['content-type'] || '');
    if (ctype.includes('text/event-stream') || ctype.includes('application/x-ndjson')) {
      out['x-accel-buffering'] = 'no';
      out['cache-control'] = 'no-cache, no-transform';
    }
    if (upRes.socket) tuneSocket(upRes.socket);
    tuneSocket(res.socket);
    res.writeHead(upRes.statusCode || 502, out);
    upRes.on('data', (c) => res.write(c));
    upRes.on('end', () => res.end());
    upRes.on('error', () => { try { res.end(); } catch {} });
  });
  up.on('socket', (sock) => tuneSocket(sock));
  up.on('error', () => {
    if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    res.end('upstream unavailable');
  });
  req.pipe(up);
}

// ============ 临时一次性邀请链接 ============
// 用法：/opt/dsh/gate/invite.sh new --uses 1 --ttl 24h --session 2h --note "给谁"
// 数据：/opt/dsh/gate/invites.json（只存 token 的 sha256，不存明文）
// 规则：链接本身有有效期和名额；点开进入后发 dsh_inv cookie，
//       在 session 时长内刷新不用密码，到期后回到登录页。
const INVITES_FILE = '/opt/dsh/gate/invites.json';
let invites = new Map();

function loadInvites() {
  try {
    const raw = JSON.parse(fs.readFileSync(INVITES_FILE, 'utf8'));
    const m = new Map();
    for (const it of (raw && raw.invites) || []) if (it && it.id) m.set(it.id, it);
    invites = m;
  } catch {
    invites = new Map();
  }
}
loadInvites();
try { fs.watchFile(INVITES_FILE, { interval: 1000 }, () => loadInvites()); } catch {}

function saveInvites() {
  const data = { version: 1, invites: [...invites.values()] };
  const tmp = `${INVITES_FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, INVITES_FILE);
}

function findInvite(token) {
  if (!token || token.length < 16) return null;
  const h = sha256(token);
  const scan = () => {
    for (const rec of invites.values()) {
      if (!rec.hash || rec.hash.length !== h.length) continue;
      if (crypto.timingSafeEqual(Buffer.from(rec.hash, 'hex'), Buffer.from(h, 'hex'))) return rec;
    }
    return null;
  };
  const hit = scan();
  if (hit) return hit;
  // 内存映射靠 fs.watchFile 最多滞后 1 秒：CLI 刚生成的链接要立刻能用，回读一次再找
  loadInvites();
  return scan();
}

function inviteState(rec) {
  if (!rec) return 'missing';
  if (rec.revoked) return 'revoked';
  if (rec.expireAt && Date.now() > rec.expireAt) return 'expired';
  if ((rec.used || 0) >= (rec.maxUses || 1)) return 'used';
  return 'ok';
}

function consumeInvite(rec, ip) {
  loadInvites(); // 先读盘，避免覆盖 CLI 的改动
  const fresh = invites.get(rec.id);
  const state = inviteState(fresh);
  if (state !== 'ok') return { state, rec: fresh };
  fresh.used = (fresh.used || 0) + 1;
  fresh.lastUsedAt = Date.now();
  fresh.lastIP = ip;
  invites.set(fresh.id, fresh);
  saveInvites();
  return { state: 'ok', rec: fresh };
}

function fmtDur(sec) {
  if (sec >= 86400) return `${Math.round(sec / 86400)} 天`;
  if (sec >= 3600) return `${Math.round(sec / 3600)} 小时`;
  return `${Math.max(1, Math.round(sec / 60))} 分钟`;
}

function invitePage(kind, rec) {
  const table = {
    missing: ['链接无效', '这个链接不存在，请检查后重试，或向分享者索取新的链接。'],
    revoked: ['链接已作废', '分享者已撤销这个链接。'],
    expired: ['链接已过期', '这个临时链接已经超过有效期，请向分享者索取新的链接。'],
    used: ['链接已用完', '这个一次性链接已经被使用过了，请向分享者索取新的链接。'],
  };
  const [title, text] = table[kind] || table.missing;
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title} · DeepSeek Harness</title>
<link rel="icon" href="/favicon.ico?v=3" sizes="any">
<link rel="apple-touch-icon" href="/apple-touch-icon.png?v=3">
<style>${COMMON_CSS}</style>
</head>
<body>
  <div class="wrap">
    <div class="brand">
      <img src="/icon-192.png" alt="logo">
      <span class="wordmark">DeepSeek</span>
      <span class="badge">临时访问</span>
    </div>
    <div class="card">
      <h1>${title}</h1>
      <p class="sub">${text}</p>
    </div>
    <p class="copyright">© 2026 DeepSeek Harness</p>
  </div>
</body>
</html>`;
}

function inviteLanding(token, rec) {
  const left = Math.max(0, (rec.maxUses || 1) - (rec.used || 0));
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>临时访问 · DeepSeek Harness</title>
<link rel="icon" href="/favicon.ico?v=3" sizes="any">
<link rel="apple-touch-icon" href="/apple-touch-icon.png?v=3">
<style>${COMMON_CSS}</style>
</head>
<body>
  <div class="wrap">
    <div class="brand">
      <img src="/icon-192.png" alt="logo">
      <span class="wordmark">DeepSeek</span>
      <span class="badge">临时访问</span>
    </div>
    <div class="card">
      <h1>临时访问链接</h1>
      <p class="sub">点下面的按钮进入 DeepSeek Harness</p>
      <ul>
        <li>剩余可用次数：<b>${left}</b> 次</li>
        <li>用掉或刷新页面后立即失效</li>
      </ul>
      <form method="post" action="/i/${token}">
        <button type="submit">进入 DeepSeek Harness</button>
      </form>
    </div>
    <p class="copyright">© 2026 DeepSeek Harness</p>
  </div>
</body>
</html>`;
}
// ============ 邀请链接结束 ============

const server = https.createServer({ cert: fs.readFileSync(CERT), key: fs.readFileSync(KEY) }, async (req, res) => {
  const ip = (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
  const url = new URL(req.url, `https://${BIND}:${PORT}`);
  const cookies = cookieMap(req);

  const brand = brandResponse(url.pathname);
  if (brand) {
    res.writeHead(200, {
      'content-type': brand.type,
      'cache-control': 'public, max-age=3600',
      'content-length': String(brand.body.length),
    });
    res.end(brand.body);
    return;
  }
  if (url.pathname === '/manifest.webmanifest') {
    res.writeHead(200, { 'content-type': 'application/manifest+json', 'cache-control': 'public, max-age=3600' });
    res.end(MANIFEST);
    return;
  }
  if (url.pathname === '/healthz') {
    const ok = await ensureCookie();
    const m = gateMode();
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify({ ok, gate: 'ready', upstream: ok ? 'ready' : 'missing',
      mode: m.always ? 'always' : (m.ttl === REMEMBER_TTL ? 'remember' : `timed ${Math.round(m.ttl / 60)}`),
      liveLogins: logins.size }));
    return;
  }

  // ---- 临时一次性邀请链接 ----
  if (url.pathname.startsWith('/i/')) {
    const token = url.pathname.slice(3).replace(/\/+$/, '');
    const rec = findInvite(token);
    const state = inviteState(rec);

    if (req.method === 'POST') {
      if (state !== 'ok') { send(res, 410, invitePage(state, rec)); return; }
      const r = consumeInvite(rec, ip);
      if (r.state !== 'ok') { send(res, 410, invitePage(r.state, r.rec)); return; }
      // 与密码登录同一套一次性票据：只放行紧接着的这一次页面加载，
      // 刷新时浏览器只带 cookie、不再带票据 → 立刻回登录页（对方没有密码，等同失效）
      const sid = loginNew(ip);
      res.writeHead(302, {
        location: '/',
        'set-cookie': [
          `${SESS_COOKIE}=${sid}; Path=/; HttpOnly; Secure; SameSite=Lax`,
          `${TICKET_COOKIE}=${sid}; Path=/; HttpOnly; Secure; SameSite=Lax`,
        ],
        'cache-control': 'no-store',
        'referrer-policy': 'no-referrer',
      });
      res.end();
      return;
    }

    if (state !== 'ok') { send(res, 410, invitePage(state, rec)); return; }


    send(res, 200, inviteLanding(token, rec));
    return;
  }

  const mode = gateMode();
  const isDoc = req.method === 'GET' && url.pathname === '/';

  // 应用壳只认 '/' 入口：/index.html 之类别名一律 302 回 '/'，
  // 否则拿着有效的会话 cookie 直接访问别名就能跳过一次性票据。
  if (req.method === 'GET') {
    let dp = url.pathname;
    try { dp = decodeURIComponent(dp); } catch {}
    if (dp !== '/' && /^\/+index\.html?$/i.test(dp)) {
      res.writeHead(302, { location: '/' + url.search, 'cache-control': 'no-store' });
      res.end();
      return;
    }
  }

  if (req.method === 'POST' && url.pathname === '/login') {
    if (rateBlocked(ip)) {
      send(res, 429, page('尝试过于频繁，请稍候一分钟再试。', true));
      return;
    }
    const params = new URLSearchParams(await readBody(req));
    const user = (params.get('u') || '').trim();
    const pass = params.get('p') || '';
    const want = expectedHash();
    const got = sha256(pass);
    const okPass = want.length === 64 && crypto.timingSafeEqual(Buffer.from(got, 'hex'), Buffer.from(want, 'hex'));
    const wantUser = expectedUser();
    const okUser = !!wantUser && user === wantUser;
    if (!okUser || !okPass) {
      rateFail(ip);
      send(res, 401, page('账号或密码不正确，请重新输入。', true));
      return;
    }
    rateClear(ip);
    const okUp = await ensureCookie();
    if (!okUp) {
      send(res, 503, page('DSH 正在启动，请 30 秒后重试。', true));
      return;
    }
    if (!mode.always) {
      res.writeHead(302, {
        location: '/',
        'set-cookie': `${GATE_COOKIE}=${gateValue(mode.ttl)}; Max-Age=${mode.ttl}; Path=/; HttpOnly; Secure; SameSite=Lax`,
        'cache-control': 'no-store',
        'strict-transport-security': 'max-age=31536000',
      });
      res.end();
      return;
    }
    // 每次都发一张一次性票据：只能兑换一次页面本体，兑换后浏览器再刷新就得重新登录
    const sid = loginNew(ip);
    res.writeHead(302, {
      location: '/',
      'set-cookie': [
        `${SESS_COOKIE}=${sid}; Path=/; HttpOnly; Secure; SameSite=Lax`,
        `${TICKET_COOKIE}=${sid}; Path=/; HttpOnly; Secure; SameSite=Lax`,
      ],
      'cache-control': 'no-store',
      'strict-transport-security': 'max-age=31536000',
    });
    res.end();
    return;
  }

  // 页面本体（GET /）：always 模式下必须持有未使用过的一次性票据；
  // 刷新时浏览器只会带 dsh_sess，没有票据 → 回到登录页。
  if (isDoc) {
    if (!mode.always) {
      if (gateValid(cookies[GATE_COOKIE])) { forward(req, res, true); return; }
      send(res, 200, page('', false));
      return;
    }
    const ticket = cookies[TICKET_COOKIE];
    const sess = ticket && cookies[SESS_COOKIE] === ticket ? loginGet(ticket) : null;
    // 一张票只兑换一次页面：兑换完票就被删掉，刷新时浏览器已经没票了。
    if (sess && !sess.used) {
      sess.used = true;
      forward(req, res, true, { stripTicket: true, clearTicket: true });
      return;
    }
    // 刷新 / 关闭后重开：手里只有会话 cookie、没有一次性票据 → 直接销毁这次会话，
    // 旧 cookie 立刻作废，连复制出去的 cookie 也过不了下一关。
    if (cookies[SESS_COOKIE]) logins.delete(cookies[SESS_COOKIE]);
    if (!ticket) {
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store, no-cache, must-revalidate, max-age=0',
        'set-cookie': `${SESS_COOKIE}=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax`,
      });
      res.end(page('', false));
      return;
    }
    send(res, 200, page('', false));
    return;
  }

  // 子资源 / API / 静态文件 / WS 之外的请求：本次页面会话有效即可
  const authorized = (mode.always
    ? !!loginGet(cookies[SESS_COOKIE])
    : gateValid(cookies[GATE_COOKIE]));
  if (authorized) {
    forward(req, res, true);
    return;
  }

  if (req.method === 'GET' && url.pathname === '/login') {
    send(res, 200, page('', false));
    return;
  }

  send(res, 401, page('请先登录。', true));
});

server.on('upgrade', (req, socket, head) => {
  const cookies = cookieMap(req);
  const wsOk = (gateMode().always
    ? !!loginGet(cookies[SESS_COOKIE])
    : gateValid(cookies[GATE_COOKIE]));
  if (!wsOk) {
    socket.write('HTTP/1.1 401 Unauthorized\r\nconnection: close\r\ncontent-length: 0\r\n\r\n');
    socket.destroy();
    return;
  }
  const headers = { ...req.headers };
  headers.host = PUBLIC_HOST;
  headers.cookie = dshCookie || '';
  headers['x-forwarded-proto'] = 'https';
  const up = http.request({ host: UP_HOST, port: UP_PORT, path: req.url, method: req.method, headers, agent: upAgent });
  up.on('upgrade', (upRes, upSocket, upHead) => {
    const lines = ['HTTP/1.1 101 Switching Protocols'];
    for (let i = 0; i < upRes.rawHeaders.length; i += 2) {
      lines.push(`${upRes.rawHeaders[i]}: ${upRes.rawHeaders[i + 1]}`);
    }
    socket.write(lines.join('\r\n') + '\r\n\r\n');
    if (upHead && upHead.length) socket.write(upHead);
    upSocket.pipe(socket);
    socket.pipe(upSocket);
    upSocket.on('error', () => socket.destroy());
    socket.on('error', () => upSocket.destroy());
  });
  up.on('error', () => socket.destroy());
  up.end();
});

// 每个进入的 TLS 连接都关 Nagle：浏览器端的流式响应才不会被攒包
server.on('connection', tuneSocket);
server.on('secureConnection', tuneSocket);
server.on('clientError', (err, sock) => { try { sock.destroy(); } catch {} });

server.listen(PORT, BIND, () => {
  console.log(`dsh-gate listening on https://${BIND}:${PORT} -> http://${UP_HOST}:${UP_PORT} (public ${PUBLIC_HOST})`);
});

// 2026-11-27: 羊毛轮转网关（127.0.0.1:18788）随 gate 一起拉起。
// /opt/dsh-keep 是只读挂载，改不了 supervise.sh，所以挂在这里；
// start.sh 自带 respawn 且幂等（已有实例就直接退出），重复拉起无副作用。
// 羊毛轮转网关：只有存在 /opt/dsh/wool/ENABLED 时才启动（默认不启用）
try {
  const { existsSync } = await import('node:fs');
  if (existsSync('/opt/dsh/wool/ENABLED')) {
    const { spawn } = await import('node:child_process');
    const child = spawn('/bin/bash', ['/opt/dsh/wool/start.sh'], { detached: true, stdio: 'ignore' });
    child.unref();
    console.log('wool-gateway launcher spawned pid=' + child.pid);
  } else {
    console.log('wool-gateway disabled (no ENABLED flag)');
  }
} catch (e) {
  console.error('wool-gateway launcher failed:', e && e.message);
}
