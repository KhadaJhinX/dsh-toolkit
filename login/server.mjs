#!/usr/bin/env node
import https from 'node:https';
import fs from 'node:fs';
import crypto from 'node:crypto';

const CERT = '/opt/ops/tls/ip.crt';
const KEY  = '/opt/ops/tls/ip.key';
const LOG  = '/opt/dsh/dsh-web.log';
const PASS = '/opt/dsh/login/passwd';
const BIND = '<YOUR_SERVER_IP>';
const PORT = 8007;
const TARGET = 'https://<YOUR_SERVER_IP>:8000';
const RATE_MAX = 8;
const RATE_WIN = 60000;

const hits = new Map();

function sha256(s) {
  return crypto.createHash('sha256').update(s, 'utf8').digest('hex');
}

function expectedHash() {
  try { return fs.readFileSync(PASS, 'utf8').trim().toLowerCase(); } catch { return ''; }
}

function launchToken() {
  try {
    const text = fs.readFileSync(LOG, 'utf8');
    const all = text.match(/token=[A-Za-z0-9_-]{16,}/g);
    if (!all || all.length === 0) return null;
    return all[all.length - 1].slice(6);
  } catch {
    return null;
  }
}

function sameSecret(input, expected) {
  if (!expected || expected.length !== 64) return false;
  const a = Buffer.from(sha256(input), 'hex');
  const b = Buffer.from(expected, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function rateLimited(ip) {
  const now = Date.now();
  const row = hits.get(ip);
  if (!row || now > row.resetAt) {
    hits.set(ip, { count: 1, resetAt: now + RATE_WIN });
    return false;
  }
  row.count += 1;
  return row.count > RATE_MAX;
}

function page(message, isError) {
  const note = message
    ? `<p class="note ${isError ? 'bad' : 'ok'}">${message}</p>`
    : '';
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>登录 · DeepSeek Harness</title>
<style>
  *,*::before,*::after{box-sizing:border-box}
  html,body{height:100%}
  body{
    margin:0;
    font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;
    color:#1F2329;
    background:#FFFFFF;
    background-image:
      radial-gradient(900px 420px at 50% -140px, #EAF0FF 0%, rgba(234,240,255,0) 70%),
      radial-gradient(700px 300px at 100% 0%, #F3F6FF 0%, rgba(243,246,255,0) 65%);
    display:flex;
    align-items:center;
    justify-content:center;
    padding:40px 20px;
  }
  .wrap{width:100%;max-width:404px}
  .brand{display:flex;align-items:center;gap:9px;justify-content:center;margin-bottom:30px}
  .brand svg{display:block}
  .wordmark{font-size:25px;font-weight:700;letter-spacing:-.7px;color:#111827}
  .badge{
    background:#17181A;color:#fff;font-size:10px;font-weight:600;
    padding:3px 6px;border-radius:4px;letter-spacing:.4px;line-height:1.3;
    transform:translateY(1px);
  }
  .card{
    background:#fff;border:1px solid #EDEFF3;border-radius:16px;
    box-shadow:0 1px 2px rgba(16,24,40,.04),0 14px 40px -12px rgba(16,24,40,.14);
    padding:30px 28px 26px;
  }
  h1{margin:0 0 6px;font-size:20px;font-weight:600;letter-spacing:-.2px}
  .sub{margin:0 0 22px;font-size:13px;color:#8A8F99}
  label{display:block;font-size:12.5px;font-weight:500;color:#5A6069;margin-bottom:7px}
  input{
    width:100%;height:44px;padding:0 13px;font-size:14px;color:#1F2329;
    background:#FDFDFE;border:1px solid #DCDFE5;border-radius:10px;outline:none;
    transition:border-color .15s,box-shadow .15s,background .15s;
  }
  input::placeholder{color:#B4B9C2}
  input:focus{background:#fff;border-color:#4D6BFE;box-shadow:0 0 0 3px rgba(77,107,254,.13)}
  button{
    width:100%;height:44px;margin-top:18px;border:0;border-radius:10px;
    background:#4D6BFE;color:#fff;font-size:14.5px;font-weight:600;letter-spacing:.5px;
    cursor:pointer;transition:background .15s,transform .06s;
  }
  button:hover{background:#3F5BF2}
  button:active{transform:translateY(1px)}
  .note{margin:14px 0 0;font-size:12.5px;line-height:1.5;border-radius:8px;padding:9px 11px}
  .note.bad{color:#C2301C;background:#FEF3F1;border:1px solid #FBDCD6}
  .note.ok{color:#0F6B45;background:#F0FAF5;border:1px solid #CDEEDF}
  .foot{margin:18px 0 0;font-size:12px;color:#9AA0AA;text-align:center;line-height:1.6}
  .copyright{margin:22px 0 0;text-align:center;font-size:11.5px;color:#B7BCC5}
</style>
</head>
<body>
  <div class="wrap">
    <div class="brand">
      <svg width="27" height="27" viewBox="0 0 32 32" fill="none" aria-hidden="true">
        <rect width="32" height="32" rx="9" fill="#4D6BFE"/>
        <path d="M8 20.5c2.6 0 4.2-1.5 5.4-3.6 1-1.8 2-3.9 4.3-3.9 2.1 0 3.1 1.4 3.1 3 0 2.4-1.9 4-4.6 4h-2" stroke="#fff" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>
        <circle cx="22.6" cy="11.6" r="1.7" fill="#fff"/>
      </svg>
      <span class="wordmark">deepseek</span>
      <span class="badge">开放平台</span>
    </div>
    <div class="card">
      <h1>登录以继续</h1>
      <p class="sub">DeepSeek Harness · <YOUR_SERVER_IP></p>
      <form method="post" action="/login" autocomplete="on">
        <label for="p">访问密码</label>
        <input id="p" name="p" type="password" placeholder="请输入访问密码" autocomplete="current-password" autofocus>
        <button type="submit">登 录</button>
      </form>
      ${note}
      <p class="foot">登录状态保持 30 天，期间可直接访问 https://<YOUR_SERVER_IP>:8000/</p>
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

function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
      if (data.length > 4096) req.destroy();
    });
    req.on('end', () => resolve(data));
    req.on('error', () => resolve(''));
  });
}

const server = https.createServer(
  { cert: fs.readFileSync(CERT), key: fs.readFileSync(KEY) },
  async (req, res) => {
    const ip = (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
    const url = new URL(req.url, `https://${BIND}:${PORT}`);

    if (req.method === 'GET' && url.pathname === '/healthz') {
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(JSON.stringify({ ok: true, token: launchToken() ? 'ready' : 'missing' }));
      return;
    }

    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/login')) {
      send(res, 200, page('', false));
      return;
    }

    if (req.method === 'POST' && url.pathname === '/login') {
      if (rateLimited(ip)) {
        send(res, 429, page('尝试过于频繁，请稍候一分钟再试。', true));
        return;
      }
      const body = await readBody(req);
      const params = new URLSearchParams(body);
      const pass = params.get('p') || '';
      if (!sameSecret(pass, expectedHash())) {
        send(res, 401, page('密码不正确，请重新输入。', true));
        return;
      }
      const token = launchToken();
      if (!token) {
        send(res, 503, page('服务正在启动，请 30 秒后重试。', true));
        return;
      }
      res.writeHead(302, {
        location: `${TARGET}/?token=${token}`,
        'cache-control': 'no-store',
        'strict-transport-security': 'max-age=31536000',
      });
      res.end();
      return;
    }

    send(res, 404, page('页面不存在。', true));
  },
);

server.listen(PORT, BIND, () => {
  console.log(`dsh-login listening on https://${BIND}:${PORT}`);
});