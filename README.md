# dsh-toolkit · 给第三方 Agent 宿主做工程化改造

给一个**只给自己用的 Agent 宿主（DSH）**加上：访问控制、邀请制准入、HTTPS 反代、会话管理 CLI、
安全重启。目标是把「一个本地工具」变成「一台可控的、能给几个人用的服务」。

> 起因很朴素：把它暴露到公网的那一刻，第一件事不是加功能，是**先想清楚谁能进来**。

---

## 五个改造

| # | 改造 | 解决的问题 | 代码 |
|---|---|---|---|
| 1 | **登录门** | 公网裸奔 → 先验密码，再发一次性 launch token | `login/server.mjs`（220 行） |
| 2 | **邀请制准入** | 谁能注册 → token 只存 sha256，可逐个吊销 | `gate/invite.mjs`（137 行） |
| 3 | **HTTPS 反代** | 明文 + 无鉴权 → Nginx TLS + basic auth + 多 upstream | `nginx/default.example`（145 行） |
| 4 | **安全重启** | 重启把进行中的会话打断 → 先暂停、再替换、再恢复 | `scripts/*.sh` |
| 5 | **会话管理 CLI** | 会话散在磁盘里，查不动、搬不走 | `tools/dsh-session.mjs`（1371 行） |

---

## 1. 登录门：token 不进日志

```
用户 → GET /            → 输密码
     → POST /login      → 校验 passwd 文件（scrypt/明文比对）
                        → 生成 launch token → 302 到 /?token=xxx
DSH  → 页面加载时从 URL 取 token → 存 localStorage → history.replaceState 清掉 URL
```

**为什么要清 URL**：token 留在地址栏就会被写进访问日志、Referer、截图。
「一次性 + 立即搬走 + 立即清痕」是这个模式能用的前提。

密码**不写在代码里**，从 `/opt/dsh/login/passwd` 读——所以这个仓库可以公开。

---

## 2. 邀请制：只存哈希，不存原文

```js
token = crypto.randomBytes(24).toString('base64url')   // 24 字节，约 192 bit
hash  = sha256(token)                                   // 落盘只存 hash
url   = `${BASE}/i/${token}`                            // 原文只出现在生成时的那一条链接
```

三个后果，都是刻意的：

- 拿到 `invites.json` 也无法反推出可用邀请链接；
- 吊销只需删一条 hash 记录，不用改别处；
- token 用 `base64url` 且替换掉 `-`/`_`，避免被聊天软件或 URL 解析器截断。

---

## 3. HTTPS 反代：一条配置管三个 upstream

`nginx/default.example` 里同时挂了三类入口（前端 dev server、网关、另一个内部服务），
共用一套证书与 basic auth，并把证书从宿主机挂进容器。

**踩过的点**：basic auth 的 `htpasswd` 用户名**不是 `root`**——
保活脚本按 `root` 拼 `Authorization` 时必然 401，而那个 401 会被误判成"已经连上了"。
（这条和 `sandbox-ops` 仓库里的 401 排查是同一件事的两个面。）

---

## 4. 安全重启：重启不该等于丢会话

`scripts/dsh-safe-restart.sh` 的顺序是：**标记暂停 → 等在跑的会话落盘 → 替换进程 → 恢复**。
`scripts/clear-pause-resume.sh` 专门处理"暂停标记残留"导致的卡死——这是重启脚本最常见的副作用。

> 任何"自动重启"如果只做 `restart`，就一定会丢正在进行的工作。
> 正确顺序永远是：**停止接收新任务 → 排空 → 重启 → 恢复**。

---

## 5. 会话管理 CLI：1371 行的日常工具

```bash
dsh-session list   [--all] [--ws 关键词] [--limit N] [--json] [--remote]
dsh-session show   <id> [--tail N] [--turns a-b] [--no-tools] [--max-chars N]
dsh-session search <关键词> [--deep] [--remote]
dsh-session status <id> [--local]
dsh-session migrate / backup / diff / clean
```

设计要点：

- **`--remote` 一套命令同时管本地与云端**：同一条命令，加个参数就换目标，不用记两套路径；
- **`--no-tools` / `--no-reasoning`**：会话里 tool 调用和推理链占比极高，导出时默认可以裁掉；
- **`--json` 全命令通用**：能被别的脚本消费，自己就能被编排。

---

## 6. 对外地址只认一个文件

换端口、换域名、换 frp 服务商，最容易出的不是"改错"，而是"改漏"：
容器 env、启动参数、反代 Host 头、前端拼的连接地址，任何一处留在旧值上，
表现都是"页面能开但一直重新连接中"。

所以把对外地址收敛成一个文件：

```
/opt/dsh/gate/public-host        # 内容就一行：dsh.example.com:5633
```

- `gate/server.mjs` 启动时**优先读它**，读不到才回落 `process.env.GATE_PUBLIC_HOST`；
- `keep/dsh/supervise.sh` **每轮循环都重读**，所以改完文件 `pkill` 掉 web，下一轮就用新值拉起，**不用重建容器**；
- 启动日志会打印实际生效值：`dsh-gate listening … (public dsh.example.com:5633)`——能一眼确认读的是文件而不是残留 env。

> 为什么值得单独做一个文件：容器 env 是**创建时烧死的**，`docker restart` 不会更新它。
> 改脚本、改 compose 都没用，只能重建容器——而重建容器会把没有挂载的目录一起丢掉（我们丢过一次 `/opt/frp2`）。
> 一个文件 + 每轮重读，把"必须重建"降级成"pkill 一次"。

## 目录

```
login/server.mjs        登录门（密码 → launch token）
gate/server.mjs         单端口前门：登录页 + 反代 + token 握手（口令与 token 都不落浏览器）
gate/public-host.example 对外地址的单一事实源（改这一个文件即可换端口/域名）
gate/invite.mjs         邀请制：生成 / 列表 / 吊销
gate/mode               准入模式开关
nginx/default.example   反代 + TLS + basic auth
scripts/                安全重启、暂停标记清理
tools/dsh-session.mjs   会话管理 CLI（1371 行）
tools/mdiff3.mjs        三向差异比对
tools/manifest-gen.mjs  文件清单生成（含 sha256）
tools/manifest-local.mjs 清单比对：少一个即报
```

## 注意

- 仓库**不含**任何口令、密钥、邀请记录（`.gitignore` 已挡 `login/passwd`、`gate/secret`、`gate/invites.json`）。
- 路径默认 `/opt/dsh/...`，按你的部署调整。
- 这些改造是针对**自己的实例**做的；改造第三方宿主前，先确认其许可允许。

## 许可

MIT
