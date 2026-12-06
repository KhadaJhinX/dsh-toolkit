# Web 桌面：把容器里的图形桌面搬到浏览器

容器里跑着完整的 Linux 桌面（文件管理器、编辑器、终端、浏览器），通过 Web 协议在浏览器里呈现。
对外有两个入口，**指向同一个桌面**：

| 入口 | 性质 | 特点 |
|---|---|---|
| `desktop.<你的域名>` | 自有域名 + Cloudflare Tunnel | 稳定、可长期、可加 basic auth |
| `webview.<云厂商>/…?x-cs-sandbox-id=…&x-cs-sandbox-port=3000` | 云平台的临时 webview | 免配置、**带 sandbox-id，等于把内部标识写进 URL** |

**这两个不是两套技术，是同一套服务的两条入口。** 一个是自己的域名，一个是平台给的临时通道。

---

## 架构

```
浏览器
  │  HTTPS
  ▼
Cloudflare（Tunnel，无源站 IP 暴露）
  ▼
容器内 Nginx :3000 / :3001(TLS)
  ├─ basic auth（.htpasswd，整个站点）
  ├─ /            → 桌面主界面
  ├─ /devmode     → 代码编辑器（内部 :5173）
  ├─ /websocket   → 桌面与终端的实时通道（内部 :8082）
  ├─ /files       → 文件下载/预览
  └─ /pelorus/    → 辅助服务（内部 :5100）
```

### 必须是 TLS 的那个端口

`3001` 走 TLS，`3000` 是明文。**隧道出口一律指向 TLS 端口**——
明文经过 CDN 虽然链路上是加密的，但容器到 CDN 那一段、以及 CDN 日志里的内容都不受你控制。

### WebSocket 必须单独开 location

桌面画面的实时更新靠 WebSocket。Nginx 反代 WebSocket 要显式转发升级头：

```nginx
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection "upgrade";
proxy_read_timeout 3600s;   # 别用默认 60s，否则每分钟断一次
```

`proxy_read_timeout` 是这里最容易踩的坑：默认 60 秒，桌面看起来"每隔一分钟卡一下"，
其实是连接被反代掐了又重连。

---

## 三个必须注意的点

**① 这是最高权限入口**

一个 Web 桌面 = shell + 文件系统 + 你的浏览器登录态。它比任何应用都危险。
所以：**basic auth 必须开在整个 server 块上**（不是某个 location），口令要强，且不要和别处复用。

**② 临时 webview 的 URL 不要外发**

`?x-cs-sandbox-id=…&x-cs-sandbox-port=…` 里带的是平台内部标识。
把这种链接贴进聊天、文档、issue，等于把容器标识公开。截图时也要裁掉这一段。

**③ 别和作品集同域**

作品集是给 HR 看的，桌面是给自己用的。放在同一个域名下，
一次误点就能从"这人有作品"变成"这人有个能随便进的机器"。

---

## 值不值得单独写成一个仓库

**不值得。** 它是「一条反代配置 + 一个鉴权策略」，本身没有业务逻辑；
放在 `dsh-toolkit` 里作为一节，比单开仓库更清楚。

真正值钱的是那三条注意事项——尤其"WebSocket 超时"和"临时链接别外发"，
这两条只有真把桌面挂上去用过的人才会写。
