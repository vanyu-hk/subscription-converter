# Vanyu Subscription Converter

通用多客户端订阅链接转换器与轻量化私有订阅托管服务。**一次输入节点或上游订阅，统一输出同时包含节点与完整分流配置的多客户端配置文件和在线订阅链接。**

仓库仅包含程序源码与虚构测试数据，不包含任何真实节点、订阅链接、密钥或数据库。

## 核心特性

### 1. 通用输入解析（自动识别，支持多源合并去重）

- **主流分享 URI**：`vless://`（含 REALITY / flow / WS / gRPC / H2 / XHTTP / HTTPUpgrade）、`vmess://`（标准 V2RayN JSON 与 Shadowrocket 格式）、`trojan://`、`ss://`（SIP002 / Legacy / 插件 obfs & v2ray-plugin）、`ssr://`、`hysteria2://` / `hy2://`（含 3x-ui 显式 `security=tls`、端口跳跃、obfs）、`hysteria://`、`tuic://`（v4 / v5）、`wireguard://` / `wg://`、`anytls://`、`socks5://`、`http://` / `https://`
- **Base64 订阅**：标准 / URL-Safe / 换行 Base64（支持包裹 URI、Clash YAML 或 sing-box JSON）
- **客户端完整配置提取**：Clash / Mihomo YAML、sing-box JSON、Surge / Shadowrocket / Loon `.conf`、Quantumult X `[server_local]`

### 2. 多客户端完整输出（节点 + 策略组 + 分流规则 + DNS）

每个客户端配置均同时包含**可用节点**与**完整分流配置**，并在生成策略组前按目标客户端能力自动过滤不兼容协议，绝不产生空策略组或悬空引用：

| 目标客户端 | 参数 `target` | 输出格式 | 说明 |
| --- | --- | --- | --- |
| **Clash / Mihomo** | `clash` | `.yaml` | Clash Verge Rev / Mihomo Party / FlClash / Stash / OpenClash；含 DNS、自动测速、故障转移、地区组、服务分流（亦可选 `proxy-providers` 模式与自定义模板） |
| **sing-box** | `singbox` | `.json` | sing-box 1.11+ / SFI / SFA / SFM / Hiddify；现代 `action: sniff/hijack-dns/reject` + 远程 `.srs` 规则集 + DNS |
| **Surge** | `surge` | `.conf` | 含 `#!MANAGED-CONFIG` 自动更新头、`[General]`、`[Proxy]`、`[Proxy Group]`、`[Rule]` |
| **Shadowrocket** | `shadowrocket` | `.conf` | 完整小火箭配置，支持 VLESS (Reality + flow) / HY2 / TUIC / Trojan / VMess / SS / SSR |
| **Loon** | `loon` | `.conf` | 完整 Loon 配置（含 VLESS Reality / HY2 / Trojan / VMess / SS / SSR 与分流） |
| **Quantumult X** | `qx` | `.conf` | 含 `[general]`、`[dns]`、`[policy]`、`[server_local]`、`[filter_local]` |
| **Base64 / URI** | `base64` / `uri` | `.txt` | 通用节点分享链接导出（适合 V2RayN / Nekoray） |

### 3. 一份托管配置 → 全客户端在线订阅链接

部署私有 Python 后端后，创建一份配置（可绑定 1–16 个上游 HTTPS 订阅链接和/或内联节点），即可获得整套订阅链接：

- **通用自适应链接**：`https://your-host/s/<token>`（按客户端 `User-Agent` 自动返回 Clash / sing-box / Surge / Shadowrocket / Loon / Quantumult X / Base64）
- **显式指定客户端**：
  - `https://your-host/s/<token>?target=clash`（兼容 `/s/<token>.yaml`）
  - `https://your-host/s/<token>?target=singbox`（兼容 `/s/<token>.json`）
  - `https://your-host/s/<token>?target=surge`（兼容 `/s/<token>.conf`）
  - `https://your-host/s/<token>?target=shadowrocket`
  - `https://your-host/s/<token>?target=loon`
  - `https://your-host/s/<token>?target=qx`
  - `https://your-host/s/<token>?target=base64`
- **小火箭使用方式**：首页的节点订阅复制 `?target=base64`；完整节点 + 分流配置在「配置」页导入 `?target=shadowrocket`。
- **自动定时刷新 + 缓存兜底**：上游订阅按间隔自动刷新，上游临时故障时回退到上次成功缓存的节点，并透传 `subscription-userinfo`、`profile-update-interval`、`profile-title` 响应头。
- **零外部 Python 依赖**：仅使用 Python 3.8+ 标准库与 SQLite，无须安装 pip 包、Node.js 或 Docker。

## 页面与访问权限

- 公开首页：本地转换与在线订阅链接创建，公开创建最多十份、每份最多三个源和 500 节点，全局每分钟两次且只能并发创建一份。
- 独立管理员入口：`/admin.html`，输入服务器管理员令牌，才能查看、修改、刷新、轮换或撤销托管配置。普通页面无管理入口；既有订阅不受影响。
- 在线托管会把订阅源、节点凭据与规则保存到自建服务器，由服务器管理员管理；只想本地处理请用本地转换，不创建在线链接。
- GitHub Pages 静态模式仅提供本地转换。

## 开发、测试与构建

```bash
npm ci
npm test
python3 tests/host_test.py
npm run build
```

前端静态构建产物位于 `dist/`，可直接部署至 GitHub Pages（纯本地离线转换模式），或随 `server/` 一起部署到自有 Linux VPS。

## 私有服务器部署（Linux + systemd）

1. 先构建静态前端：`npm ci && npm run build`。
2. 将仓库上传至目标 VPS，以 root 执行安装脚本（替换为自有 HTTPS 域名和路由前缀）：

```bash
bash server/install.sh 'https://your-own-host.example/private-subs' 27891
# 如系统的默认 Python 太旧，使用并存的较新版本（不更改系统默认）
# PYTHON_BIN=python3.11 bash server/install.sh 'https://your-own-host.example/private-subs' 27891
```

服务仅监听 `127.0.0.1:27891`，默认内存上限 96 MiB，管理员令牌保存在 `/etc/vanyu-subs/admin.token`（权限 `0640`）。

3. 在现有 Nginx HTTPS 站点中添加反向代理：

```nginx
location = /private-subs { return 308 /private-subs/; }
location ^~ /private-subs/ {
    proxy_pass http://127.0.0.1:27891/;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    client_max_body_size 4m;
    proxy_connect_timeout 5s;
    proxy_read_timeout 20s;
    proxy_cache off;
    access_log off;
}
```

## 安全设计

- **SSRF 防护**：服务端仅允许受限公开创建或经过认证的管理员配置上游 HTTPS 订阅链接；发起连接前校验全部解析 IP，阻断环回、私网、链路本地、云元数据（`169.254.0.0/16`）、CGNAT 等非公网地址，并以解析后的公网 IP 直连防 DNS 重绑定。
- **高熵访问令牌**：每个托管订阅使用 256-bit URL-safe 随机令牌，SQLite 仅保存 SHA-256 哈希；支持热更新（不换地址）、一键轮换和立即撤销。
- **隐私响应头**：全部响应返回 `Cache-Control: private, no-store`、`Referrer-Policy: no-referrer`、`X-Robots-Tag: noindex`，服务端不记录请求路径、令牌和配置明文。
