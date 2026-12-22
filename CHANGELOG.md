# 项目修改说明

## 2026-12-22 · 公开转换与管理后台分离

- 公开首页只显示订阅转换，独立 `/admin.html` 保留管理员认证、编辑、刷新、轮换、撤销。
- 公开页面可创建订阅链接但不能读取或管理其他人的配置；明确说明托管会保存上游和节点信息。
- 小内存服务器限制匿名创建请求为每分钟最多两次、同时一份，最多十份公开托管；保留原有管理配额及旧链接。
- 不改变既有数据库中的订阅令牌、源、规则、域名或客户端链接。

## 2026-12-22 · v2.0 小内存 VPS 部署安全加固

- 上游响应解压前后均限制体积，拒绝非法压缩流与非公网/IPv6 转换地址；总拉取预算限制，保护小内存机器。
- 公开订阅请求遵守刷新 TTL，手动刷新通过认证管理 API；缓存刷新互斥、失败退避，部分源失败时保留上次整份有效缓存。
- 后端并发限制降为4（公开自动刷新互斥），保留既有认证和 HTTPS 约束。
- 安装器支持 PYTHON_BIN 指定并存的 Python 3.8+，避免替换系统默认解释器。

## 2026-12-22 · v2.0 通用多客户端订阅转换与动态托管重构

- **通用多格式输入**：支持 VLESS (Reality/flow/WS/gRPC/H2/XHTTP)、VMess (V2RayN/Shadowrocket)、Trojan、SS (SIP002/Legacy/插件)、SSR、Hysteria2/Hysteria、TUIC v4/v5、WireGuard、AnyTLS、SOCKS5、HTTP、Base64、Clash/Mihomo YAML、sing-box JSON、Surge/Shadowrocket/Loon `.conf` 与 Quantumult X。
- **全客户端完整配置输出（同时包含节点与分流）**：支持 Clash/Mihomo、sing-box (1.11+/1.12+)、Surge（含 `#!MANAGED-CONFIG`）、Shadowrocket、Loon、Quantumult X 以及 Base64/URI 导出；内置防泄漏 DNS、自动测速、故障转移、智能分流/绕过大陆/全局/自定义规则，彻底消除无效 `empty-fallback` 与空策略组缺陷。
- **一份配置 → 全客户端在线订阅链接**：零依赖 Python 后端新增 `/s/<token>`（按 `User-Agent` 自适应客户端）与 `?target=clash|singbox|surge|shadowrocket|loon|qx|base64|uri`，支持 SSRF 防护上游订阅安全拉取、TTL 缓存刷新与故障回退、自动迁移 v1 SQLite 数据库。
- **统一 Web UI**：合并原独立转换页与管理页为统一应用，静态部署支持离线多端转换，自有服务端支持一键生成、复制与客户端一键导入。

## 2026-12-22 · 简化订阅入口

- 主界面只保留原订阅、目标客户端和生成按钮；默认自动更新、智能分流，其他设置移入高级选项。
- 可选择 OpenClash、Clash Verge Rev、Clash Meta Android 或其他 Mihomo 客户端（同一现代 Mihomo YAML 格式，不假装支持旧 Clash / Surge / Shadowrocket 完整规则）。
- 自有服务器上可一键生成并托管订阅链接；静态 GitHub 页面仅生成本地配置，明确标注不能发布在线链接。
- 转换器单测、UI 事件逻辑测试、HTTP 托管测试及构建通过；当前本地 Chromium 二进制不可用，未做新版本真实移动端渲染测试。

## 2026-12-22 · 3x-ui Hysteria2 导出兼容

- 支持 3x-ui 导出的 Hysteria2 显式 security=tls 标记，因为 HY2 本身使用 TLS；拒绝其他安全模式，保留原有 SNI、ALPN 及证书校验设置。使用虚构 URI 回归验证，不提交真实订阅。

## 2026-12-22 · 默认分流与跨客户端输入完善

- 明确输入常见格式（Shadowrocket / 3x-ui 的 URI 或 Base64 节点订阅、Mihomo YAML），目标为 Clash Meta / Mihomo / OpenClash。完整客户端专有配置不视为节点订阅，不保证跨内核无损兼容。
- 系统默认规则：独立 OpenAI/Claude/Gemini、YouTube/Netflix/Disney+、流媒体、社交、Telegram、Google、GitHub、Apple、Microsoft 服务策略组及 5 个名称匹配地区组；局域网与国内站点/地址直连，其他流量走选择节点；另有仅局域网直连及自定义规则列表、完整 YAML 模板。没有填写自定义规则时使用系统默认规则。
- 用户的分流规则与原订阅分开管理；托管地址长期有效且可撤销。自动更新由 Mihomo provider 直接获取，静态模式无需公共 Worker，保留安全限制。
- 增加常见 SSR 与 TUIC v4/v5 URI 转换；未知协议、扩展参数默认拒绝，避免静默丢失认证或 TLS 参数。

### 本版验收

- 20 个策略组；转换器单测、私有 HTTP 托管测试及静态构建通过。Chromium 390px 验证默认、自定义、空规则回退及本地生成后私有托管，未出现非预期网络请求。真实 Mihomo 内核与目标 VPS 尚未实测。

## 2026-12-22 · 独立订阅工具及私有托管

- 将订阅转换器独立为项目，保留浏览器本地生成、客户端直接更新、HTTPS/CORS 直拉和本地导入。
- 独立服务器托管服务，仅绑定回环地址；部署在现有 TLS 反向代理后。管理员令牌受保护，每个只读链接使用独立随机密钥，支持热更新、轮换及撤销。
- 不在服务器获取任意第三方 URL（避免开放转发与 SSRF），不存储公开历史，不使用第三方 Worker。自动更新模式由客户端读取源订阅。
- 所有测试使用虚构数据，服务器真实域名及登录凭据不进入仓库；部署前核对内存、端口与 TLS，保护既有 3x-ui。

### 本地验收

- Node 转换器单测、Python HTTP 服务测试通过：身份校验、创建、读取、热更新、轮换、撤销、请求上限、回环绑定及不存在任意 URL 抓取接口。
- Chromium 390px / 1440px 测试了独立转换页与管理页；390px 验证转换后直接创建私有托管链接，虚构数据且无非预期跨站网络请求。
- 本地空载 Python 服务健康检查的单进程峰值 RSS 约 19.5 MiB；不是目标 VPS 实际测量。
- 此为可部署版本；目标 VPS 端口、剩余内存、HTTPS 与原服务状态尚未核实，不应视为已经部署。
