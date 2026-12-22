# Vanyu Subscription Converter

独立的 Mihomo/Clash Meta 订阅规则转换器与可选私有托管服务。**仓库只包含程序和虚构测试数据；不保存真实订阅、真实服务器地址、密钥或数据库。**

## 使用方式

- **客户端自动更新**：输入 HTTPS 订阅，可添加多个源及关键词，选择策略组、编辑可信的 YAML 模板，生成带 `proxy-providers` 的配置。网页不访问原订阅地址，Mihomo 客户端按配置间隔直接获取原源。支持格式以 [Mihomo provider 文档](https://wiki.metacubex.one/en/config/proxy-providers/content/) 为准。
- **静态快照**：浏览器直拉允许 CORS 的 HTTPS 订阅或导入本地 YAML、Base64、分享链接。VLESS/VMess/Trojan/SS/Hysteria2 常见 URI 采用显式参数映射，未知格式默认不导出；含链式依赖或复杂特殊参数的节点建议使用原生模板或客户端 provider。快照不自动刷新。
- **私有托管**：自己的服务器保存已生成 YAML，提供随机只读链接。在自有服务器的转换页生成 YAML 后，可直接输入管理员令牌创建私有链接；也可在管理页导入文件、替换、轮换或立即撤销；替换配置保留原地址。服务端不拉取任意外部资源，不充当中转或开放代理。对于原生 provider 配置，真正的节点更新仍由支持该功能的客户端直接读取原订阅。

下载的 YAML 及托管订阅 URL 都可能含认证信息，请勿分享；链接本身即读取授权。本地工具不保存订阅历史。托管服务器的数据库含明文 YAML，仅由专用服务账户读取，不是端到端加密保险箱；服务器管理员和机器备份仍可能访问。请勿将数据目录同步到公共仓库。

## 构建前端

Node.js 22.23.4+；无需在小内存 VPS 安装 Node.js。本仓库随版本包含测试过的 `dist/`，用于直接部署；修改前端源码后需要重新构建。

```bash
npm ci
npm test
npm run build
python3 tests/host_test.py
```

## 服务器部署（仅操作者执行）

AlmaLinux 8 等 systemd Linux、Python 3.6+。仅使用本机 SQLite 和标准库，不需要 Docker 或 Node 常驻。默认服务上限 96 MiB 内存、单核 20% CPU、8 个并发请求；实际资源验收需在目标机器上进行。若 available 内存不足 96 MiB，安装退出。

1. 先用只读命令检查当前服务与内存（不要将原始 IP、证书私钥或令牌截图发出）：
   `free -h`、`ss -lntup`、`systemctl status nginx caddy --no-pager`、`systemctl is-active x-ui`。
2. 选定自己已验证的 HTTPS 域名和专用路由前缀，测试证书有效；建议 DNS-only 直达自有 TLS（若经过代理 CDN，其可能看到配置内容）。不要占用 3x-ui/Xray 的 443 或改变现有监听。如没有适合的 TLS 反向代理，先设计独立端口，未核实前不打开防火墙。
3. 把本仓库和已构建的 `dist/` 上传到服务器临时目录，运行经核验的安装脚本（示例域名不可用，必须替换为实际自有 HTTPS 地址，且确认未被其它服务使用）：

```bash
bash server/install.sh 'https://your-own-host.example/private-subs' 27891
```

安装脚本只新增专用账户、`/opt/vanyu-subs`、`/etc/vanyu-subs`、`/var/lib/vanyu-subs`、`vanyu-subs.service`，仅监听 `127.0.0.1:27891`。发现冲突或已有文件时停止；不覆盖。不改变 DNS、证书、反向代理、防火墙、现有 3x-ui/监控，不发布公网 HTTP。

4. 确认本地健康检查通过后，在已验证的自有 Nginx HTTPS vhost 中，由操作者添加独立 location；以下是示例而非可直接覆盖的完整配置：

```nginx
location = /private-subs { return 308 /private-subs/; }
location ^~ /private-subs/ {
    proxy_pass http://127.0.0.1:27891/;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    client_max_body_size 2m;
    proxy_connect_timeout 5s;
    proxy_read_timeout 15s;
    proxy_cache off;
    access_log off;
    error_log /var/log/nginx/private-subs-error.log crit;
}
```

不要在上游代理、CDN、统计服务、日志或监控中记录订阅访问路径和请求体，关闭缓存；仅在检查现有 vhost、无路径冲突及 `nginx -t` 通过后平滑 reload。无现有 Nginx 时不得直接安装并抢占 443，先检查目标服务器。不得暴露回环端口。注意匹配公开 base URL 与路由前缀。

5. 打开 HTTPS 私有管理页；管理员令牌由服务器安全随机生成（`/etc/vanyu-subs/admin.token`），只在用户自己的安全终端查看并输入；不要发送到聊天、截图或 Git。用虚构 YAML 验证创建、读取、替换、轮换、撤销；验证 HTTPS、原服务仍正常、实际服务内存和端口监听，删除虚构测试配置。

```bash
systemctl status vanyu-subs --no-pager
systemctl show vanyu-subs -p MemoryCurrent -p MemoryMax -p TasksCurrent
ss -lntp | grep ':27891'
```

关闭时 `systemctl disable --now vanyu-subs`，仅移除本次新增的反向代理 location、经配置检查后 reload。数据、密钥保留，若确实需要清除再由管理员确认；不要删其它服务或目录。

## 安全边界

- 浏览器不调用公共 Worker，直拉模式禁止重定向、跨站 Cookie，设置大小/超时限制，遇 CORS 改用本地导入或客户端模式。
- 后端无任意 URL 拉取 API、无上传文件路径参数；公网站点只读路径采用 256 bit 随机令牌，数据库存储哈希、响应 no-store、不记录 URL；管理员 API 需要 Bearer 令牌且限制请求来源。泄漏链接时立即轮换。
- 不保证任意 URI 协议均可转换，不以 YAML 结构测试代替实际客户端连接。服务器代码需随时更新并安全管理 SSH。
