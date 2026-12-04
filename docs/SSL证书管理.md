# SSL 证书管理（v0.1.4）

**开发预览，仅离线测试。请勿在生产环境试签发。**

## 1. 技术选型及边界

新服务器使用 Debian 官方仓库的 Certbot 及 python3-certbot-dns-cloudflare（Debian 12/13 均提供），配置、工作和日志目录与系统 Certbot 隔离。现有 VPS 的 acme.sh、cron、证书文件和重载命令不变。使用既有服务器只检查证书，签发不接管已有代理或 ACME；检测到相关路径、服务或端口冲突则停止。该检查不保证发现所有第三方 ACME 安装。

## 2. 菜单及预期结果

| 菜单 | 命令 | 功能 |
| --- | --- | --- |
| 11 | vps-manager cert-check | 检查本地已有证书及私钥匹配、有效期 |
| 12 | vps-manager cert-issue | 新服务器测试/正式签发或手动指引 |
| 13 | vps-manager cert-renew-test | 仅本工具管理的证书进行 CA 测试续签 |
| 14 | vps-manager cert-timer | 显式启用独立 systemd 续签定时器 |

证书检查不打印私钥，仅展示路径、签发者及有效期；小于 15 天提醒。检查域名及公钥匹配并不证明 CA 信任链和实际服务端证书正确。支持标准路径 /root/cert/域名、/etc/letsencrypt/live/域名、工具私有路径；未知路径人工核对。

## 3. 签发步骤

1. 仅在全新测试 VPS，先运行环境预检与系统初始化。
2. 菜单 12，选择 HTTP-01、Cloudflare DNS-01 或手动指引。手动指引不执行签发。
3. 输入一个完整域名和 ACME 邮箱；每个域名独立执行，建议先选择测试签发（默认），成功后重新执行正式签发。
4. HTTP-01：先将域名的 A/AAAA 正确指向 VPS，使用灰云；输入预期公网 IP 集合。需公网 TCP80 可达、没有其他监听。脚本检查本机解析结果是否一致，不能代替外部探测。无需 API Token，适合半自动模式。
5. DNS-01：不依赖 HTTP80 入站；准备仅授权该 Zone 的 DNS Edit 及必要 Zone Read 权限的 Token。输入 YES 后以隐藏方式输入 Token。脚本不使用 Global API Key；自动添加和清理 TXT 由插件完成。固定等待 60 秒，实际传播时间可能更长。
6. 确认后按需安装 certbot 和插件；APT 可能更新必要依赖、启用其默认系统定时器，但工具不修改该定时器；自己的证书不存放在默认配置目录。不会启动或停止代理服务。
7. 测试签发不保存正式证书，可能产生测试账户或日志。正式签发成功后，回读域名、有效期和密钥匹配。已存在签发记录不强制重签，以免覆盖证书、触发频率限制。
8. 正式证书路径如下，后续 3X-UI 证书绑定模块将使用这些路径（服务读取权限必须另行确认）。

~~~text
/etc/vps-manager/acme/config/live/<域名>/fullchain.pem
/etc/vps-manager/acme/config/live/<域名>/privkey.pem
~~~

原有证书目录 /root/cert/ 不迁移。私有目录 0700，不放宽证书私钥权限。非 root 服务读取需要专门设计安全的证书部署步骤。

## 4. 续签与凭据

正式 DNS-01 的 Token 文件为 /etc/vps-manager/acme/credentials/<域名>.ini，权限 0600；该文件由 Certbot 续签时读取，不能删除。测试签发临时凭据自动删除（进程被强制终止时需检查残留）。已有不同 Token 不自动覆盖。请勿提交仓库，不在命令参数、日志或聊天中传输真实 Token。备份包含私钥和 Token，应加密并限制访问。

签发后先用 cert-renew-test 测试验证链路，再用 cert-timer 明确启用定时器。独立服务为 vps-manager-cert-renew.service，定时器为 vps-manager-cert-renew.timer；每天本地时间 03:00、15:00，最多随机延迟 30 分钟，补跑错过的任务。Certbot 判断是否需续签，不每天强制签发。自动续签依赖凭据有效、DNS 或 TCP80 可达以及系统定时器正常。

~~~bash
systemctl list-timers vps-manager-cert-renew.timer
systemctl status vps-manager-cert-renew.timer
journalctl -u vps-manager-cert-renew.service
~~~

**续签成功不等于服务已加载新证书。** 本版不自动绑定、重启或重载 x-ui，需人工确认后处理。自动重载需要针对实际服务版本及已部署证书路径验证。定时器安装失败可能留下单元文件，请检查后重试；不要盲目删除已有 ACME 配置。

## 5. 参考

- https://eff-certbot.readthedocs.io/en/stable/using.html
- https://certbot-dns-cloudflare.readthedocs.io/en/stable/index.html
- https://packages.debian.org/search?keywords=python3-certbot-dns-cloudflare

未执行真实 CA 请求、Cloudflare 修改或服务器测试。离线测试不代表真实证书可用。
