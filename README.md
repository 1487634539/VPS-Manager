# VPS-Manager

中文 VPS 集中管理与自动化部署工具。当前为 **v0.1.11 开发预览版**，目标是先安全接入已有服务器；不是四协议一键部署的正式版本。

## 当前可以使用

- 统一中文菜单；主服务器、从服务器、已有服务器三种角色的本地配置记录。
- 全自动/半自动偏好，Cloudflare 和 3X-UI 分别可选择自动或手动；此版本不会自动执行完整部署。
- Linux 环境、端口、服务和 BBR 检查（只读）。
- 部署预检：按主服务器、从服务器或已有服务器检查系统、端口、已有代理服务和配置；存在冲突或无法确认时输出需处理事项。只读，不执行部署。
- 新服务器系统初始化：基础依赖、时区、NTP、可选 BBR 及 Swap，需预检及显式确认；已有服务器禁止执行写入。详见 [初始化指南](docs/系统初始化.md)。
- 新服务器 nftables 防火墙预览和限时试运行：独立规则表，自动检测 SSH 端口，先启用 180 秒回滚定时器，再加载；从新 SSH 会话确认后仅保留运行时规则。详见 [防火墙试运行指南](docs/防火墙试运行.md)。
- 防火墙开机持久化：仅通过当前版本 SSH 重连确认且规则摘要未改变的新服务器；独立 systemd 服务、SSH 配置变更保护、状态检查及撤销。尚未实机重启验收。详见 [开机防火墙](docs/防火墙开机持久化.md)。
- SSL 证书管理：检查既有证书；新服务器使用独立 Certbot 目录支持 HTTP-01、Cloudflare DNS-01、测试签发、测试续签和定时续签。既有 acme.sh 不接管，不自动重启 x-ui。详见 [证书指南](docs/SSL证书管理.md)。
- 证书自动重载：独立 15 分钟检查任务，限本工具初始化的本地测试面板；证书摘要变化才重启 x-ui，检查面板/订阅 TLS 及入站监听，失败暂停自动重启。原 Certbot 续签任务不变。详见 [证书变更重载](docs/证书变更重载.md)。
- Cloudflare DNS 新增：预览、显式确认、回读；同名冲突拒绝覆盖，不执行删除。
- 新服务器 3X-UI 固定 v3.12.0 安装（amd64/arm64）：官方发布包及 SHA256、启动前配置随机凭据与证书、仅本地回环面板、TLS 回读检查，另有半自动指南。详见 [面板安装](docs/3X-UI安装.md)。
- 四协议入站准备：仅本工具新装的本地 v3.12.0 面板、无已有入站/远端节点时可创建禁用态、无用户、未发布的四协议入站。保存前 SQLite 快照，逐项回读，失败不重试。详见 [四协议入站](docs/四协议入站.md)。
- 初始客户端及入站启用：在本工具新装、四协议准备完成且无其他客户端的测试面板，明确选择授权入站，生成独立认证、配额与有效期；备份并回读客户端及各入站，再独立确认启用所选入站。保持订阅排除。详见 [初始用户及入站启用](docs/初始用户及入站启用.md)。
- 原生 Mihomo 订阅本地预览：独立域名证书、路由及 DNS 模板、整表设置保护、重启后 TLS 检查、手动取消指定入站排除后的 YAML 权限及认证核对。仅测试面板；公网发布见下方。详见 [在线订阅](docs/在线订阅.md)。
- 公网订阅测试入口：独立 systemd TCP TLS 透传，绑定明确的本机公网 IPv4:2096，原生订阅全部路由转发；后端源 IP 为共享转发地址。管理面板维持 SSH 隧道。详见 [公网订阅入口](docs/公网订阅入口.md)。
- 3X-UI v3.12.0 API 只读入站及节点列表；手动模式输出操作指引。
- SQLite 在线快照及配置归档，备份权限 0600，未加密。无自动恢复功能。

尚未实现：完整一键部署、3X-UI 公网入口、正式多用户管理、生产公网验收、主从接入、全局流量验证、Provider 服务、反向代理、安全加固、自动更新、自动恢复、监控。详见 [架构设计](docs/总体架构.md)。

## 快速开始

要求：Debian 12/13 为目标系统（尚未实机验证），root，Bash、Python 3、curl、CA 证书、tar、coreutils。缺依赖时先安装相应系统包。安装工具不会安装或升级 3X-UI，不会变更 SSH、防火墙、DNS 或代理服务。

取得经过审查的完整 40 位 commit ID，下载该 commit 的 codeload tar.gz，计算 SHA256，并从可信渠道保存这个值。将以下变量替换为实际值。不要使用不可信的 hash，也不要将 Token 放到命令行中。

~~~bash
REPO='1487634539/VPS-Manager'
REV='YOUR_40_HEX_COMMIT'
SHA='YOUR_64_HEX_ARCHIVE_SHA256'
curl -fsSL "https://raw.githubusercontent.com/$REPO/$REV/install.sh" -o /tmp/vps-manager-install.sh
bash /tmp/vps-manager-install.sh --remote "$REPO" "$REV" "$SHA"
~~~

SHA 校验的是整个源码归档，并非 install.sh 自身；引导脚本仍需来自可信仓库及 commit。公开仓库远程下载无需 GitHub Token。当前引导器仅支持公开仓库；私有仓库需先通过有权限的方式获取源码，执行本地安装。没有 GitHub 网络时可在已解压的源码目录运行 bash install.sh。

安装后：

~~~bash
vps-manager version
vps-manager
vps-manager status
vps-manager preflight
vps-manager setup
vps-manager backup
~~~

预期：版本 0.1.11；菜单提供配置、检查、DNS、API 只读检查、备份、部署预检、系统初始化、防火墙试运行和 SSL 证书管理和面板安装/检查及入站准备、初始用户和入站启用及订阅预览及防火墙开机管理及证书自动重载及公网订阅入口共三十二项。安装过程不会主动执行这些操作。

## 首次接入已有 VPS

1. 先执行 vps-manager status，无需改配置。
2. 选择菜单 1，角色选 3（已有服务器待接入）。全自动选 1；半自动选 2 后分别设置两类 API。自动 3X-UI 模式要求现有面板 HTTPS 地址（含 base path）。未安装面板时先选择手动。
3. 选择菜单 5，对标准 SQLite 部署备份；备份后请加密复制到独立存储。
4. 选择菜单 4，按需输入面板 API Token。只显示入站及节点有限字段，不会显示 UUID、私钥、密码、原始 API 响应。手动模式按照指引检查。
5. 菜单 3 仅在确实需要新增 DNS 记录时使用；已有 VPS 域名不必重新创建。Cloudflare Token 仅授予指定 zone 的 DNS Edit、Zone Read。

DNS 新增和面板 API Token 通过隐藏输入读取，仅在进程内存中使用；证书 DNS-01 正式签发的专用 Token 经确认后保存在独立 0600 凭据文件中供续签；面板 base path 写入权限 0600 的本机配置。新面板安装产生的管理员凭据及 API Token 存于 /etc/x-ui/vps-manager-install.json（0600），仅限 root；不要把任何凭据发到聊天或提交仓库。备份含敏感内容，不要公开。

## 文件位置

| 位置 | 用途 |
|---|---|
| /opt/vps-manager/releases/ | 按版本安装代码 |
| /opt/vps-manager/current | 当前程序软链接 |
| /usr/local/bin/vps-manager | 菜单入口 |
| /etc/vps-manager/config.json | 本机私有配置 |
| /var/backups/vps-manager/ | 本机配置备份 |

安装同版本时只接受一致代码；新版本需显式安装，不升级 Xray 或 3X-UI。当前没有自动卸载/回滚命令；工具版本可由管理员核对后切换软链接。不要将代码更新等同于业务配置恢复。

## 测试与授权

运行 python3 -m unittest discover -s tests -v 和 bash -n install.sh。当前只有离线测试，未在真实 VPS、Cloudflare 或 3X-UI 上执行。

开源许可证由仓库所有者选择后补充；在决定前不要将本项目宣称为已经采用某一开源许可证。上游组件保留各自许可证。
