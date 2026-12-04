# 3X-UI 安装（v0.1.5）

**开发预览：禁止在已有日本/美国业务服务器直接运行安装。仅可重装测试 VPS 验收。**

## 技术决策

固定 MHSanaei/3x-ui v3.12.0，不自动追踪 latest。上游 install.sh 的非交互 SSL 分支不支持自定义证书，none 模式默认公开 HTTP，因此自动模式不直接调用安装器，而使用官方二进制发布包、官方 CLI 脚本和 Debian systemd 单元。下载包必须存在 SHA256 sidecar 且匹配；脚本和单元另锁定已审查的 Git blob ID。这不是独立发布签名验证。安装器不复制上游所有可选行为，不安装 Fail2ban、PostgreSQL、AWG 内核模块或额外沙箱 drop-in；使用官方 Debian 单元本身的加固配置。需实机确认归档结构及版本。

## 菜单

| 编号 | 命令 | 用途 |
|---|---|---|
|15|vps-manager panel-install|新服务器自动安装或半自动指引|
|16|vps-manager panel-status|默认路径版本及服务只读检查|

选择 15 → 1 自动，输入之前由工具正式签发的面板域名，核对计划，输入 YES。选择 2 输出半自动操作指引，不执行命令。

自动模式仅 Debian 12/13 amd64/arm64，要求预检通过、磁盘至少 1536 MiB、工具 Certbot 正式证书有效。安装目标为 /usr/local/x-ui、/etc/x-ui、/usr/bin/x-ui、/etc/systemd/system/x-ui.service。发现任何已有安装或未完成安装时停止。依赖包安装可能更新所需依赖。不能和其他安装任务并行执行。

安装前生成独立随机用户名、48 字符密码、32 字符路径，通过上游 CLI 设置端口 2053、监听 127.0.0.1、证书、SQLite 及 admin API Token。上游 CLI 设置证书同时写入面板与订阅路径；后续须按订阅实际域名单独配置，不宣称订阅已可用。API Token 仅首次新安装生成，已有面板检查不会调用会轮换 Token 的 -getApiToken。密码由上游 CLI 命令参数传入，短时间可能被本机进程检查读取；只在受控、无不可信本地用户的新服务器运行。不打印上游命令输出或真实凭据。

安装记录 /etc/x-ui/vps-manager-install.json 权限 0600，含真实密码、路径、Token，须私下查看并妥善加密保存。安装过程中记录阶段；中断后不自动清理文件或数据库，不自动重跑，先人工排查。服务启动后核对监听地址、真实 TLS 信任链/域名以及实际叶证书，检查失败尝试 disable --now x-ui，失败需立即通过控制台处理。启动验收不等于已验证登录及 API；真实 API 写入后续实现。

## 本地管理入口

首次仅绑定 127.0.0.1:2053，不默认开放公网 HTTP/HTTPS 面板。可在本地建立 SSH 隧道：

~~~bash
ssh -N -L 127.0.0.1:2053:127.0.0.1:2053 root@SERVER_IP
~~~

在本地浏览器需要将实际面板证书域名解析到 127.0.0.1（临时 hosts，测试后恢复），使用 HTTPS + 该域名 + :2053 + 私有随机路径；不能用 IP 绕过证书错误。若本地 2053 已占用，选择另一个本地转发端口并相应更改 URL。SSH 端口以实际为准。仅在真实 TLS 检查通过后登录。不要分享私有记录内容。公开入口、面板/订阅分别绑定、续签后自动重载尚未实现。

## 官方参考

- https://github.com/MHSanaei/3x-ui/releases/tag/v3.12.0
- https://github.com/MHSanaei/3x-ui/blob/v3.12.0/install.sh
- https://github.com/MHSanaei/3x-ui/blob/v3.12.0/main.go
- https://github.com/MHSanaei/3x-ui/blob/v3.12.0/x-ui.service.debian

本版离线检查不下载或执行真实面板二进制，不修改真实服务器，不验证四协议或多节点。
