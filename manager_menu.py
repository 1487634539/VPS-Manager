"""User-facing categories; advanced commands remain callable directly."""
GROUPS=(
 ('服务器部署',(
  ('开始集中部署（自动或半自动）','deploy-start'),
  ('继续未完成部署','deploy-run'),('部署进度','deploy-status'),('未确认步骤只读核验','deploy-reconcile'),
  ('已有服务器接入检查','existing-scan'))),
 ('服务器管理',(
  ('服务器登记管理','servers'),('单面板盘点','panel-inventory'),('双面板接入兼容性检查','compare-panels'),
  ('本机新主机首次接入从机（测试）','cluster-join'),('主从迁移状态','cluster-join-status'),('核验并恢复首次主从迁移','cluster-join-recover'),('主从连接、规划及测试接入','node-plan'),('已关联节点状态','node-status'),('添加额外从节点（测试）','node-add-worker'),('受管集群状态审计','fleet-audit'),('迁移 v0.7 固定服务路径','fleet-upgrade'),('核验并恢复扩容或变更','fleet-recover'),('变更从机管理端点及地区','fleet-endpoint'),('精确调整同步范围','fleet-scope'),('停用并下架空闲从机入站','fleet-drain'),('修改节点名称（测试）','node-rename'),('扩大同步范围（测试）','node-expand-scope'),('移除空节点（测试）','node-remove-empty'),('退役无用户空闲节点（测试）','node-decommission'),('暂停/恢复主从同步（测试）','node-sync-control'),
  ('主从接入指引','node-guide'),('管理面板访问','panel-access'))),
 ('代理节点管理',(
  ('多服务器统一入站目录','inbound-catalog'),
  ('四协议入站准备（新测试机）','inbound-drafts'),
  ('初始用户入站启用（新测试机）','inbound-activate'),('受管从机空白入站启用及发布（测试）','cluster-worker-activate'))),
 ('用户管理',(
  ('日常用户管理（含本机多用户迁移）','users'),
  ('主从集中用户及统一订阅（测试）','cluster-users'),
  ('跨面板用户关联审计','user-access-audit'),
  ('首个用户初始化（新测试机）','client-create'))),
 ('订阅管理',(
  ('统一在线订阅中心（测试）','subscription-center'),
  ('在线订阅中心一键只读诊断','subscription-center-audit'),
  ('订阅及 DNS 路由模板','subscription-template'),
  ('本地订阅配置','subscription-setup'),('订阅验证','subscription-verify'),
  ('公网订阅发布（测试）','public-subscription'),
  ('公网订阅状态','public-subscription-status'),('停止公网订阅','public-subscription-disable'))),
 ('域名及证书管理',(
  ('DNS 新增','dns'),('证书检查','cert-check'),('证书签发','cert-issue'),
  ('证书续签测试','cert-renew-test'),('启用续签','cert-timer'),
  ('启用证书自动重载','cert-reload-enable'),('自动重载状态','cert-reload-status'),
  ('停止自动重载','cert-reload-disable'))),
 ('安全及系统运维',(
  ('系统状态','status'),('防火墙试运行','firewall'),
  ('新 SSH 会话确认','firewall-keep'),('开机持久化','firewall-persist'),
  ('持久化状态','firewall-persist-status'),('停止开机任务','firewall-persist-disable'),
  ('移除运行规则','firewall-rollback'))),
 ('备份管理',(
  ('本机 SQLite 与配置备份','backup'),)),
 ('工具设置及高级诊断',(
  ('角色与 API 模式','setup'),('部署预检','preflight'),
  ('系统初始化','system-init'),('API 只读检查','api-check'),
  ('3X-UI 安装','panel-install'),('3X-UI 状态','panel-status'),
  ('独立创建部署计划','deploy-plan')))
)


def choose(items,ask):
    value=ask('请选择：').strip()
    if value=='0':
        return 0
    if value not in {str(i) for i in range(1,len(items)+1)}:
        print('无效选项。')
        return None
    return int(value)


def show(version,run,ask=None):
    ask=input if ask is None else ask
    try:
        while True:
            print('\n=== VPS-Manager '+version+' ===')
            for i,(name,_) in enumerate(GROUPS,1):
                print(str(i)+'. '+name)
            print('0. 退出')
            choice=choose(GROUPS,ask)
            if choice==0:
                return 0
            if choice is None:
                continue
            name,items=GROUPS[choice-1]
            while True:
                print('\n=== '+name+' ===')
                for i,(label,_) in enumerate(items,1):
                    print(str(i)+'. '+label)
                print('0. 返回主菜单')
                selected=choose(items,ask)
                if selected==0:
                    break
                if selected is not None:
                    run(items[selected-1][1])
    except (KeyboardInterrupt,EOFError):
        return 0
