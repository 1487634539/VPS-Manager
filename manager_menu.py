"""User-facing categories; advanced commands remain callable directly."""
GROUPS=(
 ('服务器部署',(
  ('开始集中部署（自动或半自动）','deploy-start'),
  ('继续未完成部署','deploy-run'),('批量计划只读校验','deploy-plan-check'),('从批量计划导入并部署','deploy-import'),('一键交付检查','release-check'),('交付检查 JSON 输出','release-check-json'),('汇总主从交付报告','release-fleet-check'),('部署进度','deploy-status'),('未确认步骤只读核验','deploy-reconcile'),
  ('已有服务器接入检查','existing-scan'))),
 ('服务器管理',(
  ('服务器登记管理','servers'),('单面板盘点','panel-inventory'),('双面板接入兼容性检查','compare-panels'),
  ('本机受管集群生命周期管理','fleet-menu'),('主从连接、规划及独立测试接入','node-plan'),('已关联节点状态','node-status'),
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
  ('一键健康巡检','ops-audit'),('巡检历史及任务状态','ops-history'),('启用/配置定时巡检及备份','ops-schedule'),('停止定时运维','ops-disable'),('系统状态','status'),('防火墙试运行','firewall'),
  ('新 SSH 会话确认','firewall-keep'),('开机持久化','firewall-persist'),
  ('持久化状态','firewall-persist-status'),('停止开机任务','firewall-persist-disable'),
  ('移除运行规则','firewall-rollback'))),
 ('备份管理',(
  ('受管全量备份','ops-backup'),('备份完整性校验','ops-verify'),('集群备份恢复预检','release-recovery-check'),('隔离恢复演练','ops-restore-stage'),('独立测试面板受控恢复','ops-restore-local'),('旧版单机归档','backup'),)),
 ('工具设置及高级诊断',(
  ('升级状态（只读）','upgrade-status'),('升级检查及下一步','upgrade-next'),('迁移运维定时器','ops-migrate-timer'),('工具更新包校验暂存','ops-update-stage'),('单机/从机固定服务迁移','ops-migrate-services'),('激活已暂存工具版本','ops-update-switch'),('工具 CLI 受控回滚','ops-update-rollback'),('面板版本兼容检查','ops-panel-check'),('已审查面板包暂存','ops-panel-stage'),('独立测试面板同版本维修','ops-panel-repair'),('同版本面板程序包回滚','ops-panel-rollback'),('角色与 API 模式','setup'),('部署预检','preflight'),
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


# Shortcut aliases are separate from the unique canonical command mapping.
# Keep the old nine menu numbers stable for existing operators.
QUICK=(
 ('Q1','开始或继续部署','deploy-start'),
 ('Q2','交付检查','release-check'),
 ('Q3','集群生命周期','fleet-menu'),
 ('Q4','集中用户','cluster-users'),
 ('Q5','本机用户','users'),
 ('Q6','在线订阅','subscription-center'),
 ('Q7','健康巡检','ops-audit'),
 ('Q8','升级下一步','upgrade-next'),
 ('Q9','批量计划导入','deploy-import'),
)


def show(version,run,ask=None):
    ask=input if ask is None else ask
    try:
        while True:
            print('\n=== VPS-Manager '+version+' ===')
            for i,(name,_) in enumerate(GROUPS,1):
                print(str(i)+'. '+name)
            print('快捷：'+' / '.join(k+' '+label for k,label,_ in QUICK))
            print('0. 退出')
            value=ask('请选择：').strip()
            actions={k:a for k,_,a in QUICK}
            if value.upper() in actions:
                run(actions[value.upper()])
                continue
            choice=choose(GROUPS,lambda _:value)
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


FLEET_GROUP=(
 ('受管集群状态及健康审计','fleet-audit'),
 ('首次接入从机','cluster-join'),('添加额外从机/独立测试面板','node-add-worker'),
 ('两阶段迁移用户授权','fleet-migrate-access'),
 ('停用及下架空闲入站','fleet-drain'),('扩大空闲同步范围（不支持无损缩减）','fleet-scope'),
 ('管理端点、Token 及地区变更','fleet-endpoint'),('地址迁移：准备维护','fleet-endpoint-prepare'),('地址迁移：提交新端点','fleet-endpoint-commit'),('地址迁移：取消并核验旧端点','fleet-endpoint-cancel'),('修改管理名称','node-rename'),
 ('同步维护暂停/恢复','node-sync-control'),('不可逆空闲节点退役','node-decommission'),
 ('主从状态及恢复','cluster-join-status'),('恢复已确认变更后的服务','fleet-recover'),
 ('恢复首次接入服务','cluster-join-recover'),('迁移相邻版本主机固定服务路径','fleet-upgrade'),
 ('独立测试扩大同步范围','node-expand-scope'),
 ('独立测试空节点移除','node-remove-empty'),
)


def show_fleet(run,ask=None):
    ask=input if ask is None else ask
    while True:
        print('\n=== 受管集群生命周期管理 ===')
        for i,(label,_) in enumerate(FLEET_GROUP,1):
            print(str(i)+'. '+label)
        print('0. 返回')
        choice=choose(FLEET_GROUP,ask)
        if choice==0:
            return
        if choice is not None:
            run(FLEET_GROUP[choice-1][1])
