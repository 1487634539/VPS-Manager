#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $EUID == 0 ]] || { echo '请使用 root 执行安装。'; exit 1; }
for c in python3 install tar mktemp; do command -v "$c" >/dev/null || { echo "缺少依赖：$c，请先安装。"; exit 1; }; done
# 本地仓库安装；远程引导必须明确提供仓库及不可变 commit。
stage_only=false
work=''; trap '[[ -z "$work" ]] || rm -rf -- "$work"' EXIT
if [[ ${1:-} == --remote ]]; then
  repo=${2:-}; rev=${3:-}; sha=${4:-}
  if [[ ${5:-} == --stage-only && $# == 5 ]]; then stage_only=true; elif [[ $# != 4 ]]; then echo '未知参数'; exit 1; fi
  [[ $repo =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ && $rev =~ ^[a-f0-9]{40}$ && $sha =~ ^[a-f0-9]{64}$ ]] || { echo '用法：install.sh --remote OWNER/REPO 40位commit 64位归档SHA256'; exit 1; }
  command -v curl >/dev/null; command -v sha256sum >/dev/null
  work=$(mktemp -d)
  curl --proto '=https' --tlsv1.2 -fLsS --max-time 180 --max-filesize 67108864 "https://codeload.github.com/$repo/tar.gz/$rev" -o "$work/source.tar.gz"
  printf '%s  %s\n' "$sha" "$work/source.tar.gz" | sha256sum -c -
  mkdir "$work/src"
  # Validate the entire archive before extracting only top-level code.
  python3 - "$work/source.tar.gz" "$work/src" "${repo##*/}-$rev" <<'PY'
import pathlib,re,sys,tarfile
archive,dest,prefix=sys.argv[1:]
seen=set();total=0;count=0
with tarfile.open(archive,'r:gz') as t:
    for m in t:
        p=pathlib.PurePosixPath(m.name)
        count+=1;total+=m.size
        if (count>20000 or total>256*1024**2 or not p.parts or p.parts[0]!=prefix or
            p.is_absolute() or '..' in p.parts or str(p) in seen or m.issparse() or not (m.isfile() or m.isdir())):
            raise SystemExit('发布包路径、类型或大小异常')
        seen.add(str(p))
        if not m.isfile() or len(p.parts)!=2 or not (p.name=='VERSION' or re.fullmatch(r'[a-z][a-z0-9_]*\.py',p.name)):
            continue
        if m.size>4*1024**2: raise SystemExit('发布代码超限')
        with t.extractfile(m) as source, (pathlib.Path(dest)/p.name).open('xb') as out:
            out.write(source.read())
PY
  src=$work/src
else
  if [[ ${1:-} == --stage-only && $# == 1 ]]; then stage_only=true; elif [[ $# != 0 ]]; then echo '未知参数'; exit 1; fi
  src=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
fi
[[ -f $src/VERSION && -f $src/manager.py && -f $src/preflight.py && -f $src/system_init.py && -f $src/firewall.py && -f $src/certificate.py && -f $src/panel_install.py && -f $src/inbound_drafts.py && -f $src/bootstrap_client.py && -f $src/subscription.py && -f $src/firewall_persist.py && -f $src/cert_reload.py && -f $src/public_entry.py && -f $src/deploy_wizard.py && -f $src/existing_inventory.py && -f $src/node_planning.py && -f $src/inbound_catalog.py && -f $src/manager_menu.py && -f $src/daily_users.py && -f $src/server_registry.py && -f $src/managed_panel.py && -f $src/node_registration.py && -f $src/cluster_users.py && -f $src/unified_profile.py && -f $src/online_subscription.py && -f $src/subscription_center.py && -f $src/worker_entry.py && -f $src/cluster_transition.py && -f $src/managed_fleet.py && -f $src/ops_monitor.py && -f $src/ops_backup.py && -f $src/ops_manager.py && -f $src/ops_update.py && -f $src/ops_restore.py && -f $src/ops_services.py && -f $src/ops_panel_maintenance.py && -f $src/release_readiness.py && -f $src/upgrade_workflow.py && -f $src/fleet_deploy_plan.py ]] || { echo '源文件缺失'; exit 1; }
version=$(cat "$src/VERSION"); [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
python3 -m py_compile "$src/manager.py" "$src/preflight.py" "$src/system_init.py" "$src/firewall.py" "$src/certificate.py" "$src/panel_install.py" "$src/inbound_drafts.py" "$src/bootstrap_client.py" "$src/subscription.py" "$src/firewall_persist.py" "$src/cert_reload.py" "$src/public_entry.py" "$src/deploy_wizard.py" "$src/existing_inventory.py" "$src/node_planning.py" "$src/inbound_catalog.py" "$src/manager_menu.py" "$src/daily_users.py" "$src/server_registry.py" "$src/managed_panel.py" "$src/node_registration.py" "$src/cluster_users.py" "$src/unified_profile.py" "$src/online_subscription.py" "$src/subscription_center.py" "$src/worker_entry.py" "$src/cluster_transition.py" "$src/managed_fleet.py" "$src/ops_monitor.py" "$src/ops_backup.py" "$src/ops_manager.py" "$src/ops_update.py" "$src/ops_restore.py" "$src/ops_services.py" "$src/ops_panel_maintenance.py" "$src/release_readiness.py" "$src/upgrade_workflow.py" "$src/fleet_deploy_plan.py"
install -d -m 0755 /opt/vps-manager /opt/vps-manager/releases
install -d -m 0700 /etc/vps-manager /var/backups/vps-manager
release="/opt/vps-manager/releases/$version"
if [[ -e $release ]]; then
  cmp -s "$src/manager.py" "$release/manager.py" && cmp -s "$src/preflight.py" "$release/preflight.py" && cmp -s "$src/system_init.py" "$release/system_init.py" && cmp -s "$src/firewall.py" "$release/firewall.py" && cmp -s "$src/certificate.py" "$release/certificate.py" && cmp -s "$src/panel_install.py" "$release/panel_install.py" && cmp -s "$src/inbound_drafts.py" "$release/inbound_drafts.py" && cmp -s "$src/bootstrap_client.py" "$release/bootstrap_client.py" && cmp -s "$src/subscription.py" "$release/subscription.py" && cmp -s "$src/firewall_persist.py" "$release/firewall_persist.py" && cmp -s "$src/cert_reload.py" "$release/cert_reload.py" && cmp -s "$src/public_entry.py" "$release/public_entry.py" && cmp -s "$src/deploy_wizard.py" "$release/deploy_wizard.py" && cmp -s "$src/existing_inventory.py" "$release/existing_inventory.py" && cmp -s "$src/node_planning.py" "$release/node_planning.py" && cmp -s "$src/inbound_catalog.py" "$release/inbound_catalog.py" && cmp -s "$src/manager_menu.py" "$release/manager_menu.py" && cmp -s "$src/daily_users.py" "$release/daily_users.py" && cmp -s "$src/server_registry.py" "$release/server_registry.py" && cmp -s "$src/managed_panel.py" "$release/managed_panel.py" && cmp -s "$src/node_registration.py" "$release/node_registration.py" && cmp -s "$src/cluster_users.py" "$release/cluster_users.py" && cmp -s "$src/unified_profile.py" "$release/unified_profile.py" && cmp -s "$src/online_subscription.py" "$release/online_subscription.py" && cmp -s "$src/subscription_center.py" "$release/subscription_center.py" && cmp -s "$src/worker_entry.py" "$release/worker_entry.py" && cmp -s "$src/cluster_transition.py" "$release/cluster_transition.py" && cmp -s "$src/managed_fleet.py" "$release/managed_fleet.py" && cmp -s "$src/ops_monitor.py" "$release/ops_monitor.py" && cmp -s "$src/ops_backup.py" "$release/ops_backup.py" && cmp -s "$src/ops_manager.py" "$release/ops_manager.py" && cmp -s "$src/ops_update.py" "$release/ops_update.py" && cmp -s "$src/ops_restore.py" "$release/ops_restore.py" && cmp -s "$src/ops_services.py" "$release/ops_services.py" && cmp -s "$src/ops_panel_maintenance.py" "$release/ops_panel_maintenance.py" && cmp -s "$src/release_readiness.py" "$release/release_readiness.py" && cmp -s "$src/upgrade_workflow.py" "$release/upgrade_workflow.py" && cmp -s "$src/fleet_deploy_plan.py" "$release/fleet_deploy_plan.py" || { echo '同版本代码不一致，请提升版本号。'; exit 1; }
else
  stage=$(mktemp -d /opt/vps-manager/releases/.stage.XXXXXX)
  chmod 0755 "$stage"
  install -m 0755 "$src/manager.py" "$stage/manager.py"
  install -m 0644 "$src/preflight.py" "$stage/preflight.py"
  install -m 0644 "$src/system_init.py" "$stage/system_init.py"
  install -m 0644 "$src/firewall.py" "$stage/firewall.py"
  install -m 0644 "$src/certificate.py" "$stage/certificate.py"
  install -m 0644 "$src/panel_install.py" "$stage/panel_install.py"
  install -m 0644 "$src/inbound_drafts.py" "$stage/inbound_drafts.py"
  install -m 0644 "$src/bootstrap_client.py" "$stage/bootstrap_client.py"
  install -m 0644 "$src/subscription.py" "$stage/subscription.py"
  install -m 0644 "$src/firewall_persist.py" "$stage/firewall_persist.py"
  install -m 0644 "$src/cert_reload.py" "$stage/cert_reload.py"
  install -m 0644 "$src/public_entry.py" "$stage/public_entry.py"
  install -m 0644 "$src/deploy_wizard.py" "$stage/deploy_wizard.py"
  install -m 0644 "$src/existing_inventory.py" "$stage/existing_inventory.py"
  install -m 0644 "$src/node_planning.py" "$stage/node_planning.py"
  install -m 0644 "$src/inbound_catalog.py" "$stage/inbound_catalog.py"
  install -m 0644 "$src/manager_menu.py" "$stage/manager_menu.py"
  install -m 0644 "$src/daily_users.py" "$stage/daily_users.py"
  install -m 0644 "$src/server_registry.py" "$stage/server_registry.py"
  install -m 0644 "$src/managed_panel.py" "$stage/managed_panel.py"
  install -m 0644 "$src/node_registration.py" "$stage/node_registration.py"
  install -m 0644 "$src/cluster_users.py" "$stage/cluster_users.py"
  install -m 0644 "$src/unified_profile.py" "$stage/unified_profile.py"
  install -m 0644 "$src/online_subscription.py" "$stage/online_subscription.py"
  install -m 0644 "$src/subscription_center.py" "$stage/subscription_center.py"
  install -m 0644 "$src/worker_entry.py" "$stage/worker_entry.py"
  install -m 0644 "$src/cluster_transition.py" "$stage/cluster_transition.py"
  install -m 0644 "$src/managed_fleet.py" "$stage/managed_fleet.py"
  install -m 0644 "$src/ops_monitor.py" "$stage/ops_monitor.py"
  install -m 0644 "$src/ops_backup.py" "$stage/ops_backup.py"
  install -m 0644 "$src/ops_manager.py" "$stage/ops_manager.py"
  install -m 0644 "$src/ops_update.py" "$stage/ops_update.py"
  install -m 0644 "$src/ops_restore.py" "$stage/ops_restore.py"
  install -m 0644 "$src/ops_services.py" "$stage/ops_services.py"
  install -m 0644 "$src/ops_panel_maintenance.py" "$stage/ops_panel_maintenance.py"
  install -m 0644 "$src/release_readiness.py" "$stage/release_readiness.py"
  install -m 0644 "$src/upgrade_workflow.py" "$stage/upgrade_workflow.py"
  install -m 0644 "$src/fleet_deploy_plan.py" "$stage/fleet_deploy_plan.py"
  install -m 0644 "$src/VERSION" "$stage/VERSION"
  mv -T "$stage" "$release"
fi
# Only hash trusted, already copied local release files; never import new code
# before the operator explicitly activates it.
python3 - "$release" "${rev:-}" "${sha:-}" <<'PY'
import hashlib,json,os,pathlib,re,sys
p=pathlib.Path(sys.argv[1])
manifest=p/'release-manifest.json'
files={}
for q in sorted(p.iterdir()):
    if q.name=='VERSION' or re.fullmatch(r'[a-z][a-z0-9_]*\.py',q.name):
        if q.is_symlink() or not q.is_file():
            raise SystemExit('安装文件类型异常')
        with q.open('rb') as f: files[q.name]=hashlib.file_digest(f,'sha256').hexdigest()
if os.path.lexists(manifest):
    if manifest.is_symlink() or json.loads(manifest.read_text()).get('files')!=files:
        raise SystemExit('安装清单不一致')
else:
    fd=os.open(manifest,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:
        json.dump({'schema':1,'commit':sys.argv[2] or None,'archive_sha256':sys.argv[3] or None,'files':files},f)
        f.write('\n');f.flush();os.fsync(f.fileno())
PY
if [[ "$stage_only" == true || ( -L /opt/vps-manager/current && $(readlink /opt/vps-manager/current) != "$release" ) ]]; then
  echo "[成功] $version 已暂存；旧 current 和服务未修改。"
  echo "核验/迁移固定路径服务后，执行：python3 $release/manager.py ops-update-switch"
  exit 0
fi
if [[ -e /usr/local/bin/vps-manager || -L /usr/local/bin/vps-manager ]]; then
  [[ $(readlink /usr/local/bin/vps-manager || :) == /opt/vps-manager/current/manager.py ]] || { echo '命令名已被其他程序使用，停止。'; exit 1; }
fi
ln -sfn "$release" /opt/vps-manager/.current.new
mv -Tf /opt/vps-manager/.current.new /opt/vps-manager/current
ln -sfn /opt/vps-manager/current/manager.py /usr/local/bin/vps-manager
echo "[成功] VPS-Manager $version 已安装。运行 vps-manager 打开菜单。"
echo '此次安装未修改 3X-UI、SSH、防火墙或 DNS。'
