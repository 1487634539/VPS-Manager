#!/usr/bin/env bash
# Actual systemd, hosted disposable Ubuntu runner. Only OS guard and metrics
# are substituted in this isolated test copy, no real VPS or 3X-UI process.
set -euo pipefail
umask 077
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $EUID == 0 ]] || exit 2
[[ $(ps -p 1 -o comm=) == systemd ]] || exit 2
[[ ! -e /opt/vps-manager && ! -e /etc/vps-manager && ! -e /etc/x-ui && ! -e /usr/local/bin/vps-manager ]] || exit 2
for name in vps-manager-ops.service vps-manager-ops.timer vps-manager-cert-reload.service vps-manager-cert-reload.timer; do
  [[ $(systemctl show -p LoadState --value "$name") == not-found ]] || exit 2
done
cleanup(){
  systemctl disable --now vps-manager-ops.timer >/dev/null 2>&1 || :
  systemctl stop vps-manager-ops.service >/dev/null 2>&1 || :
  rm -f /etc/systemd/system/vps-manager-ops.{timer,service} /etc/systemd/system/vps-manager-cert-reload.{timer,service}
  systemctl daemon-reload
}
trap cleanup EXIT
bash install.sh
# Substitute guard + metrics in the installed disposable fixture only.
python3 - <<'PY'
from pathlib import Path
p=Path('/opt/vps-manager/releases/0.9.0/ops_manager.py')
s=p.read_text()
marker="if __name__=='__main__':"
assert s.count(marker)==1
fixture="""
# Disposable CI fixture: systemd is real, Ubuntu is not a supported VPS.
def _fixture_root():
    require(os.geteuid()==0,'fixture root required')
cert.root_required=_fixture_root
def _fixture_collect(_):
    return {'schema':1,'time':monitor.utc(),'local':{},'services':{},'panels':[],'warnings':[]}
monitor.collect=_fixture_collect
"""
p.write_text(s.replace(marker,fixture+'\n'+marker))
PY
mkdir -m 0700 /etc/x-ui
python3 - <<'PY'
import sqlite3,contextlib
with contextlib.closing(sqlite3.connect('/etc/x-ui/x-ui.db')) as db:
    db.executescript("CREATE TABLE clients(id INTEGER);CREATE TABLE inbounds(id INTEGER);CREATE TABLE settings(key TEXT,value TEXT);INSERT INTO settings VALUES ('panelGuid','systemd-fixture');")
    db.commit()
PY
# The real timer configuration CLI creates and verifies actual loaded units.
printf '0\n7\n\n\n\n\nYES\n' | vps-manager ops-schedule
[[ $(systemctl is-enabled vps-manager-ops.timer) == enabled ]]
[[ $(systemctl is-active vps-manager-ops.timer) == active ]]
# Start the exact service unit twice instead of waiting for the hour.
systemctl start vps-manager-ops.service
systemctl start vps-manager-ops.service
python3 -B - <<'PY'
import sys
sys.path.insert(0,'/opt/vps-manager/releases/0.9.0')
import ops_manager as o,ops_backup as b
assert len(b.list_bundles())==1
assert len(o.reports())>=2
assert o.load()['last_backup_day']
assert b.verify(b.list_bundles()[0])['scope']=='local-db+local-config'
PY
printf 'YES\n' | vps-manager ops-disable
[[ $(systemctl is-enabled vps-manager-ops.timer) == disabled ]]
[[ $(systemctl is-active vps-manager-ops.timer) == inactive ]]
systemctl start vps-manager-ops.service
python3 -B - <<'PY'
import sys
sys.path.insert(0,'/opt/vps-manager/releases/0.9.0')
import ops_manager as o,ops_backup as b
assert not o.load()['enabled']
assert len(b.list_bundles())==1
PY
echo 'LIVE OPS SYSTEMD real unit install, enable/start, two service runs, backup deduplication and disable passed'

# Exercise the real fixed-unit replacement coordinator on a disabled timer.
# Business readiness/signatures are mocked, while systemctl, unit bytes,
# backup, state journal and inactive/disabled readback are real.
python3 -B - <<'PY'
import sys,pathlib
from unittest.mock import patch
sys.path.insert(0,'/opt/vps-manager/releases/0.9.0')
import ops_services as s,cert_reload as r,bootstrap_client as b
old='/opt/vps-manager/releases/0.8.0/cert_reload.py'
new=str(r.SCRIPT)
old_units=r.unit_contents(old);new_units=r.unit_contents(new)
for name,content in old_units.items():
    p=s.center.UNITS/name
    p.write_text(content);p.chmod(0o644)
s.cert.ok(['systemctl','daemon-reload'])
for name,content in old_units.items():
    s.managed.unit_exact(s.center.UNITS/name,content)
state={'phase':'disabled','pending':None,'script':old,'plan':{},'loaded':{}}
b.save_to(r.STATE,state,initial=True)
item={'kind':'reload','state_path':str(r.STATE),'old':state,'new':dict(state,script=new),
      'trigger':r.NAME+'.timer','on':False,'extra':[r.NAME+'.service']}
review={'schema':1,'old_version':'0.8.0','items':[item],'old_units':old_units,'new_units':new_units,
        'local_signature':'fixture','center_hash':None}
with patch.object(s,'plan',return_value=review),patch.object(s,'local_signature',return_value='fixture'):
    s.execute(review)
assert b.private_json(s.STATE)['phase']=='verified'
assert b.private_json(r.STATE)==item['new']
for name,content in new_units.items():
    s.managed.unit_exact(s.center.UNITS/name,content)
assert s.active(r.NAME+'.timer')=='inactive'
assert s.enabled(r.NAME+'.timer')=='disabled'
print('LIVE OPS SYSTEMD fixed-unit migration coordinator, database backup and disabled preservation passed')
PY
