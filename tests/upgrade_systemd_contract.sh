#!/usr/bin/env bash
# Actual systemd upgrade in disposable hosted Ubuntu only, no real VPS.
set -euo pipefail
umask 077
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $EUID == 0 ]] || exit 2
[[ $(ps -p 1 -o comm=) == systemd ]] || exit 2
[[ ! -e /opt/vps-manager && ! -e /etc/vps-manager && ! -e /etc/x-ui && ! -e /usr/local/bin/vps-manager ]] || exit 2
for name in vps-manager-ops.service vps-manager-ops.timer; do
    [[ $(systemctl show -p LoadState --value "$name") == not-found ]] || exit 2
done
work=$(mktemp -d)
cleanup(){
    systemctl disable --now vps-manager-ops.timer >/dev/null 2>&1 || :
    systemctl stop vps-manager-ops.service >/dev/null 2>&1 || :
    rm -f /etc/systemd/system/vps-manager-ops.{timer,service}
    systemctl daemon-reload
    rm -rf -- "$work"
}
trap cleanup EXIT
mkdir "$work/old" "$work/new"
git -c safe.directory="$PWD" archive 3efd5cacf89c692b643fa43da197d655d209d881 | tar -x -C "$work/old"
git -c safe.directory="$PWD" archive HEAD | tar -x -C "$work/new"
# Patch only disposable source copies before installation so manifest and
# real CLI import/readback remain valid. Real systemd, DB, locks and files.
python3 - "$work" <<'PY'
from pathlib import Path
import sys
for release in ('old','new'):
    root=Path(sys.argv[1])/release
    p=root/'certificate.py'
    text=p.read_text()
    a=text.index('def root_required():')
    b=text.index('\ndef private_dir(',a)
    p.write_text(text[:a]+"def root_required():\n    if os.geteuid()!=0: raise CertError('fixture root required')\n\n"+text[b:])
    p=root/'ops_manager.py'
    text=p.read_text()
    marker="if __name__=='__main__':"
    fixture="def _fixture_collect(_):\n    return {'schema':1,'time':monitor.utc(),'local':{},'services':{},'panels':[],'warnings':[]}\nmonitor.collect=_fixture_collect\n"
    assert text.count(marker)==1
    p.write_text(text.replace(marker,fixture+'\n'+marker))
PY
bash "$work/old/install.sh"
[[ $(vps-manager version) == 0.9.0 ]]
mkdir -m 0700 /etc/x-ui
python3 - <<'PY'
import sqlite3,contextlib
with contextlib.closing(sqlite3.connect('/etc/x-ui/x-ui.db')) as db:
    db.executescript("CREATE TABLE clients(id INTEGER);CREATE TABLE inbounds(id INTEGER);CREATE TABLE settings(key TEXT,value TEXT);INSERT INTO settings VALUES ('panelGuid','upgrade-systemd-fixture');")
    db.commit()
PY
printf '0\n5\n88\n87\n86\n14\nYES\n' | vps-manager ops-schedule
systemctl start vps-manager-ops.service
python3 -B - "$work" <<'PY'
import sys,pathlib,json
sys.path.insert(0,'/opt/vps-manager/releases/0.9.0')
import ops_manager as o,ops_backup as b
assert len(b.list_bundles())==1
s=o.load();assert s['enabled'] and s['keep']==5 and s['last_backup_day']
(pathlib.Path(sys.argv[1])/'before.json').write_text(json.dumps(s))
PY
bash "$work/new/install.sh"
[[ $(vps-manager version) == 0.9.0 ]]
# First confirm timer migration, then CLI activation. No second menu entry.
printf 'YES\nYES\n' | python3 /opt/vps-manager/releases/1.0.0/manager.py upgrade-next
[[ $(vps-manager version) == 1.0.0 ]]
[[ $(systemctl is-active vps-manager-ops.timer) == active ]]
[[ $(systemctl is-enabled vps-manager-ops.timer) == enabled ]]
systemctl start vps-manager-ops.service
python3 -B - "$work" <<'PY'
import sys,pathlib,json
sys.path.insert(0,'/opt/vps-manager/releases/1.0.0')
import ops_manager as o,ops_backup as b,upgrade_workflow as u,bootstrap_client as boot
old=json.loads((pathlib.Path(sys.argv[1])/'before.json').read_text())
now=o.load()
assert now==dict(old,script=str(o.SCRIPT))
assert len(b.list_bundles())==1
assert len(o.reports())>=2
assert boot.private_json(u.STATE)['phase']=='verified'
assert u.inspect()['action']=='ready'
PY
# CLI-only rollback cannot cross migrated service version.
if printf 'YES\n' | vps-manager ops-update-rollback; then
    echo 'rollback across migrated fixed service accepted'; exit 1
fi
[[ $(vps-manager version) == 1.0.0 ]]
printf 'YES\n' | vps-manager ops-disable
[[ $(systemctl is-active vps-manager-ops.timer) == inactive ]]
echo 'LIVE RELEASE real 0.9.0 to 1.0.0 timer migration, preserved backup/history/policy, one-entry activation and unsafe rollback refusal passed'
