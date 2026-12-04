#!/usr/bin/env bash
# ONLY disposable Debian container, never a real VPS.
set -euo pipefail
umask 077
[[ -f /.dockerenv && ${VPS_OPS_LAB:-} == 1 && $EUID == 0 ]] || exit 2
[[ ! -e /opt/vps-manager && ! -e /etc/vps-manager && ! -e /usr/local/bin/vps-manager ]] || exit 2
mkdir -p /tmp/old /tmp/new
cp -a /fixture/old/. /tmp/old/
cp -a /fixture/new/. /tmp/new/
bash /tmp/old/install.sh
[[ $(vps-manager version) == 0.9.0 ]]
bash /tmp/new/install.sh
[[ $(vps-manager version) == 0.9.0 ]]
[[ $(readlink /opt/vps-manager/current) == /opt/vps-manager/releases/0.9.0 ]]
[[ -f /opt/vps-manager/releases/1.0.0/release-manifest.json ]]
# Explicit activation performs real imports, state journal, and link switch.
printf '1.0.0\nYES\n' | python3 /opt/vps-manager/releases/1.0.0/manager.py ops-update-switch
[[ $(vps-manager version) == 1.0.0 ]]
printf 'YES\n' | vps-manager ops-update-rollback
[[ $(vps-manager version) == 0.9.0 ]]
printf '1.0.0\nYES\n' | python3 /opt/vps-manager/releases/1.0.0/manager.py ops-update-switch
[[ $(vps-manager version) == 1.0.0 ]]
echo 'fixture' >/etc/vps-manager/changed-after-update
if printf 'YES\n' | vps-manager ops-update-rollback; then
    echo 'rollback accepted changed configuration'; exit 1
fi
[[ $(vps-manager version) == 1.0.0 ]]
# An unchanged reinstallation is idempotent, but a different file in the
# same version must not overwrite the release.
bash /tmp/new/install.sh
echo '# fixture changed' >>/tmp/new/manager.py
if bash /tmp/new/install.sh; then
    echo 'same-version overwrite accepted'; exit 1
fi
[[ $(vps-manager version) == 1.0.0 ]]
# Restore reviewed source and test actual fail-closed installation paths.
cp /fixture/new/manager.py /tmp/new/manager.py
release=/opt/vps-manager/releases/1.0.0
reject_install(){
    if bash /tmp/new/install.sh; then
        echo 'unsafe installation accepted'; exit 1
    fi
}
# Unknown extra Python module, altered manifest and symlinked code must
# never be incorporated into an immutable release.
printf '# injected fixture\n' >"$release/unexpected.py"
reject_install
rm "$release/unexpected.py"
cp "$release/release-manifest.json" /tmp/manifest.saved
printf '{}\n' >"$release/release-manifest.json"
reject_install
cp /tmp/manifest.saved "$release/release-manifest.json"
mv "$release/preflight.py" "$release/preflight.saved"
ln -s "$release/preflight.saved" "$release/preflight.py"
reject_install
rm "$release/preflight.py"
mv "$release/preflight.saved" "$release/preflight.py"
chmod 0777 "$release"
reject_install
chmod 0700 "$release"
# Active releases must not be silently chmod'ed, even when exact bytes match.
reject_install
[[ $(stat -c %a "$release") == 700 ]]
chmod 0755 "$release"
# Check actual unprivileged traversal/read access while the manifest remains private.
runuser -u nobody -- test -r "$release/subscription_center.py"
if runuser -u nobody -- test -r "$release/release-manifest.json"; then
    echo 'manifest readable by unprivileged user'; exit 1
fi
# Dangling/regular current and conflicting command path must not be replaced.
rm /opt/vps-manager/current
printf 'keep-me\n' >/opt/vps-manager/current
reject_install
[[ $(cat /opt/vps-manager/current) == keep-me ]]
rm /opt/vps-manager/current
ln -s "$release" /opt/vps-manager/current
rm /usr/local/bin/vps-manager
printf 'keep-command\n' >/usr/local/bin/vps-manager
reject_install
[[ $(cat /usr/local/bin/vps-manager) == keep-command ]]
rm /usr/local/bin/vps-manager
ln -s /opt/vps-manager/current/manager.py /usr/local/bin/vps-manager
# Hold the same lock as the update coordinator in a separate process.
python3 -B - <<'PY'
import fcntl, subprocess
with open('/etc/vps-manager/ops/lock','rb') as f:
    fcntl.flock(f,fcntl.LOCK_EX)
    assert subprocess.run(['bash','/tmp/new/install.sh'],timeout=30).returncode != 0
PY
bash /tmp/new/install.sh
[[ $(vps-manager version) == 1.0.0 ]]
echo 'LIVE OPS INSTALL immutable files, conflicting links, unsafe permissions and concurrent operation refusal passed'
# Real Debian systemd unit parser (not a running systemd PID 1).
python3 -B - <<'PY'
import sys,pathlib
sys.path.insert(0,'/opt/vps-manager/releases/1.0.0')
import ops_manager as o
for name,text in o.units(o.SCRIPT).items():
    p=pathlib.Path('/etc/systemd/system')/name
    p.write_text(text);p.chmod(0o644)
PY
systemd-analyze verify /etc/systemd/system/vps-manager-ops.service /etc/systemd/system/vps-manager-ops.timer
echo 'LIVE OPS INSTALL Debian CLI activation, rollback, drift refusal, idempotence and systemd unit syntax passed'
# Full scheduled flow with real local SQLite and filesystem; only systemd
# load-state and resource probe are mocked because container has no PID 1.
python3 -B - <<'PY'
import contextlib, pathlib, sqlite3, sys, time
from unittest.mock import patch
sys.path.insert(0,'/opt/vps-manager/releases/1.0.0')
import ops_manager as o
import ops_backup as b
import ops_monitor as m
import bootstrap_client as boot
import certificate as cert
cert.private_dir(o.ROOT)
p=b.DB
p.parent.mkdir(mode=0o700)
with contextlib.closing(sqlite3.connect(p)) as db:
    db.executescript("CREATE TABLE clients(id INTEGER);CREATE TABLE inbounds(id INTEGER);CREATE TABLE settings(key TEXT,value TEXT);INSERT INTO settings VALUES ('panelGuid','fixture');")
    db.commit()
p.chmod(0o600)
d=o.policy(dict(o.load(),enabled=True,backup_hour=0))
boot.save_to(o.STATE,d,initial=True)
report={'schema':1,'time':m.utc(),'local':{},'services':{},'panels':[],'warnings':[]}
with patch.object(o,'check_units'),patch.object(m,'collect',return_value=report):
    assert o.scheduled()
    assert len(b.list_bundles())==1
    assert o.load()['last_backup_day']==time.strftime('%Y-%m-%d')
    assert o.scheduled()
    assert len(b.list_bundles())==1
    assert len(o.reports())==2
    boot.save_to(o.STATE,dict(o.load(),enabled=False))
    assert o.scheduled()
    assert len(o.reports())==2
assert b.verify(b.list_bundles()[0])['scope']=='local-db+local-config'
print('LIVE OPS INSTALL real local scheduled backup, report history, no duplicate and disable passed')
PY
