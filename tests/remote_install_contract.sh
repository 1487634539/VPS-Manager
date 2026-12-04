#!/usr/bin/env bash
# Real pinned public GitHub downloads; ONLY disposable Debian container.
set -euo pipefail
umask 077
[[ -f /.dockerenv && ${VPS_OPS_LAB:-} == 1 && $EUID == 0 ]] || exit 2
[[ ! -e /opt/vps-manager && ! -e /etc/vps-manager && ! -e /usr/local/bin/vps-manager ]] || exit 2
repo=1487634539/VPS-Manager
rev=$(cat /fixture/bundle/COMMIT)
sha=$(cut -d ' ' -f1 /fixture/bundle/SHA256SUMS | head -n1)
[[ $rev =~ ^[a-f0-9]{40}$ && $sha =~ ^[a-f0-9]{64}$ ]] || exit 2
(cd /fixture/bundle && sha256sum -c SHA256SUMS)
installer=/fixture/bundle/install.sh
remote(){ bash "$installer" --remote "$repo" "$rev" "$sha" "$@"; }
reject(){
    if "$@"; then echo 'unsafe remote installation accepted'; exit 1; fi
}
case "${1:-}" in
    fresh)
        # Incorrect archive checksum must not even create installation state.
        reject bash "$installer" --remote "$repo" "$rev" "$(printf '%064d' 0)" --stage-only
        [[ ! -e /opt/vps-manager && ! -e /etc/vps-manager ]]
        remote --stage-only
        [[ ! -e /opt/vps-manager/current && ! -e /usr/local/bin/vps-manager ]]
        [[ $(stat -c %a /opt/vps-manager/releases/1.0.0) == 755 ]]
        remote
        [[ $(vps-manager version) == 1.0.0 ]]
        remote
        echo 'LIVE REMOTE fresh, checksum refusal, stage-only, activation and exact-source reinstall passed'
        ;;
    upgrade)
        cp -a /fixture/old /tmp/old
        bash /tmp/old/install.sh
        [[ $(vps-manager version) == 0.9.0 ]]
        # Use the actual old staging implementation with the verified archive,
        # not a synthetic manifest or a modified upstream release.
        python3 -I -B - "$rev" "$sha" <<'PY'
import os,pathlib,sys
sys.path.insert(0,'/opt/vps-manager/releases/0.9.0')
import ops_update as u
os.umask(0o077)
u.stage_archive(pathlib.Path('/fixture/bundle/source.tar.gz'),sys.argv[1],sys.argv[2],
                required=u.release_files(u.current_release()))
PY
        release=/opt/vps-manager/releases/1.0.0
        manifest="$release/release-manifest.json"
        [[ $(stat -c %a "$release") == 700 ]]
        [[ $(vps-manager version) == 0.9.0 ]]
        cp "$manifest" /tmp/manifest.original
        # A different recorded source, even with exact code, cannot be repaired.
        python3 - "$manifest" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);m=json.loads(p.read_text())
m['commit']='0'*40;p.write_text(json.dumps(m))
PY
        reject remote --stage-only
        [[ $(stat -c %a "$release") == 700 ]]
        cp /tmp/manifest.original "$manifest"
        # Same-source repair must also refuse modified content.
        cp "$release/preflight.py" /tmp/preflight.original
        printf '\n# fixture drift\n' >>"$release/preflight.py"
        reject remote --stage-only
        [[ $(stat -c %a "$release") == 700 ]]
        cp /tmp/preflight.original "$release/preflight.py"
        remote --stage-only
        [[ $(stat -c %a "$release") == 755 ]]
        [[ $(stat -c %a "$manifest") == 600 ]]
        cmp "$manifest" /tmp/manifest.original
        [[ $(vps-manager version) == 0.9.0 ]]
        runuser -u nobody -- test -r "$release/online_subscription.py"
        printf 'YES\n' | python3 "$release/manager.py" upgrade-next
        [[ $(vps-manager version) == 1.0.0 ]]
        # An activated directory must never be silently repaired.
        chmod 0700 "$release"
        reject remote --stage-only
        [[ $(stat -c %a "$release") == 700 ]]
        chmod 0755 "$release"
        [[ $(vps-manager version) == 1.0.0 ]]
        echo 'LIVE REMOTE actual old staging, provenance/content refusal, safe permission repair, adjacent activation and active-directory refusal passed'
        ;;
    *) exit 2 ;;
esac
