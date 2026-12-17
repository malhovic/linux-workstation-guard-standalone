#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Install and remove the native package only in a disposable test container.
set -eEuo pipefail
trap 'printf "Debian smoke test failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
test -f /.dockerenv
test "$(id -u)" -eq 0
export DEBIAN_FRONTEND=noninteractive
export LC_ALL=C.UTF-8
cd /packages
package="./linux-workstation-guard_0.1.0.beta1-1_all.deb"
name=linux-workstation-guard
example="/usr/share/doc/$name/examples/lwg.example.toml"
admin="/etc/$name/lwg.toml"

cat /etc/os-release
dpkg --print-architecture
test "$(dpkg-deb -f "$package" Package)" = "$name"
test "$(dpkg-deb -f "$package" Version)" = '0.1.0~beta1-1'
test "$(dpkg-deb -f "$package" Architecture)" = all
case "$(dpkg-deb -f "$package" Depends)" in
    *'python3 (>= 3.11)'*) ;;
    *) printf 'Minimum Python dependency missing.\n' >&2; exit 1 ;;
esac
if dpkg-deb --fsys-tarfile "$package" | tar -tf - | grep -E './(etc/|boot/|usr/local/|usr/lib/systemd/|usr/share/dbus-1/|usr/lib/apt/)'; then
    printf 'Unexpected integration or system path in the package.\n' >&2
    exit 1
fi
test ! -e /usr/bin/lwg
install -d "/etc/$name"
printf 'schema_version = 1\n[policy]\ndefault = "off"\n' > "$admin"
original="$(sha256sum "$admin")"
work="$(mktemp -d)"
chmod 755 "$work"
install -d -o nobody -g nogroup "$work/user"
snapshot() {
    for dir in /etc/apt/apt.conf.d /etc/systemd/system /usr/lib/systemd/system \
               /etc/default /etc/sysctl.d /etc/modprobe.d /etc/kernel /boot; do
        if [[ -d "$dir" ]]; then
            find "$dir" \( -type f -o -type l \) -printf '%y %p %l\n'
            find "$dir" -type f -exec sha256sum {} +
        fi
    done | sort
}
snapshot > "$work/before"

# Minimal container images can exclude documentation via dpkg path filters.
# Include this package's examples for the lifecycle test without editing dpkg configuration.
apt_install() {
    apt-get -o "Dpkg::Options::=--path-include=/usr/share/doc/$name" \
        -o "Dpkg::Options::=--path-include=/usr/share/doc/$name/*" \
        install -y --no-install-recommends "$@"
}

apt-get update
apt-get -s install --no-install-recommends "$package"
apt_install "$package"
test "$(dpkg-query -W -f='${Version}' "$name")" = '0.1.0~beta1-1'
python3 --version
run() {
    runuser -u nobody -- env -i HOME="$work/user" PATH=/usr/bin:/bin \
        LC_ALL=C.UTF-8 /usr/bin/lwg "$@"
}
version="$(run --version)"
printf 'Installed CLI: %s\n' "$version"
test "$version" = 'LWG 0.1.0b1'
test -f "$example" || test -f "$example.gz"
python3 - <<'PY'
from pathlib import Path
import lwg

assert lwg.__version__ == "0.1.0b1"
assert Path(lwg.__file__).is_relative_to("/usr/lib/python3/dist-packages/lwg")
PY
run --format json discover > "$work/discover.json"
run --format json health > "$work/health.json"
rc=0
run --format json pre-upgrade > "$work/pre.json" || rc=$?
run --format json --ignore-power-check pre-upgrade > "$work/override.json"
run --format json --config "$admin" health > "$work/config.json"
python3 - "$work" "$rc" <<'PY'
import json
from pathlib import Path
import sys

reports = Path(sys.argv[1])
def load(name):
    return json.loads((reports / f"{name}.json").read_text())

assert "power" in load("discover")["inventory"]
assert load("health")["has_evaluated_checks"]
pre, override = load("pre"), load("override")
assert int(sys.argv[2]) == int(pre["blocking"])
assert any(row["result"]["check_id"] == "power.readiness" for row in pre["evaluations"])
assert "ignore_power_check" in override["administrative_overrides"]
assert not load("config")["has_evaluated_checks"]
PY

apt_install --reinstall "$package"
test "$(run --version)" = 'LWG 0.1.0b1'
test "$(sha256sum "$admin")" = "$original"
apt-get remove -y "$name"
test ! -e /usr/bin/lwg
test ! -d /usr/lib/python3/dist-packages/lwg
test "$(sha256sum "$admin")" = "$original"

# Some builds leave no registered conffiles. Reinstall so purge is exercised
# from a consistently installed state across dpkg releases.
apt_install "$package"
apt-get purge -y "$name"
test ! -e /usr/bin/lwg
test ! -d /usr/lib/python3/dist-packages/lwg
test "$(sha256sum "$admin")" = "$original"
test -z "$(dpkg --audit)"
snapshot > "$work/after"
diff -u "$work/before" "$work/after"
printf 'APT installation, non-root assessment, reinstall, removal, purge and configuration preservation passed.\n'
