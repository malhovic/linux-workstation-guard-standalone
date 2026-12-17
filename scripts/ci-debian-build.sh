#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# CI entry point inside a disposable Debian container.
set -euo pipefail
test -f /.dockerenv
test "$(id -u)" -eq 0
export DEBIAN_FRONTEND=noninteractive
export LC_ALL=C.UTF-8
apt-get update
apt-get install -y --no-install-recommends dpkg-dev lintian
work="$(mktemp -d)"
chmod 755 "$work"
mkdir "$work/source"
cp -a /source/. "$work/source/"
cd "$work/source"
apt-get build-dep -y --no-install-recommends ./
chown -R nobody:nogroup "$work"
export HOME="$work" SOURCE_DATE_EPOCH
runuser -u nobody -- dpkg-buildpackage -b -us -uc
package="$work/linux-workstation-guard_0.1.0~beta1-1_all.deb"
test -f "$package"

# Retain lintian diagnostics and fail on errors.
lintian_status=0
runuser -u nobody -- lintian --fail-on error --display-info --pedantic "$package" \
    > /output/lintian.txt 2>&1 || lintian_status=$?
cat /output/lintian.txt
test "$lintian_status" -eq 0

# Build again from the same source and environment to check binary repeatability.
rebuild="$work/repeat/source"
mkdir -p "$rebuild"
chown nobody:nogroup "$work/repeat"
cp -a /source/. "$rebuild/"
chown -R nobody:nogroup "$rebuild"
(cd "$rebuild" && runuser -u nobody -- dpkg-buildpackage -b -us -uc)
cmp "$package" "$work/repeat/linux-workstation-guard_0.1.0~beta1-1_all.deb"

# GitHub normalizes tildes in asset filenames. Keep the package metadata unchanged.
cp -- "$package" /output/linux-workstation-guard_0.1.0.beta1-1_all.deb
cp -- "$work/"*.buildinfo /output/
dpkg-deb -I "$package" > /output/package-control.txt
dpkg-deb -c "$package" > /output/package-files.txt
{
    cat /etc/os-release
    dpkg --print-architecture
    python3 --version
    lintian --version
    printf 'SOURCE_DATE_EPOCH=%s\n' "$SOURCE_DATE_EPOCH"
    dpkg-query -W -f='${Package}=${Version}\n' \
        dpkg-dev debhelper dh-python pybuild-plugin-pyproject python3-build python3-installer python3-setuptools
    printf 'Repeated binary builds matched byte for byte.\n'
} | tee /output/builder.txt
