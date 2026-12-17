#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Build an sdist from a committed standalone checkout and a wheel from that sdist.
set -euo pipefail
python="${1:?Python executable required}"
destination="${2:?Output directory required}"
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
revision="$(git -C "$repo" rev-parse HEAD)"
if [[ -n "$(git -C "$repo" status --porcelain)" ]]; then
    printf 'Build requires a clean committed source tree.\n' >&2
    exit 2
fi
work="$(mktemp -d -t lwg-build.XXXXXXXX)"
trap 'rm -rf -- "$work"' EXIT
unset PYTHONPATH PYTHONHOME
export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$repo" show -s --format=%ct "$revision")}"
mkdir "$work/source" "$work/sdist" "$work/wheel"
git -C "$repo" archive "$revision" | tar -x -C "$work/source"
"$python" -m venv "$work/build"
backend_python="$work/build/bin/python"
"$backend_python" -m pip install --no-deps --require-hashes -r "$work/source/requirements-build.txt"
(cd "$work/source" && "$backend_python" -c 'import sys; from setuptools.build_meta import build_sdist; build_sdist(sys.argv[1])' "$work/sdist")
"$backend_python" -m pip wheel --no-index --no-deps --no-build-isolation \
    --wheel-dir "$work/wheel" "$work"/sdist/*.tar.gz
mkdir -p "$destination"
cp -- "$work"/sdist/*.tar.gz "$work"/wheel/*.whl "$destination/"
