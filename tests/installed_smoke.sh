#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Run unprivileged against the exact release wheel.
set -euo pipefail
PYTHON="${1:?Python executable required}"
WHEEL="${2:?Release wheel path required}"
WORK="$(mktemp -d -t lwg-wheel-test.XXXXXXXX)"
trap 'rm -rf -- "$WORK"' EXIT
unset PYTHONPATH PYTHONHOME
export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
mkdir "$WORK/wheels"
cp -- "$WHEEL" "$WORK/wheels/"
"$PYTHON" -m venv "$WORK/test"
"$WORK/test/bin/python" -m pip install --no-index --no-deps "$WORK"/wheels/*.whl
cd "$WORK"
"$WORK/test/bin/python" -m pip check
"$WORK/test/bin/lwg" --version
"$WORK/test/bin/lwg" --help
"$WORK/test/bin/lwg" --format json discover > discover.json
"$WORK/test/bin/lwg" --format json health > health.json
for stage in pre-upgrade post-upgrade pre-reboot; do
    for format in text json quiet; do
        rc=0
        case "$format" in
            text) "$WORK/test/bin/lwg" --verbose "$stage" > "$stage.txt" || rc=$? ;;
            json) "$WORK/test/bin/lwg" --format json "$stage" > "$stage.json" || rc=$? ;;
            quiet) "$WORK/test/bin/lwg" --quiet --format json "$stage" > quiet.out 2> quiet.err || rc=$? ;;
        esac
        [[ "$rc" == 0 || ( "$stage" == pre-upgrade && "$rc" == 1 ) ]]
        if [[ "$format" == json ]]; then
            printf '%s\n' "$rc" > "$stage.rc"
        fi
    done
    [[ ! -s quiet.out && ! -s quiet.err ]]
done
"$WORK/test/bin/lwg" --ignore-power-check --format json pre-upgrade > override.json
printf 'schema_version=1\n[policy]\ndefault="off"\n' > off.toml
"$WORK/test/bin/lwg" --config off.toml --format json health > off.json
"$WORK/test/bin/lwg" --config off.toml --format json graphics > graphics-off.json
"$WORK/test/bin/lwg" --config off.toml --quiet snapshot before.json
"$WORK/test/bin/lwg" --config off.toml --quiet snapshot after.json
"$WORK/test/bin/lwg" --format json compare before.json after.json > comparison.json
printf 'schema_version=99\n' > invalid.toml
rc=0
"$WORK/test/bin/lwg" --quiet --config invalid.toml pre-reboot > invalid.out 2> invalid.err || rc=$?
[[ "$rc" == 2 && ! -s invalid.out && -s invalid.err ]]
printf 'schema_version=1\n[runner]\nmax_output_bytes=1\n[policy.checks]\n"system.kernel_consistency"="enforce"\n' > blocking.toml
rc=0
"$WORK/test/bin/lwg" --quiet --config blocking.toml pre-reboot > blocking.out 2> blocking.err || rc=$?
[[ "$rc" == 1 && ! -s blocking.out && ! -s blocking.err ]]
"$WORK/test/bin/python" - <<'PY'
import json
import os
import stat
from pathlib import Path
from importlib.metadata import metadata
from zipfile import ZipFile
import lwg
from lwg.checks import boot, kernel_transition as kernel_transition_check
from lwg.core import graphics, kernel, kernel_transition, snapshot, transaction
assert 'PYTHONPATH' not in os.environ
assert Path(lwg.__file__).resolve().is_relative_to(Path.cwd() / 'test')
with ZipFile(next(Path('wheels').glob('*.whl'))) as wheel:
    for module, entry in ((boot, 'lwg/checks/boot.py'), (kernel, 'lwg/core/kernel.py'),
                          (graphics, 'lwg/core/graphics.py'),
                          (kernel_transition, 'lwg/core/kernel_transition.py'),
                          (kernel_transition_check, 'lwg/checks/kernel_transition.py'),
                          (snapshot, 'lwg/core/snapshot.py'),
                          (transaction, 'lwg/core/transaction.py')):
        assert entry in wheel.namelist()
        assert Path(module.__file__).resolve().is_relative_to(Path.cwd() / 'test')
fixture = Path('graphics-fixture')
for source in ('sys/bus/pci/devices', 'sys/class/drm'):
    (fixture / source).mkdir(parents=True)
graphics_inventory = graphics.discover_graphics(fixture)
assert graphics_inventory.devices == ()
assert graphics_inventory.pci_complete and graphics_inventory.drm_complete
assert metadata('linux-workstation-guard')['Version'] == lwg.__version__ == '0.1.0b1'
assert not metadata('linux-workstation-guard').get_all('Requires-Dist')
discovery, health, off = (json.loads(Path(p).read_text()) for p in ('discover.json', 'health.json', 'off.json'))
assert discovery['schema_version'] == health['schema_version'] == off['schema_version'] == 1
assert discovery['kind'] == 'discovery' and health['kind'] == off['kind'] == 'health'
assert 'power' in discovery['inventory']
assert len(health['evaluations']) == sum(health['counts'].values()) == 7
assert health['blocking'] is False
readiness_ids = {'package.integrity', 'storage.capacity', 'services.failed', 'power.readiness'}
assert readiness_ids <= {e['result']['check_id'] for e in health['evaluations']}
assert off['counts']['SKIP'] == 7 and not off['has_evaluated_checks'] and not off['blocking']
assert all(e['mode'] == 'off' and e['decision'] == 'ignore' for e in off['evaluations'])
graphics_off = json.loads(Path('graphics-off.json').read_text())
assert set(graphics_off) == set(health) and graphics_off['schema_version'] == 1
assert graphics_off['counts']['SKIP'] == 4 and not graphics_off['blocking']
comparison = json.loads(Path('comparison.json').read_text())
assert comparison['kind'] == 'maintenance_comparison' and comparison['schema_version'] == 1
assert all(domain['state'] == 'uncomparable' for domain in comparison['domains'].values())
for name in ('before.json', 'after.json'):
    path = Path(name)
    doc = snapshot.load_snapshot(path)
    assert doc['schema_version'] == snapshot.SNAPSHOT_VERSION == 2
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert all(domain == {'coverage': 'disabled', 'records': {}} for domain in doc['domains'].values())
for name in ('pre-upgrade', 'post-upgrade', 'pre-reboot'):
    stage = json.loads(Path(f'{name}.json').read_text())
    assert stage['schema_version'] == 1 and stage['stage'] == name
    assert len(stage['evaluations']) == 21
    power = next(row for row in stage['evaluations'] if row['result']['check_id'] == 'power.readiness')
    pre_upgrade = name == 'pre-upgrade'
    assert power['mode'] == ('enforce' if pre_upgrade else 'warn')
    assert stage['blocking'] == (pre_upgrade and power['result']['status'] in ('UNKNOWN', 'FAIL'))
    assert int(Path(f'{name}.rc').read_text()) == int(stage['blocking'])
    transition = next(row for row in stage['evaluations']
                      if row['result']['check_id'] == 'boot.kernel_transition_readiness')
    bootloader = next(row for row in stage['evaluations']
                      if row['result']['check_id'] == 'boot.bootloader_selection')
    fallback_menu = next(row for row in stage['evaluations']
                         if row['result']['check_id'] == 'boot.fallback_menu_evidence')
    assert transition['mode'] == bootloader['mode'] == fallback_menu['mode'] == 'warn'
    assert readiness_ids <= {e['result']['check_id'] for e in stage['evaluations']}
    assert sum(row['result']['check_id'].startswith('graphics.') for row in stage['evaluations']) == 4
    assert 'bootability unverified' in stage['scope']
    inventory = stage['kernel_inventory']
    assert inventory is None or inventory['bootloader_selected_release'] is None
    text = Path(f'{name}.txt').read_text()
    assert f'Stage: {name}' in text and 'bootability unverified' in text
    print(f'{name}: installed text, JSON and quiet checks passed')
override = json.loads(Path('override.json').read_text())
power = next(row for row in override['evaluations'] if row['result']['check_id'] == 'power.readiness')
assert not override['blocking']
assert override['administrative_overrides']['ignore_power_check']['blocking_suppressed'] == (
    power['result']['status'] in ('UNKNOWN', 'FAIL'))
print('Installed wheel smoke tests passed.')
PY
