# SPDX-License-Identifier: MPL-2.0
"""Bounded, static observation of a conventional Ubuntu GRUB configuration."""
from collections.abc import Callable
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shlex
import stat

from .runner import CommandOutcome, CommandResult


MAX_CONFIG_BYTES = 1024 * 1024
MAX_SOURCE_BYTES = 64 * 1024
MAX_LINES = 12000
MAX_ENTRIES = 512
MAX_NESTING = 8
GRUB_EDITENV = '/usr/bin/grub-editenv'
_RELEASE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+~-]{0,127}')
_ID = re.compile(r'[A-Za-z_][A-Za-z0-9_.-]{0,127}')
_SELECTOR = re.compile(r'[A-Za-z0-9][A-Za-z0-9 .,_+~:@()\[\]-]{0,255}(?:>'
                       r'[A-Za-z0-9][A-Za-z0-9 .,_+~:@()\[\]-]{0,255}){0,7}')
_MENU = re.compile(r"\s*(menuentry|submenu)\s+(['\"])(.*?)\2\s+(.*?)\{\s*(?:#.*)?$")
_SET_DEFAULT = re.compile(r'\s*set\s+default=(?:[\'\"](.*)[\'\"]|(\S+))\s*(?:#.*)?$')
_SOURCE_DEFAULT = re.compile(r'\s*GRUB_DEFAULT\s*=\s*(?:[\'\"](.*)[\'\"]|([^\s#]+))\s*(?:#.*)?$')
_SELECTION_NAME = r'(?:default|saved_entry|next_entry)'
_COMMAND_BOUNDARY = r'(?:^|[;&|])\s*(?:(?:then|else|do)\s+)?'
_SELECTION_MUTATION = re.compile(
    _COMMAND_BOUNDARY + rf'(?:(?:set|unset)\s+{_SELECTION_NAME}\b|{_SELECTION_NAME}\s*=)')
_SELECTION_INDIRECT = re.compile(rf'--set(?:=|\s+)(?:\d+:)?{_SELECTION_NAME}\b')
_SELECTION_SAVE = re.compile(
    _COMMAND_BOUNDARY + rf'save_env\b[^#]*(?:^|\s){_SELECTION_NAME}(?:\s|$)')
_SELECTION_LOAD = re.compile(
    _COMMAND_BOUNDARY + r'(?:(?:if|elif|while|until)\s+)?(?:load_env|source|configfile)\b')
_SELECTION_CONTROL = re.compile(
    rf'^\s*(?:if|elif|while|until|case)\b[^#]*\b{_SELECTION_NAME}\b')
_ENVIRONMENT_LOCATION_NAME = r'(?:prefix)'
_ENVIRONMENT_LOCATION_MUTATION = re.compile(
    _COMMAND_BOUNDARY
    + rf'(?:(?:set|unset)\s+{_ENVIRONMENT_LOCATION_NAME}\b|{_ENVIRONMENT_LOCATION_NAME}\s*=)')
_ENVIRONMENT_LOCATION_INDIRECT = re.compile(
    rf'--set(?:=|\s+)(?:\d+:)?{_ENVIRONMENT_LOCATION_NAME}\b')


@dataclass(frozen=True, slots=True)
class GrubMenuEntry:
    """One statically visible menu node; titles stay internal to correlation."""

    position: tuple[int, ...]
    hierarchy: tuple[str, ...]
    entry_id: str | None
    node_type: str
    kernel_release: str | None
    image: str | None
    initramfs: str | None
    recovery: bool
    supported: bool


@dataclass(frozen=True, slots=True)
class GrubConfig:
    entries: tuple[GrubMenuEntry, ...]
    default_mode: str
    default_selector: str | None
    state: str
    issues: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class BootloaderObservation:
    """Configured selection evidence, independent of policy and bootability."""

    bootloader: str
    applicability: str
    config_state: str
    environment_state: str
    source_state: str
    source_disagrees: bool
    entries: tuple[GrubMenuEntry, ...]
    persistent_selector_kind: str | None
    one_time_selector_present: bool | None
    effective_mechanism: str | None
    selection_state: str
    selected_position: tuple[int, ...] | None
    selected_entry_id: str | None
    selected_release: str | None
    issues: tuple[str, ...]


@dataclass
class _MutableEntry:
    position: tuple[int, ...]
    hierarchy: tuple[str, ...]
    entry_id: str | None
    node_type: str
    recovery: bool
    supported: bool
    image: str | None = None
    image_release: str | None = None
    initramfs: str | None = None
    initramfs_release: str | None = None


def _bounded_file(path: Path, maximum: int) -> tuple[str | None, str]:
    """Read one fixed regular file without following its final symlink."""
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
        try:
            metadata = os.fstat(fd)
            if not stat.S_ISREG(metadata.st_mode):
                return None, 'invalid'
            if metadata.st_size > maximum:
                return None, 'oversized'
            chunks = []
            remaining = maximum + 1
            while remaining:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b''.join(chunks)
        finally:
            os.close(fd)
    except FileNotFoundError:
        return None, 'missing'
    except PermissionError:
        return None, 'inaccessible'
    except OSError:
        return None, 'inaccessible'
    if len(data) > maximum:
        return None, 'oversized'
    try:
        return data.decode('utf-8'), 'observed'
    except UnicodeDecodeError:
        return None, 'malformed'


def _brace_delta(line: str) -> tuple[int, bool]:
    quote = None
    escaped = False
    delta = 0
    for char in line:
        if escaped:
            escaped = False
            continue
        if char == '\\' and quote != "'":
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = None
            continue
        if char in "'\"":
            quote = char
        elif char == '#':
            break
        elif char == '{':
            delta += 1
        elif char == '}':
            delta -= 1
    return delta, quote is None and not escaped


def _menu_identity(tail: str) -> tuple[str | None, bool]:
    try:
        tokens = shlex.split(tail, comments=True, posix=True)
    except ValueError:
        return None, False
    entry_id = None
    index = 0
    while index < len(tokens):
        token = tokens[index]
        value = None
        if token == '--id' and index + 1 < len(tokens):
            value = tokens[index + 1]
            index += 2
        elif token.startswith('--id='):
            value = token[5:]
            index += 1
        elif token == '$menuentry_id_option' and index + 1 < len(tokens):
            value = tokens[index + 1]
            index += 2
        elif token.startswith('--'):
            # Known generated options either have an inline value or a following
            # value. They do not affect entry identity for this observation.
            index += 1
            if '=' not in token and index < len(tokens) and not tokens[index].startswith(('-', '$')):
                index += 1
            continue
        else:
            return None, False
        if value is not None:
            if entry_id is not None or not _ID.fullmatch(value):
                return None, False
            entry_id = value
    return entry_id, True


def _artifact_reference(token: str, prefix: str) -> tuple[str | None, str | None]:
    if any(mark in token for mark in ('$','`','\\')):
        return None, None
    name = token.rsplit('/', 1)[-1]
    if not name.startswith(prefix):
        return None, None
    release = name.removeprefix(prefix)
    if not _RELEASE.fullmatch(release):
        return None, None
    if token not in (f'/boot/{prefix}{release}', f'/{prefix}{release}'):
        return None, None
    return token, release


def _selection_relevant(line: str) -> bool:
    """Identify commands that can alter selector evidence without interpreting them."""
    command = line.split('#', 1)[0]
    return bool(_SELECTION_MUTATION.search(command) or _SELECTION_INDIRECT.search(command)
                or _SELECTION_SAVE.search(command) or _SELECTION_LOAD.search(command)
                or _SELECTION_CONTROL.search(command))


def _environment_location_relevant(line: str) -> bool:
    """Identify changes that can redirect the implicit ``load_env`` file."""
    command = line.split('#', 1)[0]
    return bool(_ENVIRONMENT_LOCATION_MUTATION.search(command)
                or _ENVIRONMENT_LOCATION_INDIRECT.search(command))


def _default(lines: list[tuple[int, str]], relevant: set[int],
             environment_location_relevant: bool) -> tuple[str, str | None, tuple[str, ...]]:
    assignments = []
    control_stack: list[str] = []
    scopes: dict[int, tuple[str, ...]] = {}
    for index, line in lines:
        stripped = line.strip().split('#', 1)[0].rstrip()
        closing = next((token for token in ('fi', 'done', 'esac')
                        if stripped == token or stripped.startswith(token + ' ')), None)
        if closing and control_stack and control_stack[-1] == closing:
            control_stack.pop()
        scopes[index] = tuple(control_stack)
        match = _SET_DEFAULT.fullmatch(line)
        if match:
            assignments.append((index, match.group(1) if match.group(1) is not None else match.group(2),
                                tuple(control_stack)))
        if (stripped.startswith('if ') or stripped.startswith('if[')) and stripped.endswith('then'):
            control_stack.append('fi')
        elif stripped.startswith(('for ', 'while ', 'until ')) and stripped.endswith('do'):
            control_stack.append('done')
        elif stripped.startswith('case ') and stripped.endswith(' in'):
            control_stack.append('esac')
    if not assignments and relevant:
        return 'unsupported', None, ('Generated selection uses unsupported commands or control flow',)
    if not assignments:
        return 'unknown', None, ('Generated configuration has no supported explicit default',)
    values = [value for _, value, _ in assignments]
    load_positions = [position for position, text in lines
                      if text.strip() == 'load_env' and not scopes[position]]
    supported: tuple[str, str | None, set[int]] | None = None
    if len(values) == 1 and _SELECTOR.fullmatch(values[0]) and not assignments[0][2]:
        supported = ('literal', values[0], {assignments[0][0]})
    if values == ['${next_entry}', '${saved_entry}']:
        meaningful = [(position, text.strip()) for position, text in lines
                      if text.strip() and not text.lstrip().startswith('#')]
        canonical = (
            re.compile(r'if\s+\[\s+"\$\{next_entry\}"\s+\]\s*;\s*then'),
            'set default="${next_entry}"',
            'set next_entry=',
            'save_env next_entry',
            'set boot_once=true',
            'else',
            'set default="${saved_entry}"',
            'fi',
        )
        matches = []
        for offset in range(len(meaningful) - len(canonical) + 1):
            block = meaningful[offset:offset + len(canonical)]
            if (canonical[0].fullmatch(block[0][1])
                    and all(text == expected for (_, text), expected in zip(block[1:], canonical[1:]))):
                matches.append(block)
        if (len(matches) == 1 and len(load_positions) == 1
                and load_positions[0] < matches[0][0][0]
                and [matches[0][1][0], matches[0][6][0]] == [assignments[0][0], assignments[1][0]]
                and assignments[0][2] == ('fi',) and assignments[1][2] == ('fi',)):
            supported = ('saved_with_next', None,
                         {load_positions[0], *(position for position, _ in matches[0])})
    if (values == ['${saved_entry}'] and not assignments[0][2]
            and len(load_positions) == 1 and load_positions[0] < assignments[0][0]):
        supported = ('saved', None, {load_positions[0], assignments[0][0]})
    if (supported is not None and relevant <= supported[2]
            and not (supported[0] in ('saved', 'saved_with_next')
                     and environment_location_relevant)):
        return supported[0], supported[1], ()
    if (supported is not None and supported[0] in ('saved', 'saved_with_next')
            and environment_location_relevant):
        return 'unsupported', None, ('Generated configuration can redirect the GRUB environment location',)
    return 'unsupported', None, ('Generated default uses unsupported dynamic logic',)


def parse_grub_config(data: str) -> GrubConfig:
    """Parse a deliberately small static GRUB subset without executing it."""
    if not isinstance(data, str) or len(data.encode('utf-8', errors='replace')) > MAX_CONFIG_BYTES:
        return GrubConfig((), 'unknown', None, 'oversized', ('Generated configuration exceeds limit',))
    raw_lines = data.splitlines()
    if len(raw_lines) > MAX_LINES or any(len(line) > 8192 for line in raw_lines):
        return GrubConfig((), 'unknown', None, 'oversized', ('Generated configuration complexity exceeds limit',))

    entries: list[_MutableEntry] = []
    stack: list[tuple[str, _MutableEntry | None]] = []
    child_counts: dict[tuple[int, ...], int] = {(): 0}
    top_level: list[tuple[int, str]] = []
    selection_relevant: set[int] = set()
    environment_location_relevant = False
    malformed = False
    unsupported = False
    control_stack: list[str] = []

    for line_number, line in enumerate(raw_lines):
        if _selection_relevant(line):
            selection_relevant.add(line_number)
        if _environment_location_relevant(line):
            environment_location_relevant = True
        stripped = line.strip()
        control = stripped.split('#', 1)[0].rstrip()
        closing = next((token for token in ('fi', 'done', 'esac')
                        if control == token or control.startswith(token + ' ')), None)
        if closing:
            if not control_stack or control_stack[-1] != closing:
                malformed = True
            else:
                control_stack.pop()
        depth_before = len(stack)
        delta, balanced_quotes = _brace_delta(line)
        if not balanced_quotes:
            malformed = True
            continue
        if depth_before == 0:
            top_level.append((line_number, line))
        match = _MENU.fullmatch(line)
        opened: tuple[str, _MutableEntry | None] | None = None
        if match:
            kind, _, title, tail = match.groups()
            parents = [item for block, item in stack if block == 'submenu' and item is not None]
            parent = parents[-1] if parents else None
            parent_position = parent.position if parent else ()
            parent_hierarchy = parent.hierarchy if parent else ()
            position = (*parent_position, child_counts.setdefault(parent_position, 0))
            child_counts[parent_position] += 1
            child_counts[position] = 0
            entry_id, identity_supported = _menu_identity(tail)
            title_supported = (0 < len(title) <= 256 and not any(c in title for c in ('$','`','\x00')))
            item = _MutableEntry(position, (*parent_hierarchy, title), entry_id,
                                 'submenu' if kind == 'submenu' else 'unknown',
                                 'recovery mode' in title.lower(),
                                 identity_supported and title_supported)
            # Static entries are supported only at top level or immediately
            # within statically parsed submenus. Functions, conditionals and
            # other shell-like control flow can change existence and order.
            if control_stack or any(block != 'submenu' for block, _ in stack):
                item.supported = False
                unsupported = True
            entries.append(item)
            opened = (kind, item)
            if len(entries) > MAX_ENTRIES or len(position) > MAX_NESTING:
                return GrubConfig((), 'unknown', None, 'oversized',
                                  ('Generated menu complexity exceeds limit',))
        elif re.match(r'\s*(menuentry|submenu)\b', line):
            unsupported = True

        current = next((item for block, item in reversed(stack)
                        if block == 'menuentry' and item is not None), None)
        if current is not None:
            try:
                tokens = shlex.split(line, comments=True, posix=True)
            except ValueError:
                current.supported = False
                tokens = []
            if tokens and tokens[0] in ('linux', 'linuxefi'):
                if control_stack or stack[-1][0] != 'menuentry':
                    current.supported = False
                if len(tokens) < 2:
                    current.supported = False
                else:
                    image, release = _artifact_reference(tokens[1], 'vmlinuz-')
                    if image is None or (current.image is not None and current.image != image):
                        current.supported = False
                    else:
                        current.image, current.image_release = image, release
                    if 'recovery' in tokens[2:]:
                        current.recovery = True
            elif tokens and tokens[0] in ('initrd', 'initrdefi'):
                if control_stack or stack[-1][0] != 'menuentry':
                    current.supported = False
                refs = [_artifact_reference(token, 'initrd.img-') for token in tokens[1:]]
                refs = [(path, release) for path, release in refs if path is not None]
                if (len(refs) != 1 or (current.initramfs is not None
                                       and current.initramfs != refs[0][0])):
                    current.supported = False
                else:
                    current.initramfs, current.initramfs_release = refs[0]
            elif tokens and tokens[0] in ('chainloader', 'multiboot', 'multiboot2'):
                current.supported = False

        opens = max(delta, 0)
        closes = max(-delta, 0)
        if match and opens:
            stack.append(opened)
            opens -= 1
        stack.extend(('other', None) for _ in range(opens))
        for _ in range(closes):
            if not stack:
                malformed = True
                break
            stack.pop()
        if (control.startswith('if ') or control.startswith('if[')) and control.endswith('then'):
            control_stack.append('fi')
        elif control.startswith(('for ', 'while ', 'until ')) and control.endswith('do'):
            control_stack.append('done')
        elif control.startswith('case ') and control.endswith(' in'):
            control_stack.append('esac')

    if stack or control_stack:
        malformed = True
    mode, selector, default_issues = _default(
        top_level, selection_relevant, environment_location_relevant)
    frozen = tuple(GrubMenuEntry(
        item.position, item.hierarchy, item.entry_id, item.node_type,
        item.image_release, item.image, item.initramfs, item.recovery,
        item.supported and (item.node_type == 'submenu'
                            or (item.image is not None and item.initramfs is not None
                                and item.image_release == item.initramfs_release)))
        for item in entries)
    issues = list(default_issues)
    if malformed:
        issues.append('Generated configuration is malformed or truncated')
    if unsupported:
        issues.append('Generated configuration contains unsupported dynamic menu declarations')
    state = 'malformed' if malformed else (
        'unsupported' if mode == 'unsupported' or unsupported else 'observed')
    return GrubConfig(frozen, mode, selector, state, tuple(dict.fromkeys(issues)))


def _environment(result: CommandResult) -> tuple[dict[str, str | None], str, tuple[str, ...]]:
    if result.outcome is not CommandOutcome.SUCCESS:
        states = {
            CommandOutcome.NOT_FOUND: 'utility_unavailable',
            CommandOutcome.PERMISSION_DENIED: 'inaccessible',
        }
        return {}, states.get(result.outcome, 'unavailable'), ('GRUB environment could not be observed',)
    if result.stderr:
        return {}, 'malformed', ('GRUB environment command produced unexpected error output',)
    values: dict[str, str | None] = {}
    if len(result.stdout.splitlines()) > 128:
        return {}, 'malformed', ('GRUB environment output exceeds record limit',)
    for line in result.stdout.splitlines():
        if '=' not in line:
            return {}, 'malformed', ('GRUB environment output is malformed',)
        key, value = line.split('=', 1)
        if key not in ('saved_entry', 'next_entry'):
            continue
        if key in values or (value and not _SELECTOR.fullmatch(value)):
            return {}, 'malformed', ('Relevant GRUB environment selection is malformed',)
        values[key] = value or None
    return values, 'observed', ()


def _selector_kind(selector: str | None) -> str | None:
    if selector is None:
        return None
    components = selector.split('>')
    if all(component.isdecimal() for component in components):
        return 'numeric'
    return 'hierarchical' if len(components) > 1 else 'identity'


def resolve_selector(entries: tuple[GrubMenuEntry, ...], selector: str) -> tuple[str, GrubMenuEntry | None]:
    """Resolve numbers, titles, and IDs at each explicit hierarchy level."""
    if not _SELECTOR.fullmatch(selector):
        return 'invalid', None
    parent: tuple[int, ...] = ()
    selected = None
    for offset, component in enumerate(selector.split('>')):
        children = [entry for entry in entries if entry.position[:-1] == parent]
        if component.isdecimal():
            matches = [entry for entry in children if entry.position[-1] == int(component)]
        else:
            matches = [entry for entry in children
                       if entry.entry_id == component or entry.hierarchy[-1] == component]
        # An ID/title collision or duplicate identity is not resolved by ordering.
        matches = list({entry.position: entry for entry in matches}.values())
        if not matches:
            return 'invalid', None
        if len(matches) != 1:
            return 'ambiguous', None
        selected = matches[0]
        if offset < len(selector.split('>')) - 1:
            if selected.node_type != 'submenu':
                return 'invalid', None
            parent = selected.position
    if selected is None:
        return 'invalid', None
    if selected.node_type == 'submenu' or not selected.supported or selected.kernel_release is None:
        return 'unsupported', selected
    return 'known', selected


def _source_default(data: str | None) -> tuple[str | None, str]:
    if data is None:
        return None, 'unavailable'
    matches = []
    for line in data.splitlines():
        match = _SOURCE_DEFAULT.fullmatch(line)
        if match:
            value = match.group(1) if match.group(1) is not None else match.group(2)
            if not _SELECTOR.fullmatch(value) and value != 'saved':
                return None, 'unsupported'
            matches.append(value)
        elif line.lstrip().startswith('GRUB_DEFAULT'):
            return None, 'unsupported'
    if len(matches) > 1:
        return None, 'malformed'
    return (matches[0] if matches else None), 'observed'


def observe_grub(run: Callable[[list[str]], CommandResult], *, root: Path = Path('/')) -> BootloaderObservation:
    """Observe fixed GRUB paths; never execute configuration or modify state."""
    data, config_state = _bounded_file(root / 'boot/grub/grub.cfg', MAX_CONFIG_BYTES)
    source_data, raw_source_state = _bounded_file(root / 'etc/default/grub', MAX_SOURCE_BYTES)
    source_default, source_state = _source_default(source_data)
    if raw_source_state != 'observed':
        source_state = raw_source_state
    if data is None:
        return BootloaderObservation(
            'grub', 'unproven', config_state, 'not_required', source_state, False,
            (), None, None, None, 'inaccessible' if config_state == 'inaccessible' else 'unknown',
            None, None, None, (f'Generated GRUB configuration {config_state}',))

    config = parse_grub_config(data)
    issues = list(config.issues)
    environment_state = 'not_required'
    values: dict[str, str | None] = {}
    persistent = config.default_selector
    one_time: str | None = None
    effective = persistent
    mechanism = 'literal' if config.default_mode == 'literal' else None
    if config.default_mode in ('saved', 'saved_with_next'):
        values, environment_state, env_issues = _environment(
            run([GRUB_EDITENV, '/boot/grub/grubenv', 'list']))
        issues.extend(env_issues)
        persistent = values.get('saved_entry')
        if config.default_mode == 'saved_with_next':
            one_time = values.get('next_entry')
        effective = one_time or persistent
        mechanism = 'one_time' if one_time else 'saved'
    elif config.default_mode in ('unknown', 'unsupported'):
        effective = None

    source_disagrees = False
    if source_state == 'observed' and source_default is not None:
        generated_intent = 'saved' if config.default_mode in ('saved', 'saved_with_next') else config.default_selector
        source_disagrees = generated_intent is not None and source_default != generated_intent
        if source_disagrees:
            issues.append('Source and generated default selections disagree')

    selected = None
    if config.state == 'malformed':
        selection_state = 'malformed'
    elif config.state == 'unsupported':
        selection_state = 'unsupported'
    elif environment_state == 'malformed':
        selection_state = 'malformed'
    elif effective is None:
        selection_state = ('inaccessible' if environment_state in ('inaccessible', 'unavailable')
                           else 'unsupported' if config.default_mode == 'unsupported'
                           else 'unknown')
    else:
        selection_state, selected = resolve_selector(config.entries, effective)
        if selection_state != 'known':
            issues.append(f'Effective GRUB selector is {selection_state}')
    return BootloaderObservation(
        'grub', 'unproven', config.state, environment_state, source_state, source_disagrees,
        config.entries, _selector_kind(persistent), one_time is not None if environment_state == 'observed' else None,
        mechanism, selection_state, selected.position if selected else None,
        selected.entry_id if selected else None, selected.kernel_release if selected else None,
        tuple(dict.fromkeys(issues)))
