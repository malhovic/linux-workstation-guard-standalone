# SPDX-License-Identifier: MPL-2.0
"""Linux command execution for trusted, developer-defined read-only probes.

Not a sandbox or a privileged execution authorization mechanism.
"""
from dataclasses import dataclass, field
from enum import Enum
import math
import os
import selectors
import signal
import subprocess
import time


class CommandOutcome(str, Enum):
    SUCCESS = "SUCCESS"
    NONZERO_EXIT = "NONZERO_EXIT"
    NOT_FOUND = "NOT_FOUND"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    TIMEOUT = "TIMEOUT"
    EXECUTION_ERROR = "EXECUTION_ERROR"
    OUTPUT_LIMIT = "OUTPUT_LIMIT"


@dataclass(frozen=True, slots=True)
class CommandResult:
    outcome: CommandOutcome
    returncode: int | None
    stdout: str = field(repr=False)
    stderr: str = field(repr=False)
    duration_ms: float


def run_command(argv: list[str] | tuple[str, ...], *, timeout: float = 5.0,
                max_output_bytes: int = 256 * 1024) -> CommandResult:
    """Run a trusted absolute executable path with a combined output budget.

    Timeout/output-limit results contain partial output, never SUCCESS.
    No inherited environment, interactive input, or caller-selected cwd.
    """
    if not isinstance(argv, (list, tuple)) or not argv:
        raise ValueError("argv must be a nonempty list or tuple")
    args = tuple(argv)
    if any(not isinstance(arg, str) or '\0' in arg for arg in args):
        raise ValueError("arguments must be NUL-free strings")
    if not os.path.isabs(args[0]):
        raise ValueError("executable must be an absolute path")
    if type(timeout) not in (int, float) or not 0 < timeout <= 300 or not math.isfinite(timeout):
        raise ValueError("timeout must be between 0 and 300 seconds")
    if type(max_output_bytes) is not int or not 1 <= max_output_bytes <= 16 * 1024 * 1024:
        raise ValueError("invalid output budget")
    start = time.monotonic()
    deadline = start + timeout
    buffers = [bytearray(), bytearray()]
    code = None

    def result(outcome):
        return CommandResult(outcome, code, *(b.decode('utf-8', errors='replace') for b in buffers),
                             (time.monotonic() - start) * 1000)

    try:
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, shell=False, cwd='/',
                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C.UTF-8'},
                                start_new_session=True, close_fds=True)
    except FileNotFoundError:
        return result(CommandOutcome.NOT_FOUND)
    except PermissionError:
        return result(CommandOutcome.PERMISSION_DENIED)
    except OSError:
        return result(CommandOutcome.EXECUTION_ERROR)

    completed = False
    outcome = CommandOutcome.EXECUTION_ERROR
    try:
        with selectors.DefaultSelector() as selector:
            for index, stream in enumerate((proc.stdout, proc.stderr)):
                selector.register(stream, selectors.EVENT_READ, index)
            remaining = max_output_bytes
            while selector.get_map():
                left = deadline - time.monotonic()
                if left <= 0:
                    outcome = CommandOutcome.TIMEOUT
                    break
                for key, _ in selector.select(left):
                    chunk = os.read(key.fd, min(65536, remaining + 1))
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    buffers[key.data].extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        outcome = CommandOutcome.OUTPUT_LIMIT
                        break
                    remaining -= len(chunk)
                if outcome is CommandOutcome.OUTPUT_LIMIT:
                    break
            else:
                code = proc.wait(timeout=max(0, deadline - time.monotonic()))
                completed = True
                if time.monotonic() >= deadline:
                    outcome = CommandOutcome.TIMEOUT
                else:
                    outcome = CommandOutcome.SUCCESS if code == 0 else CommandOutcome.NONZERO_EXIT
    except subprocess.TimeoutExpired:
        outcome = CommandOutcome.TIMEOUT
    except OSError:
        outcome = CommandOutcome.EXECUTION_ERROR
    finally:
        try:
            if not completed:
                # Keep the leader unreaped until signaling its original group.
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except OSError:
                    proc.kill()
                try:
                    code = proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    # Uninterruptible kernel sleep can delay even SIGKILL.
                    pass
        finally:
            proc.stdout.close()
            proc.stderr.close()
    return result(outcome)
