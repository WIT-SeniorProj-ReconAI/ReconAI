"""Shared helper for running external scanner CLIs as subprocesses.

Every tool-backed module funnels through :func:`run_command` so timeouts,
output capture, and "tool not installed" handling live in one place. Modules
backed by Python libraries (scapy, dnspython, shodan) won't use this.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass


class ToolNotInstalledError(RuntimeError):
    """The scanner binary is not on PATH. Treated as a *skip*, not a failure."""

    def __init__(self, binary: str) -> None:
        self.binary = binary
        super().__init__(f"required tool not installed: {binary!r}")


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


def tool_available(binary: str) -> bool:
    """Whether ``binary`` is resolvable on PATH."""
    return shutil.which(binary) is not None


async def run_command(args: list[str], *, timeout: float = 300.0) -> CommandResult:
    """Run ``args`` to completion, returning captured output.

    Raises :class:`ToolNotInstalledError` if the binary is missing and
    :class:`asyncio.TimeoutError` if it exceeds ``timeout`` seconds (the process
    is killed first).
    """
    binary = args[0]
    if shutil.which(binary) is None:
        raise ToolNotInstalledError(binary)

    proc = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        raise

    return CommandResult(
        returncode=proc.returncode if proc.returncode is not None else -1,
        stdout=stdout.decode(errors="replace"),
        stderr=stderr.decode(errors="replace"),
    )


async def run_tool_to_file(
    build_args: Callable[[str], list[str]],
    *,
    suffix: str = ".json",
    timeout: float = 300.0,
) -> tuple[str, CommandResult]:
    """Run a tool that writes its output to a file, returning ``(contents, result)``.

    Several scanners (whatweb, nikto, sslyze) only emit structured output to a
    file path rather than stdout. This creates a temp file, hands its path to
    ``build_args`` to assemble the command, runs it, reads the file back, and
    always cleans up. Returns ``""`` for contents if the tool wrote nothing.
    """
    fd, out_path = tempfile.mkstemp(suffix=suffix)
    os.close(fd)
    try:
        result = await run_command(build_args(out_path), timeout=timeout)
        try:
            with open(out_path, encoding="utf-8", errors="replace") as fh:
                return fh.read(), result
        except FileNotFoundError:
            return "", result
    finally:
        try:
            os.unlink(out_path)
        except OSError:
            pass
