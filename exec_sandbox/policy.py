"""Pre-execution command screening policy for untrusted agent shell invocations."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from typing import Iterable, Optional, Set, Tuple

DEFAULT_DENY_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("ROOT_RM", re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+/(?:\s|$|\*)")),
    ("FORK_BOMB", re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;")),
    ("PRIVILEGE_ESCALATION", re.compile(r"(?:^|[;&|]\s*)(?:sudo|su|doas)\b")),
    ("DISK_FORMAT_OR_RAW_WRITE", re.compile(r"\b(?:mkfs(?:\.[a-z0-9]+)?|dd\s+.*of=/dev/sd)")),
    ("HOST_SHUTDOWN", re.compile(r"(?:^|[;&|]\s*)(?:shutdown|reboot|poweroff|halt)\b")),
)


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    rule_triggered: Optional[str] = None
    reason: str = "ok"


class CommandPolicy:
    """Checks shell or argv commands against deny rules and optional executable allowlists."""

    def __init__(self, allowed_executables: Optional[Iterable[str]] = None) -> None:
        self.allowed_executables: Optional[Set[str]] = (
            {e.lower() for e in allowed_executables} if allowed_executables is not None else None
        )

    def check(self, command: str | list[str]) -> PolicyDecision:
        if isinstance(command, list):
            cmd_str = " ".join(str(x) for x in command)
            first_exe = str(command[0]).strip().lower() if command else ""
        else:
            cmd_str = command.strip()
            try:
                parts = shlex.split(cmd_str, posix=True)
                first_exe = parts[0].lower() if parts else ""
            except ValueError:
                first_exe = cmd_str.split()[0].lower() if cmd_str.split() else ""

        if not cmd_str:
            return PolicyDecision(allowed=False, rule_triggered="EMPTY_COMMAND", reason="Empty command string")

        for rule_name, pattern in DEFAULT_DENY_PATTERNS:
            if pattern.search(cmd_str):
                return PolicyDecision(
                    allowed=False,
                    rule_triggered=rule_name,
                    reason=f"Blocked by security rule {rule_name}",
                )

        if self.allowed_executables is not None:
            # Strip directory prefix if full path was provided (e.g. /usr/bin/python3 -> python3)
            base_exe = re.split(r"[/\\]", first_exe)[-1]
            if base_exe.endswith(".exe"):
                base_exe = base_exe[:-4]
            if base_exe not in self.allowed_executables:
                return PolicyDecision(
                    allowed=False,
                    rule_triggered="ALLOWLIST_VIOLATION",
                    reason=f"Executable '{base_exe}' not in allowlist",
                )

        return PolicyDecision(allowed=True)
