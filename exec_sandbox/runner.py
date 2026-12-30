"""Isolated ephemeral subprocess sandbox with secret scrubbing, process-tree kill, and SHA-256 artifacts."""

from __future__ import annotations

import ctypes
import hashlib
import os
import shutil
import signal
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from .policy import CommandPolicy
from .port_pool import DynamicPortPool

SENSITIVE_ENV_SUBSTRINGS = (
    "API_KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AUTH",
)


@dataclass
class ExecutionResult:
    run_id: str
    allowed: bool
    returncode: int
    timed_out: bool
    stdout: str
    stderr: str
    elapsed_sec: float
    allocated_port: Optional[int] = None
    policy_reason: str = "ok"
    artifact_hashes: Dict[str, str] = field(default_factory=dict)
    workspace_cleaned: bool = True


def scrub_environment(extra_env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Copy minimal host environment while stripping credential-like variables."""
    clean: Dict[str, str] = {}
    for k, v in os.environ.items():
        upper = k.upper()
        if any(marker in upper for marker in SENSITIVE_ENV_SUBSTRINGS):
            continue
        clean[k] = v
    if extra_env:
        clean.update(extra_env)
    return clean


class _WinJobObject:
    """Best-effort Win32 Job Object ensuring every spawned descendant is terminated together."""

    def __init__(self) -> None:
        self._handle = None
        if os.name != "nt":
            return
        try:
            k32 = ctypes.windll.kernel32
            k32.CreateJobObjectW.restype = ctypes.c_void_p
            k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
            self._handle = k32.CreateJobObjectW(None, None)
        except Exception:
            self._handle = None

    def assign(self, pid: int) -> bool:
        if not self._handle or os.name != "nt":
            return False
        try:
            k32 = ctypes.windll.kernel32
            PROCESS_SET_QUOTA = 0x0100
            PROCESS_TERMINATE = 0x0001
            k32.OpenProcess.restype = ctypes.c_void_p
            k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
            proc_h = k32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, pid)
            if not proc_h:
                return False
            try:
                k32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
                return bool(k32.AssignProcessToJobObject(self._handle, proc_h))
            finally:
                k32.CloseHandle(proc_h)
        except Exception:
            return False

    def terminate_and_close(self) -> None:
        if not self._handle or os.name != "nt":
            return
        try:
            k32 = ctypes.windll.kernel32
            k32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            k32.TerminateJobObject(self._handle, 1)
            k32.CloseHandle(self._handle)
        except Exception:
            pass
        self._handle = None


def _terminate_process_tree(
    proc: subprocess.Popen,
    win_job: Optional[_WinJobObject] = None,
    grace_sec: float = 0.5,
) -> None:
    """Terminate an entire spawned process group/tree so forked children do not survive."""
    if os.name == "nt":
        if win_job is not None:
            win_job.terminate_and_close()
        if proc.poll() is None:
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True,
                    timeout=2.0,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                pass
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
    else:
        if proc.poll() is not None:
            return
        try:
            pgid = os.getpgid(proc.pid)
            os.killpg(pgid, signal.SIGTERM)
            try:
                proc.wait(timeout=grace_sec)
            except subprocess.TimeoutExpired:
                os.killpg(pgid, signal.SIGKILL)
                proc.wait(timeout=2.0)
        except ProcessLookupError:
            pass


def _hash_workspace_artifacts(workspace: Path, artifact_relpaths: List[str]) -> Dict[str, str]:
    hashes: Dict[str, str] = {}
    ws_resolved = workspace.resolve()
    for rel in artifact_relpaths:
        target = (ws_resolved / rel).resolve()
        try:
            target.relative_to(ws_resolved)
        except ValueError:
            continue
        if target.is_file():
            hashes[rel] = hashlib.sha256(target.read_bytes()).hexdigest()
    return hashes


class LocalSandboxRunner:
    """Executes commands in an ephemeral directory with secret stripping and tree termination."""

    def __init__(
        self,
        policy: Optional[CommandPolicy] = None,
        port_pool: Optional[DynamicPortPool] = None,
    ) -> None:
        self.policy = policy or CommandPolicy()
        self.port_pool = port_pool

    def run(
        self,
        command: List[str],
        timeout_sec: float = 10.0,
        seed_files: Optional[Dict[str, str]] = None,
        collect_artifacts: Optional[List[str]] = None,
        allocate_port: bool = False,
        extra_env: Optional[Dict[str, str]] = None,
    ) -> ExecutionResult:
        run_id = f"run-{uuid.uuid4().hex[:10]}"
        decision = self.policy.check(command)
        if not decision.allowed:
            return ExecutionResult(
                run_id=run_id,
                allowed=False,
                returncode=-1,
                timed_out=False,
                stdout="",
                stderr="",
                elapsed_sec=0.0,
                policy_reason=f"{decision.rule_triggered}: {decision.reason}",
            )

        leased_port: Optional[int] = None
        if allocate_port and self.port_pool is not None:
            leased_port = self.port_pool.acquire(run_id)

        workspace = Path(tempfile.mkdtemp(prefix=f"sandbox_{run_id}_"))
        io_dir = Path(tempfile.mkdtemp(prefix=f"sandbox_io_{run_id}_"))
        out_path = io_dir / "stdout.log"
        err_path = io_dir / "stderr.log"

        t0 = time.perf_counter()
        timed_out = False
        stdout, stderr = "", ""
        returncode = -1
        artifact_hashes: Dict[str, str] = {}
        win_job = _WinJobObject() if os.name == "nt" else None

        try:
            if seed_files:
                ws_root = workspace.resolve()
                for rel_name, content in seed_files.items():
                    dest = (ws_root / rel_name).resolve()
                    dest.relative_to(ws_root)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_text(content, encoding="utf-8")

            env_extras = {"SANDBOX_RUN_ID": run_id, "SANDBOX_WORKSPACE": str(workspace)}
            if leased_port is not None:
                env_extras["SANDBOX_PORT"] = str(leased_port)
            if extra_env:
                env_extras.update(extra_env)
            env = scrub_environment(env_extras)

            # Capture stdout/stderr via files instead of PIPE to avoid reader-thread deadlocks on orphan children
            with out_path.open("wb") as fout, err_path.open("wb") as ferr:
                popen_kwargs: dict = {
                    "cwd": str(workspace),
                    "env": env,
                    "stdout": fout,
                    "stderr": ferr,
                }
                if os.name == "nt":
                    popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
                else:
                    popen_kwargs["start_new_session"] = True

                proc = subprocess.Popen(command, **popen_kwargs)
                if win_job is not None:
                    win_job.assign(proc.pid)

                try:
                    returncode = proc.wait(timeout=timeout_sec)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    _terminate_process_tree(proc, win_job=win_job)
                    returncode = -9

            if out_path.exists():
                stdout = out_path.read_text(encoding="utf-8", errors="replace").strip()
            if err_path.exists():
                stderr = err_path.read_text(encoding="utf-8", errors="replace").strip()
            if timed_out and not stderr:
                stderr = "TIMEOUT_TERMINATED"

            if collect_artifacts:
                artifact_hashes = _hash_workspace_artifacts(workspace, collect_artifacts)
        finally:
            if win_job is not None:
                win_job.terminate_and_close()
            shutil.rmtree(workspace, ignore_errors=True)
            shutil.rmtree(io_dir, ignore_errors=True)
            if leased_port is not None and self.port_pool is not None:
                self.port_pool.release(run_id)

        return ExecutionResult(
            run_id=run_id,
            allowed=True,
            returncode=returncode,
            timed_out=timed_out,
            stdout=stdout,
            stderr=stderr,
            elapsed_sec=round(time.perf_counter() - t0, 4),
            allocated_port=leased_port,
            artifact_hashes=artifact_hashes,
            workspace_cleaned=not workspace.exists(),
        )
