"""Hardened Docker and Apptainer (Singularity) CLI command builders for container backends."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional


@dataclass(frozen=True)
class ContainerLimits:
    cpus: float = 2.0
    memory_mb: int = 2048
    pids_limit: int = 128
    disable_network: bool = True
    read_only_root: bool = True


def build_docker_run_cmd(
    image: str,
    inner_cmd: List[str],
    workspace_host_path: str,
    readonly_task_host_path: Optional[str] = None,
    limits: ContainerLimits = ContainerLimits(),
    env_vars: Optional[Dict[str, str]] = None,
) -> List[str]:
    """Build a hardened, non-privileged `docker run --rm` invocation."""
    cmd = [
        "docker",
        "run",
        "--rm",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        f"--cpus={limits.cpus}",
        f"--memory={limits.memory_mb}m",
        f"--pids-limit={limits.pids_limit}",
        "--workdir=/workspace",
        "-v",
        f"{workspace_host_path}:/workspace:rw",
    ]
    if limits.disable_network:
        cmd.append("--network=none")
    if limits.read_only_root:
        cmd.extend(["--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=256m"])
    if readonly_task_host_path:
        cmd.extend(["-v", f"{readonly_task_host_path}:/task:ro"])
    if env_vars:
        for k, v in sorted(env_vars.items()):
            cmd.extend(["-e", f"{k}={v}"])
    cmd.append(image)
    cmd.extend(inner_cmd)
    return cmd


def build_apptainer_exec_cmd(
    sif_image: str,
    inner_cmd: List[str],
    workspace_host_path: str,
    readonly_task_host_path: Optional[str] = None,
    enable_pid_ns: bool = True,
    enable_net_ns: bool = False,
    env_vars: Optional[Dict[str, str]] = None,
) -> List[str]:
    """Build an unprivileged HPC-friendly `apptainer exec` command.

    Note: `--pid` and `--containall` work in standard unprivileged mode, while `--net`
    depends on fakeroot/slirp4netns permissions; leave `enable_net_ns=False` and pair with
    `DynamicPortPool` when running on restricted clusters.
    """
    cmd = [
        "apptainer",
        "exec",
        "--containall",
        "--cleanenv",
        "--pwd",
        "/workspace",
        "--bind",
        f"{workspace_host_path}:/workspace:rw",
    ]
    if enable_pid_ns:
        cmd.append("--pid")
    if enable_net_ns:
        cmd.append("--net")
    if readonly_task_host_path:
        cmd.extend(["--bind", f"{readonly_task_host_path}:/task:ro"])
    if env_vars:
        for k, v in sorted(env_vars.items()):
            cmd.extend(["--env", f"{k}={v}"])
    cmd.append(sif_image)
    cmd.extend(inner_cmd)
    return cmd
