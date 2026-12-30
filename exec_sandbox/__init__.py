"""Lightweight isolated command execution sandbox primitives for coding and terminal agents."""

from .container_spec import ContainerLimits, build_apptainer_exec_cmd, build_docker_run_cmd
from .policy import CommandPolicy, PolicyDecision
from .port_pool import DynamicPortPool, PortExhaustedError
from .runner import ExecutionResult, LocalSandboxRunner

__all__ = [
    "DynamicPortPool",
    "PortExhaustedError",
    "CommandPolicy",
    "PolicyDecision",
    "LocalSandboxRunner",
    "ExecutionResult",
    "ContainerLimits",
    "build_docker_run_cmd",
    "build_apptainer_exec_cmd",
]
