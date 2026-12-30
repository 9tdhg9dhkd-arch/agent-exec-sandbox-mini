"""Runnable demo showcasing secret scrubbing, timeout tree-kill, SHA-256 artifacts, and port leases."""

from __future__ import annotations

import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from exec_sandbox.container_spec import build_apptainer_exec_cmd, build_docker_run_cmd
from exec_sandbox.port_pool import DynamicPortPool
from exec_sandbox.runner import LocalSandboxRunner


def main() -> None:
    pool = DynamicPortPool(start_port=24000, end_port=24200)
    runner = LocalSandboxRunner(port_pool=pool)

    # 1. Clean execution with host secret scrubbing + SHA-256 artifact binding
    os.environ["DEMO_OPENAI_API_KEY"] = "sk-should-never-leak"
    res_ok = runner.run(
        command=[
            sys.executable,
            "-c",
            (
                "import json, os, pathlib; "
                "pathlib.Path('out.json').write_text(json.dumps({"
                "'leaked': 'DEMO_OPENAI_API_KEY' in os.environ, "
                "'port': os.environ.get('SANDBOX_PORT')"
                "})); "
                "print('artifact_written')"
            ),
        ],
        timeout_sec=5.0,
        collect_artifacts=["out.json"],
        allocate_port=True,
    )
    print("1) Clean Run + Artifact Hash:", json.dumps(res_ok.__dict__, indent=2))

    # 2. Timeout with spawned child process -> verifies tree cleanup
    res_timeout = runner.run(
        command=[
            sys.executable,
            "-c",
            "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); time.sleep(30)",
        ],
        timeout_sec=0.6,
    )
    print("\n2) Timeout + Child Process Tree Kill:", json.dumps(res_timeout.__dict__, indent=2))

    # 3. 8 concurrent rollout port leases with zero collisions
    def worker(i: int) -> int:
        with pool.lease(f"rollout_{i}") as p:
            return p

    with ThreadPoolExecutor(max_workers=8) as ex:
        ports = list(ex.map(worker, range(8)))
    print(f"\n3) Concurrent Port Pool: allocated={ports}, remaining_active={pool.active_count}")

    # 4. Hardened container CLI preview
    print("\n4) Hardened Docker CLI:", " ".join(build_docker_run_cmd("python:3.12-slim", ["pytest"], "/tmp/ws")))
    print("   Hardened Apptainer CLI:", " ".join(build_apptainer_exec_cmd("env.sif", ["pytest"], "/tmp/ws")))


if __name__ == "__main__":
    main()
