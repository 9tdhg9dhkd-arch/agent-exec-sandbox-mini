"""Unit tests for dynamic port pool, command policy, process-tree cleanup, and container builders."""

from __future__ import annotations

import os
import sys
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from exec_sandbox.container_spec import ContainerLimits, build_apptainer_exec_cmd, build_docker_run_cmd
from exec_sandbox.policy import CommandPolicy
from exec_sandbox.port_pool import DynamicPortPool
from exec_sandbox.runner import LocalSandboxRunner


class TestPortPool(unittest.TestCase):
    def test_concurrent_leases_never_collide_and_recycle(self):
        pool = DynamicPortPool(start_port=25000, end_port=25100)
        barrier = threading.Barrier(12)
        held_simultaneously: list[int] = []
        lock = threading.Lock()

        def worker(idx: int) -> int:
            port = pool.acquire(f"w_{idx}")
            with lock:
                held_simultaneously.append(port)
            barrier.wait(timeout=5.0)
            time.sleep(0.02)
            pool.release(f"w_{idx}")
            return port

        with ThreadPoolExecutor(max_workers=12) as ex:
            ports = list(ex.map(worker, range(12)))

        self.assertEqual(len(set(ports)), 12)
        self.assertEqual(len(set(held_simultaneously)), 12)
        self.assertEqual(pool.active_count, 0)


class TestCommandPolicy(unittest.TestCase):
    def test_blocks_destructive_commands_and_enforces_allowlist(self):
        policy = CommandPolicy()
        self.assertFalse(policy.check("rm -rf /").allowed)
        self.assertFalse(policy.check(":(){ :|:& };:").allowed)
        self.assertFalse(policy.check("sudo apt install vim").allowed)
        self.assertTrue(policy.check(["python", "-m", "pytest"]).allowed)

        strict = CommandPolicy(allowed_executables=["python", "pytest"])
        self.assertTrue(strict.check(["python", "test.py"]).allowed)
        self.assertFalse(strict.check(["curl", "http://example.com"]).allowed)


class TestLocalSandboxRunner(unittest.TestCase):
    def test_secret_scrubbing_and_artifact_hashing(self):
        os.environ["TEST_SANDBOX_SECRET_TOKEN"] = "top-secret-xyz"
        pool = DynamicPortPool(start_port=25200, end_port=25250)
        runner = LocalSandboxRunner(port_pool=pool)

        res = runner.run(
            command=[
                sys.executable,
                "-c",
                (
                    "import os, pathlib; "
                    "assert 'TEST_SANDBOX_SECRET_TOKEN' not in os.environ; "
                    "assert os.environ.get('SANDBOX_PORT', '').isdigit(); "
                    "pathlib.Path('report.txt').write_text('verified_ok', encoding='utf-8'); "
                    "print('OK')"
                ),
            ],
            timeout_sec=5.0,
            collect_artifacts=["report.txt"],
            allocate_port=True,
        )
        self.assertTrue(res.allowed)
        self.assertFalse(res.timed_out)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout, "OK")
        self.assertIn("report.txt", res.artifact_hashes)
        self.assertEqual(len(res.artifact_hashes["report.txt"]), 64)
        self.assertTrue(res.workspace_cleaned)
        self.assertEqual(pool.active_count, 0)

    def test_timeout_kills_process_tree_and_cleans_workspace(self):
        runner = LocalSandboxRunner()
        res = runner.run(
            command=[
                sys.executable,
                "-c",
                "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(20)']); time.sleep(20)",
            ],
            timeout_sec=0.5,
        )
        self.assertTrue(res.timed_out)
        self.assertNotEqual(res.returncode, 0)
        self.assertLess(res.elapsed_sec, 4.0)
        self.assertTrue(res.workspace_cleaned)


class TestContainerBuilders(unittest.TestCase):
    def test_hardened_docker_and_apptainer_flags(self):
        dcmd = build_docker_run_cmd(
            image="eda-env:v1",
            inner_cmd=["pytest", "-q"],
            workspace_host_path="/tmp/ws",
            readonly_task_host_path="/tmp/task",
            limits=ContainerLimits(cpus=3.0, memory_mb=4096, pids_limit=64),
            env_vars={"SANDBOX_PORT": "25001"},
        )
        self.assertIn("--cap-drop=ALL", dcmd)
        self.assertIn("--network=none", dcmd)
        self.assertIn("--read-only", dcmd)
        self.assertIn("/tmp/task:/task:ro", dcmd)

        acmd = build_apptainer_exec_cmd(
            sif_image="terminal.sif",
            inner_cmd=["pytest"],
            workspace_host_path="/tmp/ws",
            enable_pid_ns=True,
            enable_net_ns=False,
        )
        self.assertIn("--containall", acmd)
        self.assertIn("--cleanenv", acmd)
        self.assertIn("--pid", acmd)
        self.assertNotIn("--net", acmd)


if __name__ == "__main__":
    unittest.main()
