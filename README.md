# agent-exec-sandbox-mini

A zero-dependency Python sandbox execution toolkit for **running untrusted LLM / Coding Agent commands safely under high concurrency**.

When running dozens of parallel agent rollouts on a single host, naive `subprocess.run()` breaks down quickly: forked child servers survive shell timeouts as orphan processes, concurrent rollouts collide on fixed ports, host API keys leak into subprocess environments, and stale artifacts corrupt independent verifiers. `agent-exec-sandbox-mini` packages clean, testable primitives for every one of these problems.

## Core Primitives

| Module | Capability | Problem Solved |
|---|---|---|
| [`exec_sandbox/port_pool.py`](exec_sandbox/port_pool.py) | **Thread-Safe Dynamic Port Pool** | Allocates socket-verified free ports per rollout lease and recycles them on teardown — eliminates port collisions when network namespaces aren't available. |
| [`exec_sandbox/policy.py`](exec_sandbox/policy.py) | **Command Guard Policy** | Blocks destructive patterns (`rm -rf /`, fork bombs, `sudo`, raw block-device writes) and supports strict executable allowlists before spawning. |
| [`exec_sandbox/runner.py`](exec_sandbox/runner.py) | **Ephemeral Process-Tree Sandbox** | Isolated temp workspace per run, automatic stripping of host secrets (`OPENAI_API_KEY`, `GITHUB_TOKEN`, etc.), **full process-group / process-tree kill on timeout** (POSIX `killpg` + Windows `taskkill /T`), and SHA-256 artifact binding. |
| [`exec_sandbox/container_spec.py`](exec_sandbox/container_spec.py) | **Hardened Docker & Apptainer Builders** | Deterministic CLI builders for hardened `docker run` (`--read-only`, `--cap-drop ALL`, `--pids-limit`, `--network none`) and HPC `apptainer exec` (`--containall`, `--pid`, `--cleanenv`). |

## Quick Start

```bash
# 1. Run all unit tests (Python 3.10+ stdlib only, works on Linux & Windows)
python -m unittest discover -s tests -v

# 2. Run the end-to-end sandbox demo (secret stripping, timeout tree-kill, concurrent port leases)
python scripts/run_sandbox_demo.py
```

## Project Structure

```text
agent-exec-sandbox-mini/
├── exec_sandbox/
│   ├── __init__.py
│   ├── port_pool.py       # Thread-safe socket-verified dynamic port allocator
│   ├── policy.py          # Pre-execution command guard & allowlist policy
│   ├── runner.py          # Ephemeral workspace, secret scrub, process-group kill, SHA-256 artifacts
│   └── container_spec.py  # Hardened Docker & Apptainer command builders
├── scripts/
│   └── run_sandbox_demo.py
├── tests/
│   └── test_sandbox.py
├── .github/workflows/
│   └── ci.yml
├── pyproject.toml
├── LICENSE
└── README.md
```

## License

MIT License. See [LICENSE](LICENSE).
