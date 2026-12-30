# agent-exec-sandbox-mini

面向**高并发 Coding / Terminal Agent 不可信命令执行**的零依赖轻量级 Python 沙箱工具包。

在单机并发执行数十个 Agent rollout 时，直接调用 `subprocess.run()` 极易踩坑：模型拉起的后台子进程在超时后残留为孤儿进程、多实例抢占同一监听端口导致串扰、宿主机敏感密钥通过环境变量泄漏进子进程、陈旧文件干扰独立验证器打分。本仓库将这些底层工程原语封装为干净、跨平台（Linux / Windows）且经单元测试验证的轻量模块。

## 核心原语模块

| 模块 | 能力 | 解决的实际工程痛点 |
|---|---|---|
| [`exec_sandbox/port_pool.py`](exec_sandbox/port_pool.py) | **线程安全动态端口池** | 结合 OS `socket.bind` 复验按实例分配不冲突端口并在销毁时自动回收——在无 root 网络命名空间权限的集群上彻底避免多 rollout 抢端口。 |
| [`exec_sandbox/policy.py`](exec_sandbox/policy.py) | **执行前命令安全守卫** | 拦截危险破坏模式（`rm -rf /`、fork 炸弹、`sudo`、裸盘写入、关机命令等），并支持严格可执行文件白名单模式。 |
| [`exec_sandbox/runner.py`](exec_sandbox/runner.py) | **临时隔离与全进程树清理运行器** | 每次执行创建独立临时工作目录，自动剥离宿主机密钥环境变量（`API_KEY`、`TOKEN`、`SECRET` 等），**超时毫秒级清理整棵子孙进程树**（Linux 用 `os.killpg` 杀进程组、Windows 用原生 Win32 Job Object + 文件重定向规避管道死锁），并对产出文件做 SHA-256 哈希绑定。 |
| [`exec_sandbox/container_spec.py`](exec_sandbox/container_spec.py) | **加固 Docker & Apptainer 命令构造器** | 确定性构造安全加固的 `docker run`（`--read-only`、`--cap-drop=ALL`、`--pids-limit`、`--network=none`）与 HPC 无 root 友好的 `apptainer exec`（`--containall`、`--pid`、`--cleanenv`）启动参数。 |

## 快速开始

```bash
# 1. 运行全部单元测试（仅需 Python 3.10+ 标准库，Linux 与 Windows 均已实测通过）
python -m unittest discover -s tests -v

# 2. 运行端到端沙箱演示（密钥剥离、超时杀子进程树、8 路并发端口池分配、容器命令生成）
python scripts/run_sandbox_demo.py
```

## 目录结构

```text
agent-exec-sandbox-mini/
├── exec_sandbox/
│   ├── __init__.py
│   ├── port_pool.py       # 线程安全 + OS socket 复验动态端口池
│   ├── policy.py          # 执行前命令守卫与白名单策略
│   ├── runner.py          # 临时工作区、密钥剥离、进程树清理与 SHA-256 产物绑定
│   └── container_spec.py  # 加固 Docker 与 Apptainer 命令构造器
├── scripts/
│   └── run_sandbox_demo.py
├── tests/
│   └── test_sandbox.py
├── .github/workflows/
│   └── ci.yml             # GitHub Actions 自动化单测与演示流水线
├── pyproject.toml
├── LICENSE
└── README.md
```

## 开源协议

MIT License，详见 [LICENSE](LICENSE)。
