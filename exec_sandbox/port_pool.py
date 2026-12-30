"""Thread-safe, OS-socket-verified dynamic port allocator for concurrent agent rollouts."""

from __future__ import annotations

import socket
import threading
from contextlib import contextmanager
from typing import Dict, Iterator, Optional, Set


class PortExhaustedError(RuntimeError):
    """Raised when no free port is available in the configured pool range."""


def _is_port_bindable(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


class DynamicPortPool:
    """Allocates non-colliding loopback ports across parallel sandboxes."""

    def __init__(self, start_port: int = 20000, end_port: int = 21000, host: str = "127.0.0.1") -> None:
        if start_port < 1024 or end_port <= start_port or end_port > 65535:
            raise ValueError(f"Invalid port range: [{start_port}, {end_port})")
        self.start_port = start_port
        self.end_port = end_port
        self.host = host
        self._lock = threading.Lock()
        self._in_use: Set[int] = set()
        self._leases: Dict[str, int] = {}
        self._cursor = start_port

    def acquire(self, lease_id: str) -> int:
        """Reserve a free, OS-bindable port for `lease_id`."""
        with self._lock:
            if lease_id in self._leases:
                return self._leases[lease_id]
            span = self.end_port - self.start_port
            for offset in range(span):
                cand = self.start_port + ((self._cursor - self.start_port + offset) % span)
                if cand in self._in_use:
                    continue
                if _is_port_bindable(cand, host=self.host):
                    self._in_use.add(cand)
                    self._leases[lease_id] = cand
                    self._cursor = self.start_port + ((cand - self.start_port + 1) % span)
                    return cand
        raise PortExhaustedError(f"No free ports available in [{self.start_port}, {self.end_port})")

    def release(self, lease_id: str) -> Optional[int]:
        """Release and recycle the port held by `lease_id`."""
        with self._lock:
            port = self._leases.pop(lease_id, None)
            if port is not None:
                self._in_use.discard(port)
            return port

    @contextmanager
    def lease(self, lease_id: str) -> Iterator[int]:
        port = self.acquire(lease_id)
        try:
            yield port
        finally:
            self.release(lease_id)

    @property
    def active_count(self) -> int:
        with self._lock:
            return len(self._in_use)
