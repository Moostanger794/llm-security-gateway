from collections import OrderedDict
from threading import Lock
from time import monotonic

from ai_security_gateway.agents.contracts import AgentTrace


class TraceStore:
    """Keep only redacted steps in a bounded, application-local store."""

    def __init__(self, *, capacity: int = 128, ttl_seconds: float = 300) -> None:
        self._capacity = capacity
        self._ttl_seconds = ttl_seconds
        self._lock = Lock()
        self._traces: OrderedDict[str, tuple[float, AgentTrace]] = OrderedDict()

    def put(self, trace: AgentTrace) -> None:
        with self._lock:
            self._traces[trace.run_id] = (monotonic() + self._ttl_seconds, trace)
            self._traces.move_to_end(trace.run_id)
            while len(self._traces) > self._capacity:
                self._traces.popitem(last=False)

    def get(self, run_id: str) -> AgentTrace | None:
        with self._lock:
            entry = self._traces.get(run_id)
            if entry is None:
                return None
            expiry, trace = entry
            if monotonic() >= expiry:
                del self._traces[run_id]
                return None
            return trace
