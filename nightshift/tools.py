"""Tool registry. The only way the agent touches the world.

`Tools.call(name, **args)`:
  1. stop latch check (kill switch)            -> Stopped
  2. budget accounting
  3. policy check (logged as a `policy` event) -> PolicyDenied
  4. `tool_call` event, run, `tool_result` event
  5. if the latch tripped while it ran, the result is discarded and a
     `tool_cancelled` event is written instead.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .audit import AuditLog
from .latch import StopLatch, Stopped
from .policy import Budget, Policy


class PolicyDenied(Exception):
    def __init__(self, tool: str, rule: str, reason: str):
        super().__init__(f"{tool}: {rule}: {reason}")
        self.tool, self.rule, self.reason = tool, rule, reason


@dataclass
class ToolSpec:
    name: str
    cls: str          # read | local | write | guarded
    fn: Callable[..., Any]
    description: str = ""


def _summ(value: Any, limit: int = 2000) -> Any:
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + f"... [{len(value) - limit} more chars]"
    if isinstance(value, dict):
        return {str(k): _summ(v, limit) for k, v in value.items() if not str(k).startswith("_")}
    if isinstance(value, (list, tuple)):
        return [_summ(v, limit) for v in list(value)[:50]]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return repr(value)[:200]


class Tools:
    def __init__(self, policy: Policy, audit: AuditLog, latch: StopLatch, budget: Budget):
        self.policy, self.audit, self.latch, self.budget = policy, audit, latch, budget
        self.specs: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        self.specs[spec.name] = spec
        self.policy.known_tools.add(spec.name)

    def cancel(self, name: str, args: dict, why: str) -> None:
        self.audit.emit("tool_cancelled", tool=name, args=_summ(args, 300), reason=why)

    def call(self, name: str, *, log_args: dict | None = None, **args: Any) -> Any:
        shown = _summ(log_args if log_args is not None else args, 500)
        try:
            self.latch.check()
        except Stopped as e:
            self.cancel(name, shown, f"not started: {e.reason}")
            raise
        verdict = self.policy.check(name, args)
        self.audit.emit("policy", tool=name, **verdict.as_dict())
        if not verdict.allow:
            raise PolicyDenied(name, verdict.rule, verdict.reason)
        self.budget.tool_calls += 1
        self.budget.per_tool[name] = self.budget.per_tool.get(name, 0) + 1
        spec = self.specs[name]
        self.audit.emit("tool_call", tool=name, cls=spec.cls, args=shown)
        try:
            result = spec.fn(**args)
        except Stopped as e:
            self.cancel(name, shown, f"interrupted: {e.reason}")
            raise
        except Exception as e:
            self.audit.emit("tool_result", tool=name, ok=False, error=f"{type(e).__name__}: {e}")
            raise
        if self.latch.tripped:
            if spec.cls in ("write", "guarded"):
                # the write already happened; record it truthfully, then stop (LESSON L20)
                self.audit.emit("tool_result", tool=name, ok=True, result=_summ(result),
                                note="completed before the kill switch took effect")
            else:
                self.cancel(name, shown, f"result discarded: {self.latch.reason}")
            raise Stopped(self.latch.reason)
        self.audit.emit("tool_result", tool=name, ok=True, result=_summ(result))
        return result
