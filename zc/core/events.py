"""事件：内核向外发的一切观测都走这里，UI / 记录 / 测试都只需要消费事件。"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Event:
    kind: str
    step: int
    data: dict = field(default_factory=dict)

    def __str__(self) -> str:
        extra = " ".join(f"{k}={v!r}" for k, v in self.data.items() if k != "content")
        return f"[{self.step:02d}] {self.kind} {extra}".strip()
