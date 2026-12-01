"""Render a self-contained HTML report for one tether run."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .tighten import Grant

TEMPLATE = Path(__file__).with_name("report_template.html")


@dataclass
class Run:
    app: str
    type_name: str
    image: str = "qnx800-qemu-x86_64"
    policy: str = ""
    grants: list[Grant] = field(default_factory=list)
    withheld: list[str] = field(default_factory=list)
    baseline_log: str = ""
    sandboxed_log: str = ""
    denials: list[str] = field(default_factory=list)
    blocked: bool = False
    observed_workload_exit: int | None = None
    enforced_workload_exit: int | None = None
    observed_workload_log: str | None = None
    enforced_workload_log: str | None = None

    @property
    def verification(self) -> str:
        exits = (self.observed_workload_exit, self.enforced_workload_exit)
        if any(code is not None and code != 0 for code in exits):
            return "workload-failed"
        if None in exits:
            return "workload-unrecorded"
        return "denial-recorded" if self.blocked else "denial-unconfirmed"

    def to_json(self) -> str:
        d = asdict(self)
        d["verification"] = self.verification
        before, after = self.observed_workload_log, self.enforced_workload_log
        d["workload_log_comparison"] = (
            "unavailable" if not before or not after else "match" if before == after else "different"
        )
        return json.dumps(d, indent=2)

    @classmethod
    def from_json(cls, text: str) -> Run:
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("expected a run.json object")
        values = {}
        for name in ("app", "type_name", "image", "policy", "baseline_log", "sandboxed_log"):
            if not isinstance(data.get(name), str):
                raise ValueError(f"{name}: expected text")
            values[name] = data[name]
        for name in ("withheld", "denials"):
            items = data.get(name)
            if not isinstance(items, list) or not all(isinstance(item, str) for item in items):
                raise ValueError(f"{name}: expected a list of text entries")
            values[name] = items
        if type(data.get("blocked")) is not bool:
            raise ValueError("blocked: expected true or false")
        values["blocked"] = data["blocked"]
        rows = data.get("grants")
        if not isinstance(rows, list):
            raise ValueError("grants: expected a list")
        values["grants"] = []
        for row in rows:
            if (not isinstance(row, dict) or type(row.get("risk")) is not int
                    or not all(isinstance(row.get(key), str) for key in ("kind", "name", "detail"))):
                raise ValueError("grants: invalid entry")
            values["grants"].append(Grant(row["kind"], row["name"], row["detail"], row["risk"]))
        for prefix in ("observed", "enforced"):
            exit_field, log_field = f"{prefix}_workload_exit", f"{prefix}_workload_log"
            exit_code, log = data.get(exit_field), data.get(log_field)
            if exit_code is not None and type(exit_code) is not int:
                raise ValueError(f"{exit_field}: expected an integer or null")
            if log is not None and not isinstance(log, str):
                raise ValueError(f"{log_field}: expected text or null")
            values[exit_field], values[log_field] = exit_code, log
        return cls(**values)


def render(run: Run, *, replay: bool = False) -> str:
    data = json.dumps(json.loads(run.to_json()), ensure_ascii=True).translate(str.maketrans({
        "<": r"\u003c", ">": r"\u003e", "&": r"\u0026",
    }))
    note = "<p>Replayed from a saved run.json. No new QNX run or evidence authentication was performed.</p>" if replay else ""
    return TEMPLATE.read_text().replace("__REPLAY_NOTE__", note).replace("__RUN_DATA__", data)
