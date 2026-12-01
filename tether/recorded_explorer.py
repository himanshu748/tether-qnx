"""Build the static judge replay from the archived QNX report."""
from pathlib import Path
import re
import sys

from .explorer import render_explorer
from .report import Run
from .secpol import parse


def render_archived_explorer(report: str) -> str:
    payload = re.search(r'<script type="application/json" id="run">(.*?)</script>', report, re.S)
    if payload is None:
        raise ValueError("The archived report has no run payload.")
    run = Run.from_json(payload[1])
    return render_explorer(
        parse(run.policy), run.type_name, "Candidate from the archived QNX report", run=run,
    )


if __name__ == "__main__":
    archive, output = Path(sys.argv[1]), Path(sys.argv[2])
    if archive.resolve() == output.resolve() or (output.exists() and archive.samefile(output)):
        sys.exit("Archive and replay output refer to the same file.")
    report = archive.read_text(encoding="utf-8")
    output.write_text(render_archived_explorer(report), encoding="utf-8")
