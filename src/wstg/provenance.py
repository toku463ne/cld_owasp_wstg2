"""Which evidence versions a Tools-tab probe read, and whether they are still the newest.

A probe started from the Tools tab gets the evidence it reads as resolved version
folders in its argv (`.../<target>/<evidence id>/vNNNN`, for example har-browse).
`from_argv` records those versions when the probe starts (in its state.json); the
result added to an evidence carries them on its item (`Item.inputs`), so the
evidence page and the stale lists can say "made from har-browse v3 (now v4)".
Display only: running a probe again stays the tester's choice.
"""

from __future__ import annotations

import re
from pathlib import Path

from .config import Config

_VERSION_RE = re.compile(r"v(\d{4,})")


def from_argv(cfg: Config, argv: list[str]) -> dict[str, dict]:
    """{evidence id: {owner, version}} for every argument that is (a path inside) a
    version folder of the evidence root."""
    root = cfg.evidence_root.resolve()
    out: dict[str, dict] = {}
    for a in argv:
        if not a or "/" not in a:
            continue
        try:
            parts = Path(a).resolve().relative_to(root).parts
        except (ValueError, OSError):
            continue
        if len(parts) >= 3 and (m := _VERSION_RE.fullmatch(parts[2])):
            out[parts[1]] = {"owner": parts[0], "version": int(m.group(1))}
    return out


def outdated(store, inputs: dict | None) -> list[dict]:
    """The recorded inputs that have a newer complete version now:
    [{id, owner, used, now}], in id order."""
    rows = []
    for eid, r in sorted((inputs or {}).items()):
        if not isinstance(r, dict) or not r.get("owner"):
            continue
        cur = store.load(r["owner"], eid)
        if cur is not None and cur.version != r.get("version"):
            rows.append({"id": eid, "owner": r["owner"], "used": r.get("version"), "now": cur.version})
    return rows


def outdated_results(store, cat, target) -> list[dict]:
    """Tools-tab probe results of `target` whose newest result (the last item that records
    its inputs) was made from an older input: [{evidence, caption, outdated}]. Covers manual
    evidence and the Active probes (level active), which also run from the Tools tab and
    record item-level inputs; auto recon evidence records its inputs at the version level and
    is checked with `runner.stale_inputs` instead."""
    out = []
    for eid, ev in sorted(cat.evidence.items()):
        if ev.target_type != target.type or not (ev.kind == "manual" or ev.level == "active"):
            continue
        v = store.load(target.name, eid)
        last = next((it for it in reversed(v.items) if it.inputs), None) if v else None
        rows = outdated(store, last.inputs) if last else []
        if rows:
            out.append({"evidence": eid, "caption": last.caption, "outdated": rows})
    return out
