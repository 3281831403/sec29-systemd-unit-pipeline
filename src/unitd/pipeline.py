"""End to end wiring for one systemd unit hardening."""

from __future__ import annotations

import json

from . import Meter
from .cache import Keeper
from . import index as index_mod
from . import ingest as ingest_mod
from . import query as query_mod
from . import report as report_mod

DEFAULT_CAPACITY = 2

FIELDS = ("id", "unit", "exec", "user", "protect", "nnp", "ptmp", "raf", "dyn")

SEP = "|"


def open_batch(lines, capacity=DEFAULT_CAPACITY):
    """Build the state one raw export is read into."""
    meter = Meter()
    records, refused = ingest_mod.read(lines, meter)
    table = index_mod.build(records, meter)
    return {
        "records": records,
        "by_id": {rec["id"]: rec for rec in records},
        "index": table,
        "keeper": Keeper(capacity),
        "meter": meter,
        "stats": {"lines": len(lines), "records": len(records),
                  "refused": refused, "asks": 0, "served": 0, "rows": 0},
    }


def ask(state, spec):
    """Answer one question; a refused question touches nothing."""
    ok, why = query_mod.check(spec)
    if not ok:
        return {"ok": False, "reason": why, "rows": []}
    rows = query_mod.run(state, spec, state["meter"])
    state["stats"]["asks"] += 1
    state["stats"]["served"] += 1
    state["stats"]["rows"] += len(rows)
    return {"ok": True, "reason": "", "rows": rows}


def summary(state):
    """Return the batch summary for one state."""
    return report_mod.build(state)


def text(state):
    """Return the rendered summary for one state."""
    return report_mod.render(report_mod.build(state))


def dump(state):
    """Serialise the batch."""
    bands = {}
    users = {}
    for rec in state["records"]:
        bands[rec["band"]] = bands.get(rec["band"], 0) + 1
        users[rec["user"]] = users.get(rec["user"], 0) + 1
    payload = {
        "count": state["index"]["count"],
        "bands": bands,
        "users": users,
        "records": [SEP.join(str(rec[name]) for name in FIELDS)
                    for rec in state["records"]],
    }
    return json.dumps(payload, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")
