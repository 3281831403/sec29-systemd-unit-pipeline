"""Turning one batch state into the published summary."""

from __future__ import annotations

from . import BANDS


def _top(counts):
    """Most frequent facet value; ties break on the name."""
    if not counts:
        return ""
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


def build(state):
    """Return the published summary for one batch state."""
    table = state["index"]
    stats = state["stats"]
    users = {}
    bands = {name: 0 for name in BANDS}
    for rec in state["records"]:
        users[rec["user"]] = users.get(rec["user"], 0) + 1
        bands[rec["band"]] += 1
    return {
        "records": table["count"],
        "units": len(table["buckets"]),
        "refused": sum(stats["refused"].values()),
        "asks": stats["asks"],
        "rows": stats["rows"],
        "bands": bands,
        "users": users,
        "top_user": _top(users),
        "cache": state["keeper"].stats(),
    }


def render(summary):
    """Render the summary as stable text lines."""
    lines = ["records=%d" % summary["records"],
             "units=%d" % summary["units"],
             "refused=%d" % summary["refused"],
             "asks=%d" % summary["asks"],
             "rows=%d" % summary["rows"]]
    for band, count in summary["bands"].items():
        lines.append("band:%s=%d" % (band, count))
    for name in sorted(summary["users"]):
        lines.append("facet:%s=%d" % (name, summary["users"][name]))
    lines.append("top_user=%s" % summary["top_user"])
    cache = summary["cache"]
    lines.append("cache=%d/%d/%d/%d" % (cache["hits"], cache["misses"],
                                              cache["evictions"], cache["held"]))
    return "\n".join(lines)
