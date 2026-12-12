"""Grouping one ledger by its object and its facet."""

from __future__ import annotations

from . import BANDS, Meter


def build(records, meter=None):
    """Return the lookup table the later stages read."""
    meter = Meter() if meter is None else meter
    buckets = {}
    bands = {name: 0 for name in BANDS}
    facets = {}
    for rec in records:
        meter.spend(2)
        buckets.setdefault(rec["unit"], []).append(rec["id"])
        bands[rec["band"]] += 1
        facets[rec["user"]] = facets.get(rec["user"], 0) + 1
    return {
        "buckets": buckets,
        "bands": bands,
        "facets": facets,
        "count": len(records),
    }
