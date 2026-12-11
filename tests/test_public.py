"""Public checks for the systemd unit hardening ledger.

The export is generated from a fixed seed, so a red case is reproducible.  These
checks pin the contract the counted targets rest on: what a batch reports about
itself, what a bucket holds, how two questions about the same object stay
distinct, that the floor is inclusive, and that the published counters match the
rows actually handed back.
"""

from __future__ import annotations

import json
import random
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from unitd import BAND_AT, BANDS, GROUPS, Meter, index, pipeline  # noqa: E402

PACKAGE = "unitd"
GROUP = "unit"
FACET = "user"
GROUPS_KEY = "units"
FACETS_KEY = "users"
TOP_KEY = "top_user"
SEED = 5
COUNT = 60
BAD = 20
CAPACITY = 2
EXPECTED_KEYS = {
    "records",
    "units",
    "refused",
    "asks",
    "rows",
    "bands",
    "users",
    "top_user",
    "cache",
}


SEP = "|"
FIELDS = ("id", "unit", "exec", "user", "protect", "nnp", "ptmp", "raf", "dyn")
REASONS = ("shape", "id", "unit", "exec", "user", "protect", "nnp", "ptmp", "raf", "dyn")
FACET_VALUES = ("root", "svc", "app", "nobody", "backup", "deploy")

SEP = "|"
CUTS = (55, 32, 14)
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{1,15}$")
UNIT_RE = re.compile(r"^[a-z][a-z0-9-]{2,20}\.(service|socket|timer)$")
PROTECT = ("yes", "no", "off", "strict", "full")
RAF = ("any", "inet", "inet6", "AF_UNSPEC", "-")

def _hardened(rec):
    """Count the hardening switches a unit actually carries."""
    total = 0
    for key, good in (("protect", ("yes", "strict", "full")), ("nnp", ("yes",)),
                      ("ptmp", ("yes",)), ("dyn", ("yes",))):
        if rec[key] in good:
            total += 1
    return total

USERS = ("root", "svc", "app", "nobody", "backup", "deploy")
EXECS = ("/usr/lib/systemd/systemd --user", "/usr/bin/agent --serve",
         "/bin/sh -c '/opt/run.sh --fast'", "/usr/local/bin/collector",
         "/usr/bin/bash -c '/opt/entry.sh'", "/opt/app/bin/main",
         "/usr/sbin/daemon -f", "/bin/sh -c '/opt/hook.sh now'")
PROTECT_VALUES = ("yes", "no", "off", "strict", "full")
RAF_VALUES = ("any", "inet", "inet6", "AF_UNSPEC", "-")

def sample(rng, pos):
    return {
        "unit": GROUPS[pos % len(GROUPS)],
        "exec": rng.choice(EXECS),
        "user": rng.choice(USERS),
        "protect": rng.choice(PROTECT_VALUES),
        "nnp": rng.choice(("yes", "no")),
        "ptmp": rng.choice(("yes", "no")),
        "raf": rng.choice(RAF_VALUES),
        "dyn": rng.choice(("yes", "no")),
    }

def mangle(reason, fields):
    if reason == "shape":
        fields = dict(fields)
        del fields["raf"]
        return fields
    if reason == "id":
        return dict(fields, id="0")
    if reason == "unit":
        return dict(fields, unit="bad_unit")
    if reason == "exec":
        return dict(fields, exec="bin/agent --serve")
    if reason == "user":
        return dict(fields, user="Root User")
    if reason == "protect":
        return dict(fields, protect="sometimes")
    if reason == "nnp":
        return dict(fields, nnp="maybe")
    if reason == "ptmp":
        return dict(fields, ptmp="maybe")
    if reason == "raf":
        return dict(fields, raf="inet4")
    if reason == "dyn":
        return dict(fields, dyn="maybe")
    raise KeyError(reason)


def render(fields):
    return SEP.join(str(fields[name]) for name in FIELDS if name in fields)


def make_lines(seed, count, bad_count):
    rng = random.Random(seed)
    lines = []
    good = count - bad_count
    for pos in range(good):
        fields = sample(rng, pos)
        fields["id"] = str(pos + 1)
        lines.append(render(fields))
    for pos in range(bad_count):
        fields = sample(rng, good + pos)
        fields["id"] = str(good + pos + 1)
        reason = REASONS[pos % len(REASONS)]
        lines.append(render(mangle(reason, fields)))
    return lines


def spec_for(name, band, facet, floor, limit):
    return {GROUP: name, "band": band, "facet": facet,
            "floor": floor, "limit": limit}


def specs_for(seed, count):
    rng = random.Random(seed)
    out = []
    for pos in range(count):
        out.append(spec_for(
            GROUPS[pos % len(GROUPS)],
            rng.choice(BANDS + ("*",)),
            rng.choice(FACET_VALUES + ("*",)),
            rng.choice((0, 1, 2, 3, 5)),
            rng.choice((1, 2, 4, 7)),
        ))
    return out


CUTS = (55, 32, 14)

def ref_band(weight):
    if weight >= CUTS[0]:
        return "critical"
    if weight >= CUTS[1]:
        return "high"
    if weight >= CUTS[2]:
        return "medium"
    return "low"


def ref_score(rec):
    total = 0
    if rec["user"] == "root":
        total += 30
    if rec["protect"] in ("no", "off"):
        total += 22
    if rec["nnp"] != "yes":
        total += 16
    if rec["ptmp"] != "yes":
        total += 12
    if rec["dyn"] != "yes":
        total += 12
    if rec["raf"] in ("any", "AF_UNSPEC", "-"):
        total += 10
    if any(token in rec["exec"] for token in ("sh -c", "bash -c")):
        total += 14
    return total


def ref_parse(lines):
    records = []
    refused = {}
    for raw in lines:
        parts = raw.split(SEP)
        reason = ""
        if len(parts) != 9:
            reason = "shape"
        elif not parts[0].isdigit() or not 1 <= int(parts[0]) <= 999999999:
            reason = "id"
        elif not UNIT_RE.match(parts[1]):
            reason = "unit"
        elif not parts[2].startswith('/'):
            reason = "exec"
        elif not USER_RE.match(parts[3]):
            reason = "user"
        elif parts[4] not in PROTECT:
            reason = "protect"
        elif parts[5] not in ('yes', 'no'):
            reason = "nnp"
        elif parts[6] not in ('yes', 'no'):
            reason = "ptmp"
        elif parts[7] not in RAF:
            reason = "raf"
        elif parts[8] not in ('yes', 'no'):
            reason = "dyn"
        if reason:
            refused[reason] = refused.get(reason, 0) + 1
            continue
        rec = {"id": int(parts[0])}
        rec["unit"] = parts[1]
        rec["exec"] = parts[2]
        rec["user"] = parts[3]
        rec["protect"] = parts[4]
        rec["nnp"] = parts[5]
        rec["ptmp"] = parts[6]
        rec["raf"] = parts[7]
        rec["dyn"] = parts[8]
        rec["weight"] = ref_score(rec)
        rec["band"] = ref_band(rec["weight"])
        records.append(rec)
    return records, refused


def ref_bands(records):
    counts = {name: 0 for name in BANDS}
    for rec in records:
        counts[rec["band"]] += 1
    return counts


def ref_facets(records):
    counts = {}
    for rec in records:
        counts[rec[FACET]] = counts.get(rec[FACET], 0) + 1
    return counts


def ref_top(records):
    counts = ref_facets(records)
    if not counts:
        return ""
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


def row_key(row):
    return (BAND_AT[row['band']], -row['worst'], row['unit'])


def ref_rows(records, spec):
    names = GROUPS if spec[GROUP] == "*" else (spec[GROUP],)
    cells = {}
    for name in names:
        for rec in records:
            if rec[GROUP] != name:
                continue
            if spec["band"] != "*" and rec["band"] != spec["band"]:
                continue
            if spec["facet"] != "*" and rec[FACET] != spec["facet"]:
                continue
            if rec["weight"] < spec["floor"]:
                continue
            cell = cells.get((name, rec["band"]))
            if cell is None:
                cells[(name, rec["band"])] = {GROUP: name, "band": rec["band"],
                                              "hits": 1, "worst": rec["weight"]}
            else:
                cell["hits"] += 1
                if rec["weight"] > cell["worst"]:
                    cell["worst"] = rec["weight"]
    rows = list(cells.values())
    rows.sort(key=row_key)
    return rows[: spec["limit"]]



def rows_of(state, spec):
    answer = pipeline.ask(state, spec)
    assert answer.get("ok") is True, answer
    return answer["rows"]


def test_batch_publishes_its_counters():
    state = pipeline.open_batch(make_lines(SEED, COUNT, BAD), CAPACITY)
    summary = pipeline.summary(state)
    assert set(summary) == EXPECTED_KEYS
    assert summary["records"] == COUNT - BAD
    assert summary["refused"] == BAD
    assert sum(summary[FACETS_KEY].values()) == summary["records"]


def test_bucket_holds_every_id_of_its_object():
    records, _refused = ref_parse(make_lines(SEED, COUNT, BAD))
    table = index.build(records, Meter())
    for name in GROUPS[:4]:
        wanted = sorted(rec["id"] for rec in records if rec[GROUP] == name)
        assert sorted(table["buckets"].get(name, [])) == wanted


def test_two_bands_of_one_object_are_not_merged():
    state = pipeline.open_batch(make_lines(SEED, COUNT, BAD), 2)
    records, _refused = ref_parse(make_lines(SEED, COUNT, BAD))
    name = GROUPS[4]
    first = spec_for(name, BANDS[0], "*", 0, 8)
    second = spec_for(name, BANDS[1], "*", 0, 8)
    assert rows_of(state, first) == ref_rows(records, first)
    assert rows_of(state, second) == ref_rows(records, second)
    assert rows_of(state, first) == ref_rows(records, first)


def test_floor_includes_records_on_the_boundary():
    state = pipeline.open_batch(make_lines(SEED, COUNT, BAD), CAPACITY)
    records, _refused = ref_parse(make_lines(SEED, COUNT, BAD))
    for name in GROUPS[:2]:
        floor = min(rec["weight"] for rec in records if rec[GROUP] == name)
        spec = spec_for(name, "*", "*", floor, 40)
        rows = rows_of(state, spec)
        assert rows == ref_rows(records, spec)
        assert sum(row["hits"] for row in rows) == sum(
            1 for rec in records if rec[GROUP] == name)


def test_published_rows_match_the_answers():
    state = pipeline.open_batch(make_lines(SEED, COUNT, BAD), CAPACITY)
    records, _refused = ref_parse(make_lines(SEED, COUNT, BAD))
    total = 0
    specs = specs_for(SEED, 4)
    for spec in specs:
        rows = rows_of(state, spec)
        assert rows == ref_rows(records, spec)
        total += len(rows)
    summary = pipeline.summary(state)
    assert summary["asks"] == 4
    assert summary["rows"] == total
    assert json.loads(pipeline.dump(state))["count"] == summary["records"]

