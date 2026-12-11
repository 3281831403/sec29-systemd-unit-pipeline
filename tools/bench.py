"""Bench for sec29-systemd-unit-pipeline: every target next to its threshold.

Run from the repo root:  python tools/bench.py
"""

from __future__ import annotations

import json
import random
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / "src"))

from unitd import BAND_AT, BANDS, GROUPS, pipeline  # noqa: E402

PACKAGE = "unitd"
GROUP = "unit"
FACET = "user"
GROUPS_KEY = "units"
FACETS_KEY = "users"
TOP_KEY = "top_user"
SEED = 7
LARGE_SEED = 17
ASK_SEED = 31
CORPUS = 240
BAD = 20
ASKS = 22
CAPACITY = 2
LARGE_CORPUS = 2400
LARGE_BAD = 200
LARGE_ASKS = 200
BUDGET_INTAKE = 749
BUDGET_ASKS = 267
BUDGET_NARROW = 13
BUDGET_INTAKE_LARGE = 7481
BUDGET_ASKS_LARGE = 25653
CAP_BYTES = 19060
CAP_BYTES_LARGE = 191745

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



def mark(value, limit):
    return "ok" if value <= limit else "over"


def main():
    lines = make_lines(SEED, CORPUS, BAD)
    state = pipeline.open_batch(lines, CAPACITY)
    records, refused = ref_parse(lines)
    intake = state["meter"].units
    specs = specs_for(ASK_SEED, ASKS)
    wrong = 0
    for spec in specs:
        answer = pipeline.ask(state, spec)
        if answer["rows"] != ref_rows(records, spec):
            wrong += 1
    ask_units = state["meter"].units - intake
    narrow = pipeline.open_batch(list(lines), CAPACITY)
    floor = narrow["meter"].units
    pipeline.ask(narrow, spec_for(GROUPS[3], "*", "*", 0, 1))
    narrow_units = narrow["meter"].units - floor
    data = pipeline.dump(state)
    summary = pipeline.summary(state)
    seen = []
    for capacity in (0, 1, 3):
        probe = pipeline.open_batch(list(lines), capacity)
        seen.append([pipeline.ask(probe, spec)["rows"] for spec in specs[:4]])
    expected = [ref_rows(records, spec) for spec in specs[:4]]
    stable = seen[0] == seen[1] == seen[2] == expected
    again = pipeline.open_batch(list(lines), CAPACITY)
    plain = pipeline.dump(again)
    for spec in specs[:6]:
        pipeline.ask(again, spec)
    payload = json.loads(data)
    canonical = set(payload) == {"count", "bands", FACETS_KEY, "records"}
    ordered = (list(payload.get("bands", {})) == sorted(payload.get("bands", {}))
               and list(payload.get(FACETS_KEY, {})) == sorted(payload.get(FACETS_KEY, {})))
    settled = pipeline.dump(again) == plain and canonical and ordered
    large_lines = make_lines(LARGE_SEED, LARGE_CORPUS, LARGE_BAD)
    large = pipeline.open_batch(large_lines, CAPACITY)
    large_intake = large["meter"].units
    for spec in specs_for(ASK_SEED, LARGE_ASKS):
        pipeline.ask(large, spec)
    large_ask_units = large["meter"].units - large_intake
    large_bytes = len(pipeline.dump(large))
    print("sec29-systemd-unit-pipeline bench")
    print("lines=%d bad=%d accepted=%d refused=%d"
          % (len(lines), BAD, len(records), sum(refused.values())))
    print("intake=%d  cap=%d  %s" % (intake, BUDGET_INTAKE, mark(intake, BUDGET_INTAKE)))
    print("asks=%d  cap=%d  %s" % (ask_units, BUDGET_ASKS, mark(ask_units, BUDGET_ASKS)))
    print("narrow=%d  cap=%d  %s"
          % (narrow_units, BUDGET_NARROW, mark(narrow_units, BUDGET_NARROW)))
    print("dump=%d  cap=%d  %s" % (len(data), CAP_BYTES, mark(len(data), CAP_BYTES)))
    print("accuracy=%d/%d questions" % (ASKS - wrong, ASKS))
    print("consistency=%s" % ("ok" if stable else "bad"))
    print("determinism=%s" % ("ok" if settled else "bad"))
    print("summary_keys=%d/%d" % (len(summary), 9))
    print("large_intake=%d  cap=%d  %s"
          % (large_intake, BUDGET_INTAKE_LARGE, mark(large_intake, BUDGET_INTAKE_LARGE)))
    print("large_asks=%d  cap=%d  %s"
          % (large_ask_units, BUDGET_ASKS_LARGE, mark(large_ask_units, BUDGET_ASKS_LARGE)))
    print("large_dump=%d  cap=%d  %s"
          % (large_bytes, CAP_BYTES_LARGE, mark(large_bytes, CAP_BYTES_LARGE)))
    print("dump_keys=%s" % sorted(json.loads(data)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
