"""Reading one raw systemd unit hardening export line by line.

A line that fails any check is refused with one reason code and never
reaches the ledger; the remaining fields are copied as they arrived and
the risk weight is summed from the attribute rules.
"""

from __future__ import annotations

import re

from . import Meter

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

def _refuse(parts):
    if len(parts) != 9:
        return "shape"
    elif not parts[0].isdigit() or not 1 <= int(parts[0]) <= 999999999:
        return "id"
    elif not UNIT_RE.match(parts[1]):
        return "unit"
    elif not parts[2].startswith('/'):
        return "exec"
    elif not USER_RE.match(parts[3]):
        return "user"
    elif parts[4] not in PROTECT:
        return "protect"
    elif parts[5] not in ('yes', 'no'):
        return "nnp"
    elif parts[6] not in ('yes', 'no'):
        return "ptmp"
    elif parts[7] not in RAF:
        return "raf"
    elif parts[8] not in ('yes', 'no'):
        return "dyn"
    return ""


def _band(weight):
    critical, high, medium = CUTS
    if weight >= critical:
        return "critical"
    if weight >= high:
        return "high"
    if weight >= medium:
        return "medium"
    return "low"

SCORING = (
    (30, lambda rec: rec["user"] == "root"),
    (22, lambda rec: rec["protect"] in ("no", "off")),
    (16, lambda rec: rec["nnp"] != "yes"),
    (12, lambda rec: rec["ptmp"] != "yes"),
    (12, lambda rec: rec["dyn"] != "yes"),
    (10, lambda rec: rec["raf"] in ("any", "AF_UNSPEC", "-")),
    (14, lambda rec: any(token in rec["exec"] for token in ("sh -c", "bash -c"))),
)


def _score(rec):
    total = 0
    for points, hit in SCORING:
        if hit(rec):
            total += points
    return total


def _shape(parts):
    rec = {"id": int(parts[0])}
    rec["unit"] = parts[1]
    rec["exec"] = parts[2]
    rec["user"] = parts[3]
    rec["protect"] = parts[4]
    rec["nnp"] = parts[5]
    rec["ptmp"] = parts[6]
    rec["raf"] = parts[7]
    rec["dyn"] = parts[8]
    return rec


def read(lines, meter=None):
    """Parse one export into records plus a refusal tally."""
    meter = Meter() if meter is None else meter
    records = []
    refused = {}
    for raw in lines:
        meter.spend(1)
        parts = raw.split(SEP)
        why = _refuse(parts)
        if why:
            refused[why] = refused.get(why, 0) + 1
            continue
        rec = _shape(parts)
        rec["weight"] = _score(rec)
        rec["band"] = _band(rec["weight"])
        records.append(rec)
    return records, refused
