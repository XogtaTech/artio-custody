#!/usr/bin/env python3
"""
Compare any engine's Parquet output against the fixture oracle.

    python3 tools/compare_oracle.py <case> <parquet_path>

Works for copyparq's Parquet (or any other engine's Parquet): the
comparison is *semantic*, not byte- or type-identical —
  * numerics are compared as decimal.Decimal values, so int-vs-decimal mapping
    differences don't matter;
  * text is compared trimmed of trailing spaces/NULs;
  * structs -> dict, arrays -> list, compared recursively.

Requires: pyarrow (present in any data-engineering environment).
Exit code 0 = match, 1 = mismatch, 2 = usage/error.
"""
import json, os, sys
from decimal import Decimal, InvalidOperation

try:
    import pyarrow.parquet as pq
except ImportError:
    sys.exit("compare_oracle: pyarrow is required (pip install pyarrow)")

TD = os.path.join(os.path.dirname(__file__), "..", "testdata")


def as_decimal(x):
    try:
        return Decimal(str(x))
    except (InvalidOperation, ValueError):
        return None


def eq(got, want):
    """Semantic equality between a decoded Parquet value and an oracle value."""
    if isinstance(want, dict):
        if not isinstance(got, dict):
            return False
        return all(k in got and eq(got[k], v) for k, v in want.items())
    if isinstance(want, list):
        if not isinstance(got, list) or len(got) != len(want):
            return False
        return all(eq(g, w) for g, w in zip(got, want))

    # oracle scaled-decimal or wide-int is a string; numbers are ints
    wd = as_decimal(want) if isinstance(want, (int, str)) else None
    gd = as_decimal(got)
    if wd is not None and gd is not None and _looks_numeric(want):
        return wd == gd

    # text
    if isinstance(want, str):
        return str(got).rstrip(" \x00") == want
    return got == want


def _looks_numeric(want):
    if isinstance(want, int):
        return True
    if isinstance(want, str):
        s = want.lstrip("-")
        return s.replace(".", "", 1).isdigit()
    return False


def rows_from_parquet(path):
    table = pq.read_table(path)
    return table.to_pylist()  # list[dict], structs->dict, lists->list


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    case, parquet_path = sys.argv[1], sys.argv[2]

    exp_path = os.path.join(TD, f"{case}.expected.json")
    if not os.path.exists(exp_path):
        sys.exit(f"compare_oracle: no oracle for case {case!r} at {exp_path}")
    oracle = json.load(open(exp_path))["records"]

    got = rows_from_parquet(parquet_path)
    if len(got) != len(oracle):
        print(f"FAIL {case}: record count got {len(got)} want {len(oracle)}")
        sys.exit(1)

    failures = 0
    for i, (g, w) in enumerate(zip(got, oracle)):
        for field, want in w.items():
            if field not in g:
                print(f"FAIL {case}[{i}]: missing field {field!r}")
                failures += 1
                continue
            if not eq(g[field], want):
                print(f"FAIL {case}[{i}].{field}: got {g[field]!r} want {want!r}")
                failures += 1

    if failures:
        print(f"\n{case}: {failures} mismatch(es)")
        sys.exit(1)
    print(f"PASS {case}: {len(got)} records match oracle")


if __name__ == "__main__":
    main()
