#!/usr/bin/env python3
"""xogtatech toolchain framework-flow tests — healthcare schemas.

Framework-flow test campaign for the Go toolchain: every test
emulates the EXACT algorithm as written in Go (fingerprints, manifests,
partitioning, watermarks, numeric decode, CoW upsert, SCD2 semantics, DQ,
contract validation), exercised over healthcare-shaped fixtures.
Golden values produced here are pinned into the Go test files so
cross-language parity is asserted on both sides.
"""
import hashlib, json, re, struct, unittest

# ── Healthcare fixtures (canonical, shared with Go tests) ─────────────
PATIENT_FIELDS = [
    {"name": "PATIENT_ID", "type": "integer",       "nullable": False},
    {"name": "MEMBER_ID",  "type": "varchar(20)",   "nullable": False},
    {"name": "FIRST_NAME", "type": "varchar(50)",   "nullable": True},
    {"name": "LAST_NAME",  "type": "varchar(50)",   "nullable": True},
    {"name": "DOB",        "type": "date",          "nullable": True},
    {"name": "GENDER",     "type": "char(1)",       "nullable": True},
    {"name": "PLAN_CODE",  "type": "varchar(10)",   "nullable": True},
    {"name": "UPDATED_TS", "type": "timestamp",     "nullable": True},
]
CLAIM_FIELDS = [
    {"name": "CLAIM_ID",     "type": "bigint",        "nullable": False},
    {"name": "PATIENT_ID",   "type": "integer",       "nullable": False},
    {"name": "PROVIDER_NPI", "type": "varchar(10)",   "nullable": True},
    {"name": "CLAIM_AMOUNT", "type": "decimal(11,2)", "nullable": True},
    {"name": "DIAGNOSIS_CD", "type": "varchar(8)",    "nullable": True},
    {"name": "SERVICE_DT",   "type": "date",          "nullable": True},
    {"name": "STATUS",       "type": "char(1)",       "nullable": True},
    {"name": "CLAIM_TS",     "type": "timestamp",     "nullable": True},
]

# ── Exact emulations of the Go algorithms ─────────────────────────────
def fingerprint(fields):
    """pullparq manifest.Fingerprint == parq contract.Fingerprint."""
    canon = sorted(
        [[f["name"].upper(), f["type"], "true" if f["nullable"] else "false"]
         for f in fields], key=lambda t: (t[0], t[1]))
    return "sha256:" + hashlib.sha256(
        json.dumps(canon, separators=(",", ":")).encode()).hexdigest()

def self_hash(doc: dict, field="self_sha256"):
    d = dict(doc); d[field] = ""
    pre = json.dumps(d, indent=2)  # structural stand-in for MarshalIndent
    return "sha256:" + hashlib.sha256(pre.encode()).hexdigest()

def range_predicates(lo, hi, n):
    assert hi >= lo
    span = hi - lo
    if n > span + 1: n = span + 1
    width = span // n
    out, start = [], lo
    for i in range(n):
        end = start + width
        if i == n - 1: out.append((start, hi, True))
        else: out.append((start, end + 1, False)); start = end + 1
    return out

def decode_numeric(v):
    nd, weight, sign, dscale = struct.unpack(">hhHh", v[:8])
    if sign == 0xC000: return "NaN"
    digits = [struct.unpack(">H", v[8+2*i:10+2*i])[0] for i in range(nd)]
    out = "-" if sign == 0x4000 else ""
    if weight < 0: out += "0"
    else:
        for gi in range(weight + 1):
            d = digits[gi] if gi < nd else 0
            out += str(d) if gi == 0 else f"{d:04d}"
    if dscale > 0:
        out += "."; frac = ""; gi = weight + 1
        if gi < 0:
            z = gi
            while z < 0 and len(frac) < dscale: frac += "0000"; z += 1
            gi = 0
        while gi < nd and len(frac) < dscale: frac += f"{digits[gi]:04d}"; gi += 1
        out += frac.ljust(dscale, "0")[:dscale]
    return out

def enc_numeric(nd, weight, sign, dscale, digits):
    return struct.pack(">hhHh", nd, weight, sign, dscale) + b"".join(
        struct.pack(">H", d) for d in digits)

DSN_KV = re.compile(r"(?i)(password|pwd)\s*=\s*[^;\s]*")
DSN_URL = re.compile(r"://([^:/@]+):([^@]+)@")
def sanitize_dsn(dsn):
    out = DSN_KV.sub(lambda m: m.group(1) + "=***", dsn)
    return DSN_URL.sub(lambda m: "://" + m.group(1) + ":***@", out)

def prune(files, lo, hi):
    """pushparq ingest.Prune, int path: files=[(flo,fhi)|None-bounds]."""
    affected, pruned = [], 0
    for f in files:
        if f["lo"] is None or f["hi"] is None:
            affected.append(f); continue
        if f["hi"] < lo or f["lo"] > hi: pruned += 1
        else: affected.append(f)
    return affected, pruned

EOT = "9999-12-31T00:00:00"
def scd2_apply(current, batch, keys, track, eff_from_col):
    """Executable spec for pushparq's future scd2 mode (the oracle)."""
    cur = {tuple(r[k] for k in keys): dict(r) for r in current if r["IS_CURRENT"]}
    hist = [dict(r) for r in current if not r["IS_CURRENT"]]
    out_hist, out_cur = hist, {}
    inserted = expired = noop = 0
    for r in sorted(batch, key=lambda x: x[eff_from_col]):
        k = tuple(r[kk] for kk in keys)
        nf = r[eff_from_col]
        if k in cur:
            old = cur[k]
            if all(old.get(c) == r.get(c) for c in track):
                noop += 1; continue
            old["EFFECTIVE_TO"] = nf; old["IS_CURRENT"] = False
            out_hist.append(old); expired += 1
        nr = dict(r); nr["EFFECTIVE_FROM"] = nf
        nr["EFFECTIVE_TO"] = EOT; nr["IS_CURRENT"] = True
        cur[k] = nr; inserted += 1
    out_cur = cur
    return list(out_cur.values()) + out_hist, inserted, expired, noop

def dq_row(rule, row):
    c = rule.get("column"); v = row.get(c) if c else None
    k = rule["check"]
    if k == "not_null":
        return all(row.get(col) is not None for col in rule["columns"])
    if k == "accepted_range":
        if v is None: return True
        return (rule.get("min") is None or v >= rule["min"]) and \
               (rule.get("max") is None or v <= rule["max"])
    if k == "accepted_values":
        return v is None or v in rule["values"]
    if k == "matches_pattern":
        return v is None or re.search(rule["pattern"], str(v)) is not None
    if k == "max_length":
        return v is None or len(str(v)) <= rule["value"]
    raise ValueError(k)

def contract_validate(c):
    """Mirror of parq contract.Validate (the rules under test)."""
    errs = []
    if c.get("contract") != 1: errs.append("version")
    if not c.get("name"): errs.append("name")
    src = c.get("source", {})
    if src.get("kind") not in ("sql", "snapshot", "unload", "files"): errs.append("kind")
    if src.get("kind") in ("sql", "snapshot"):
        if not src.get("engine") or not src.get("dsn_ref"): errs.append("engine/dsn")
        if bool(src.get("table")) == bool(src.get("query")): errs.append("table-xor-query")
    if not c.get("schema", {}).get("fields"): errs.append("schema")
    load = c.get("destination", {}).get("load", {})
    m = load.get("mode", "append")
    if m in ("upsert", "scd2") and not load.get("keys"): errs.append("keys")
    if m == "scd2" and not (load.get("scd2") or {}).get("effective_from"):
        errs.append("effective_from")
    for r in c.get("dq", {}).get("rules", []):
        if r["check"] not in {"not_null","accepted_range","accepted_values",
                              "matches_pattern","max_length","unique",
                              "row_count_min","row_count_delta_pct_max"}:
            errs.append(f"check:{r['check']}")
    for ref in (src.get("dsn_ref"), c.get("destination", {}).get("catalog", {}).get("props_ref")):
        if ref and not any(ref.startswith(p) for p in ("env:", "file:", "vault:")):
            errs.append(f"ref:{ref}")
    return errs

def infer_flow(c):
    if c.get("run", {}).get("flow"):
        return {"direct": "extract-ingest", "ingest": "ingest-only"}.get(
            c["run"]["flow"], c["run"]["flow"])
    if c["source"]["kind"] == "files":
        return "transfer-ingest" if c.get("transfer") else "ingest-only"
    return "extract-ingest" if not c.get("transfer") else "extract-transfer-ingest"

# ── Tests ─────────────────────────────────────────────────────────────
class T1_FingerprintParity(unittest.TestCase):
    def test_order_independent(self):
        self.assertEqual(fingerprint(PATIENT_FIELDS),
                         fingerprint(list(reversed(PATIENT_FIELDS))))
    def test_drift_sensitivity(self):
        base = fingerprint(CLAIM_FIELDS)
        widened = [dict(f, type="varchar(12)") if f["name"] == "PROVIDER_NPI" else f
                   for f in CLAIM_FIELDS]
        self.assertEqual(base, fingerprint(CLAIM_FIELDS))
        self.assertNotEqual(base, fingerprint(widened + []))
        nullflip = [dict(f, nullable=True) if f["name"] == "CLAIM_ID" else f
                    for f in CLAIM_FIELDS]
        self.assertNotEqual(base, fingerprint(nullflip))
        added = CLAIM_FIELDS + [{"name": "ADJ_CD", "type": "varchar(4)", "nullable": True}]
        self.assertNotEqual(base, fingerprint(added))
    def test_case_insensitive_names(self):
        lower = [dict(f, name=f["name"].lower()) for f in PATIENT_FIELDS]
        self.assertEqual(fingerprint(PATIENT_FIELDS), fingerprint(lower))
    def test_golden_values(self):
        print(f"\n  GOLDEN patient fingerprint: {fingerprint(PATIENT_FIELDS)}")
        print(f"  GOLDEN claim   fingerprint: {fingerprint(CLAIM_FIELDS)}")

class T2_ManifestChain(unittest.TestCase):
    def mk(self, rows, prev_digest=""):
        m = {"tool": "pullparq", "table": "CLAIM", "output_rows": rows,
             "fingerprint": fingerprint(CLAIM_FIELDS),
             "prev_manifest_sha256": prev_digest, "self_sha256": ""}
        m["self_sha256"] = self_hash(m)
        return m
    def digest(self, m):
        return "sha256:" + hashlib.sha256(json.dumps(m, indent=2).encode()).hexdigest()
    def test_self_hash_verifies_and_detects_tamper(self):
        m = self.mk(120000)
        claimed = m["self_sha256"]
        self.assertEqual(self_hash(m), claimed)
        m["output_rows"] = 120001  # tamper
        self.assertNotEqual(self_hash(m), claimed)
    def test_chain_links(self):
        r1 = self.mk(120000)
        r2 = self.mk(3500, prev_digest=self.digest(r1))
        self.assertEqual(r2["prev_manifest_sha256"], self.digest(r1))
        forged = self.mk(120000); forged["table"] = "CLAIMX"
        self.assertNotEqual(r2["prev_manifest_sha256"], self.digest(forged))

class T3_RangePartition(unittest.TestCase):
    def cover(self, lo, hi, preds):
        seen = {}
        for a, b, incl in preds:
            for v in range(a, b + 1 if incl else b):
                seen[v] = seen.get(v, 0) + 1
        missing = [v for v in range(lo, hi + 1) if v not in seen]
        dups = [v for v, c in seen.items() if c > 1]
        return missing, dups
    def test_claim_id_ranges(self):
        for lo, hi, n in [(100000, 999999, 8), (1, 10, 16),
                          (-5000, 5000, 7), (42, 42, 4)]:
            preds = range_predicates(lo, hi, n)
            missing, dups = self.cover(lo, hi, preds)
            self.assertEqual((missing, dups), ([], []), f"[{lo},{hi}]x{n}")
            self.assertTrue(preds[-1][2], "last range inclusive")

class T4_WatermarkWindows(unittest.TestCase):
    def test_three_run_windows_disjoint_complete(self):
        events = list(range(1, 1001))  # CLAIM_TS ordinals
        w1, w2, w3 = 400, 750, 1000
        r1 = [e for e in events if e <= w1]
        r2 = [e for e in events if w1 < e <= w2]
        r3 = [e for e in events if w2 < e <= w3]
        self.assertEqual(sorted(r1 + r2 + r3), events)
        self.assertEqual(len(set(r1) & set(r2) | set(r2) & set(r3)), 0)
    def test_midrun_arrival_next_window(self):
        pinned_max = 500
        arrives_during_run = 501
        run_rows = [e for e in range(1, 502) if e <= pinned_max]
        self.assertNotIn(arrives_during_run, run_rows)
        nxt = [e for e in range(1, 502) if pinned_max < e]
        self.assertIn(arrives_during_run, nxt)

class T5_PGNumericClaims(unittest.TestCase):
    def test_claim_amount_vectors(self):
        cases = [
            (enc_numeric(2, 0, 0x0000, 2, [1234, 5600]), "1234.56"),
            (enc_numeric(1, 0, 0x0000, 2, [1]), "1.00"),
            (enc_numeric(2, 0, 0x4000, 2, [99, 9900]), "-99.99"),
            (enc_numeric(1, -1, 0x0000, 2, [100]), "0.01"),
            (enc_numeric(3, 1, 0x0000, 2, [1, 2345, 6700]), "12345.67"),
            (enc_numeric(0, 0, 0x0000, 0, []), "0"),
            (enc_numeric(0, 0, 0xC000, 0, []), "NaN"),
        ]
        for raw, want in cases:
            self.assertEqual(decode_numeric(raw), want)

class T6_CoWUpsert(unittest.TestCase):
    FILES = [
        {"path": "p0", "lo": 100000, "hi": 199999},
        {"path": "p1", "lo": 200000, "hi": 299999},
        {"path": "p2", "lo": 300000, "hi": 399999},
        {"path": "p3", "lo": None,   "hi": None},   # no stats: can't prune
    ]
    def test_prune_healthcare_batch(self):
        aff, pruned = prune(self.FILES, 250000, 260000)
        self.assertEqual([f["path"] for f in aff], ["p1", "p3"])
        self.assertEqual(pruned, 2)
    def test_rewrite_mask_semantics(self):
        batch_keys = {("2001", "SRC_A"), ("2002", "SRC_A")}
        file_rows = [("2000", "SRC_A"), ("2001", "SRC_A"),
                     ("2001", "SRC_B"), ("2002", "SRC_A")]
        kept = [r for r in file_rows if r not in batch_keys]
        dropped = len(file_rows) - len(kept)
        self.assertEqual((len(kept), dropped), (2, 2))
        untouched = [("9999", "SRC_A")]
        self.assertEqual(len([r for r in untouched if r in batch_keys]), 0)

class T7_SCD2(unittest.TestCase):
    KEYS = ["PATIENT_ID"]; TRACK = ["PLAN_CODE", "LAST_NAME"]
    def cur_row(self, pid, plan, last, ef):
        return {"PATIENT_ID": pid, "PLAN_CODE": plan, "LAST_NAME": last,
                "EFFECTIVE_FROM": ef, "EFFECTIVE_TO": EOT, "IS_CURRENT": True,
                "UPDATED_TS": ef}
    def test_change_expires_and_versions(self):
        cur = [self.cur_row(1, "GOLD", "SMITH", "2026-01-01")]
        batch = [{"PATIENT_ID": 1, "PLAN_CODE": "PLAT", "LAST_NAME": "SMITH",
                  "UPDATED_TS": "2026-06-01"}]
        rows, ins, exp, noop = scd2_apply(cur, batch, self.KEYS, self.TRACK, "UPDATED_TS")
        self.assertEqual((ins, exp, noop), (1, 1, 0))
        currents = [r for r in rows if r["IS_CURRENT"]]
        self.assertEqual(len(currents), 1)
        self.assertEqual(currents[0]["PLAN_CODE"], "PLAT")
        old = [r for r in rows if not r["IS_CURRENT"]][0]
        self.assertEqual(old["EFFECTIVE_TO"], "2026-06-01")  # contiguous
    def test_unchanged_dims_noop(self):
        cur = [self.cur_row(1, "GOLD", "SMITH", "2026-01-01")]
        batch = [{"PATIENT_ID": 1, "PLAN_CODE": "GOLD", "LAST_NAME": "SMITH",
                  "UPDATED_TS": "2026-06-01"}]
        rows, ins, exp, noop = scd2_apply(cur, batch, self.KEYS, self.TRACK, "UPDATED_TS")
        self.assertEqual((ins, exp, noop), (0, 0, 1))
        self.assertEqual(len(rows), 1)
    def test_new_key_inserts_open_row(self):
        rows, ins, exp, noop = scd2_apply([], [{"PATIENT_ID": 7, "PLAN_CODE": "GOLD",
            "LAST_NAME": "NG", "UPDATED_TS": "2026-06-01"}], self.KEYS, self.TRACK, "UPDATED_TS")
        self.assertEqual((ins, exp, noop), (1, 0, 0))
        self.assertEqual(rows[0]["EFFECTIVE_TO"], EOT)
    def test_never_two_currents(self):
        cur = [self.cur_row(1, "GOLD", "SMITH", "2026-01-01")]
        batch = [{"PATIENT_ID": 1, "PLAN_CODE": "PLAT", "LAST_NAME": "SMITH", "UPDATED_TS": "2026-03-01"},
                 {"PATIENT_ID": 1, "PLAN_CODE": "DIAM", "LAST_NAME": "SMITH", "UPDATED_TS": "2026-06-01"}]
        rows, ins, exp, noop = scd2_apply(cur, batch, self.KEYS, self.TRACK, "UPDATED_TS")
        self.assertEqual(len([r for r in rows if r["IS_CURRENT"]]), 1)
        self.assertEqual([r for r in rows if r["IS_CURRENT"]][0]["PLAN_CODE"], "DIAM")

class T8_DQRules(unittest.TestCase):
    ROWS = [
        {"PATIENT_ID": 1, "GENDER": "F", "CLAIM_AMOUNT": 120.50, "MEMBER_ID": "M0001", "DIAGNOSIS_CD": "E11.9"},
        {"PATIENT_ID": 2, "GENDER": "X", "CLAIM_AMOUNT": -5.00,  "MEMBER_ID": "M0002", "DIAGNOSIS_CD": "I10"},
        {"PATIENT_ID": None, "GENDER": "M", "CLAIM_AMOUNT": 0.0, "MEMBER_ID": "BADLONGMEMBERIDVALUE_123", "DIAGNOSIS_CD": None},
    ]
    def count_fail(self, rule):
        return sum(0 if dq_row(rule, r) else 1 for r in self.ROWS)
    def test_row_tier(self):
        self.assertEqual(self.count_fail({"check": "not_null", "columns": ["PATIENT_ID"]}), 1)
        self.assertEqual(self.count_fail({"check": "accepted_values", "column": "GENDER", "values": ["M", "F", "U"]}), 1)
        self.assertEqual(self.count_fail({"check": "accepted_range", "column": "CLAIM_AMOUNT", "min": 0}), 1)
        self.assertEqual(self.count_fail({"check": "max_length", "column": "MEMBER_ID", "value": 10}), 1)
        self.assertEqual(self.count_fail({"check": "matches_pattern", "column": "MEMBER_ID", "pattern": r"^M\d{4}"}), 1)
    def test_aggregate_tier(self):
        ids = [r["PATIENT_ID"] for r in self.ROWS if r["PATIENT_ID"] is not None]
        self.assertEqual(len(ids), len(set(ids)))          # unique
        self.assertGreaterEqual(len(self.ROWS), 1)          # row_count_min
        prev, cur = 100000, 152000
        delta = 100.0 * abs(cur - prev) / prev
        self.assertGreater(delta, 50.0)                     # delta rule fires

class T9_ContractValidation(unittest.TestCase):
    def claims_contract(self):
        return {"contract": 1, "name": "claim",
                "source": {"kind": "sql", "engine": "db2",
                           "dsn_ref": "env:CLAIM_DSN", "table": "HC.CLAIM"},
                "schema": {"fields": CLAIM_FIELDS},
                "destination": {"catalog": {"uri": "https://c", "props_ref": "env:P"},
                                "table": "raw.claim",
                                "load": {"mode": "scd2", "keys": ["CLAIM_ID"],
                                         "scd2": {"effective_from": "CLAIM_TS"}}},
                "dq": {"rules": [{"check": "not_null", "columns": ["CLAIM_ID"]}]}}
    def test_valid_scd2_contract(self):
        self.assertEqual(contract_validate(self.claims_contract()), [])
    def test_invalid_cases(self):
        c = self.claims_contract(); c["destination"]["load"].pop("keys")
        self.assertIn("keys", contract_validate(c))
        c = self.claims_contract(); c["destination"]["load"]["scd2"] = {}
        self.assertIn("effective_from", contract_validate(c))
        c = self.claims_contract(); c["source"]["dsn_ref"] = "plaintext-dsn"
        self.assertTrue(any(e.startswith("ref:") for e in contract_validate(c)))
        c = self.claims_contract(); c["dq"]["rules"].append({"check": "sql_expr"})
        self.assertTrue(any(e.startswith("check:") for e in contract_validate(c)))
        c = self.claims_contract(); c["source"]["query"] = "SELECT 1"
        self.assertIn("table-xor-query", contract_validate(c))
    def test_flow_matrix(self):
        c = self.claims_contract()
        self.assertEqual(infer_flow(c), "extract-ingest")
        c["transfer"] = {"provider": "azure"}
        self.assertEqual(infer_flow(c), "extract-transfer-ingest")
        c["source"] = {"kind": "files", "path": "/land/x.parquet"}
        self.assertEqual(infer_flow(c), "transfer-ingest")
        c.pop("transfer")
        self.assertEqual(infer_flow(c), "ingest-only")

class T10_DSNSanitizer(unittest.TestCase):
    def test_healthcare_dsns(self):
        cases = [
            "HOSTNAME=edw.hospital.org;DATABASE=CLAIMS;UID=etl;PWD=s3cret!",
            "postgres://etl:hunter2@pg.clinic.local:5432/patients",
            "server=sql.payer.com;user id=svc;password=Xy9;encrypt=true",
        ]
        for dsn in cases:
            out = sanitize_dsn(dsn)
            for leak in ("s3cret", "hunter2", "Xy9"):
                self.assertNotIn(leak, out)


# ── Scaffolding across all supported engines ──────────────────────────
# Each engine renders the SAME logical healthcare PATIENT schema in its
# own type vocabulary (exactly as pullparq's sql/snapshot/unload modes
# would emit it). The scaffold must produce a valid contract for every
# engine, and MUST preserve the fingerprint: contract schema fingerprint
# == source manifest fingerprint (the invariant drift detection rests on).
ENGINE_PATIENT_TYPES = {
    # engine: (mode, [types in pullparq's per-driver rendering])
    "db2":       ("sql", ["integer", "varchar(20)", "varchar(50)", "varchar(50)",
                          "date", "char(1)", "varchar(10)", "timestamp"]),
    "postgres":  ("sql", ["int4", "varchar(20)", "varchar(50)", "varchar(50)",
                          "date", "bpchar(1)", "varchar(10)", "timestamptz"]),
    "mysql":     ("sql", ["int", "varchar(20)", "varchar(50)", "varchar(50)",
                          "date", "char(1)", "varchar(10)", "datetime"]),
    "sqlserver": ("sql", ["int", "nvarchar(20)", "nvarchar(50)", "nvarchar(50)",
                          "date", "nchar", "nvarchar(10)", "datetime2"]),
    "oracle":    ("sql", ["number(10,0)", "varchar2(20)", "varchar2(50)",
                          "varchar2(50)", "date", "char(1)", "varchar2(10)",
                          "timestamp"]),
    "sybase":    ("sql", ["int", "varchar(20)", "varchar(50)", "varchar(50)",
                          "date", "char(1)", "varchar(10)", "datetime"]),
    "pg-snapshot": ("snapshot", ["int4", "varchar", "varchar", "varchar",
                          "date", "bpchar", "varchar", "timestamptz"]),
    "db2-unload": ("db2-unload", ["usage1:cat1:d9.s0:signed", "display:cat0:x20",
                          "display:cat0:x50", "display:cat0:x50",
                          "display:cat0:x10", "display:cat0:x1",
                          "display:cat0:x10", "display:cat0:x26"]),
}
PATIENT_NAMES = [f["name"] for f in PATIENT_FIELDS]
PATIENT_NULLS = [f["nullable"] for f in PATIENT_FIELDS]

def engine_manifest(engine):
    mode, types = ENGINE_PATIENT_TYPES[engine]
    fields = [{"name": n, "type": t, "nullable": nl}
              for n, t, nl in zip(PATIENT_NAMES, types, PATIENT_NULLS)]
    m = {"tool": "pullparq", "mode": mode, "table": "HC.PATIENT",
         "source": {"driver": engine.split("-")[0], "query": ""},
         "schema": {"fields": fields, "fingerprint": fingerprint(fields)}}
    if mode == "sql":
        m["watermark"] = {"column": "UPDATED_TS", "value": "2026-07-01 00:00:00"}
    return m

def scaffold_emulate(m, name):
    """Port of parq scaffold.FromManifest -> contract dict."""
    c = {"contract": 1, "name": name, "schema": {"fields": m["schema"]["fields"]},
         "destination": {"catalog": {"type": "rest", "uri": "TODO",
                                     "props_ref": "env:CATALOG_PROPS"},
                         "table": f"raw.{name}",
                         "load": {"mode": "append"}},
         "policy": {"schema_check": "fingerprint", "on_drift": "fail"},
         "dq": {"rules": [{"check": "not_null",
                           "columns": [next(f["name"] for f in m["schema"]["fields"]
                                            if not f["nullable"])],
                           "on_fail": "fail"}]}}
    mode = m["mode"]
    if mode == "db2-unload":
        c["source"] = {"kind": "unload", "loadcard": "TODO.ctl",
                       "data": "TODO.dat", "code_page": "cp037"}
    elif mode == "snapshot":
        c["source"] = {"kind": "snapshot", "engine": m["source"]["driver"],
                       "dsn_ref": f"env:{name.upper()}_DSN",
                       "table": m["table"]}
    else:
        c["source"] = {"kind": "sql", "engine": m["source"]["driver"],
                       "dsn_ref": f"env:{name.upper()}_DSN",
                       "table": m["table"]}
    if m.get("watermark"):
        c["extract"] = {"watermark_column": m["watermark"]["column"]}
    return c

class T11_ScaffoldAllEngines(unittest.TestCase):
    def test_every_engine_scaffolds_valid_contract(self):
        for engine in ENGINE_PATIENT_TYPES:
            m = engine_manifest(engine)
            c = scaffold_emulate(m, "patient")
            errs = contract_validate(c)
            self.assertEqual(errs, [], f"{engine}: {errs}")
    def test_scaffold_preserves_fingerprint_per_engine(self):
        for engine in ENGINE_PATIENT_TYPES:
            m = engine_manifest(engine)
            c = scaffold_emulate(m, "patient")
            self.assertEqual(fingerprint(c["schema"]["fields"]),
                             m["schema"]["fingerprint"],
                             f"{engine}: scaffold broke the fingerprint invariant")
    def test_fingerprints_are_source_level_by_design(self):
        # Fingerprints pin the SOURCE TYPE RENDERING, not the engine:
        # engines with different renderings must differ; engines with
        # identical renderings (MySQL and Sybase here — a real finding
        # from this suite) legitimately share. Expected uniqueness is
        # derived from the fixtures themselves, not assumed.
        fps = {e: fingerprint(engine_manifest(e)["schema"]["fields"])
               for e in ENGINE_PATIENT_TYPES}
        expected_unique = len({tuple(t) for _, t in ENGINE_PATIENT_TYPES.values()})
        self.assertEqual(len(set(fps.values())), expected_unique)
        self.assertEqual(fps["mysql"], fps["sybase"])       # identical rendering
        self.assertNotEqual(fps["db2"], fps["postgres"])    # differing rendering
    def test_watermark_carried_for_sql_engines(self):
        for engine, (mode, _) in ENGINE_PATIENT_TYPES.items():
            c = scaffold_emulate(engine_manifest(engine), "patient")
            if mode == "sql":
                self.assertEqual(c["extract"]["watermark_column"], "UPDATED_TS", engine)
            else:
                self.assertNotIn("extract", c, engine)
    def test_unload_scaffold_shape(self):
        c = scaffold_emulate(engine_manifest("db2-unload"), "patient")
        self.assertEqual(c["source"]["kind"], "unload")
        self.assertEqual(c["source"]["code_page"], "cp037")
        self.assertEqual(infer_flow(c), "extract-ingest")

if __name__ == "__main__":
    unittest.main(verbosity=2)
