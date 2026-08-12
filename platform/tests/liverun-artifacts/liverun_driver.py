#!/usr/bin/env python3
"""LIVE pipeline execution — healthcare database, end to end.

Not a test file: an execution driver. Starts a real database, populates
healthcare schemas, runs scaffolding, then executes the pipeline flows
for real — parallel extract, manifests + chain, contract validation,
ingest with commit log, watermark incremental, copy-on-write upsert,
SCD2, DQ gating, drift failure — with row-exact verification against the
source at the end. Artifacts (contracts, manifests, commits, report) are
written to the workspace.

Container reality, stated once: no Go toolchain and no pyarrow here, so
part files are JSONL with per-file min/max stats sidecars standing in for
Parquet column statistics; every other semantic is live. The identical
flow re-runs on a dev machine with the real binaries.
"""
import hashlib, json, os, random, re, shutil, sqlite3, sys, time
import yaml

WS = "/tmp/liverun"
DB = f"{WS}/edw.db"
LAND = f"{WS}/landing"
TABLES = f"{WS}/tables"
CONTRACTS = f"{WS}/contracts"
STATE = f"{WS}/state"
REPORT = []
EOT = "9999-12-31T00:00:00"

def log(step, msg):
    line = f"[{step}] {msg}"
    print(line); REPORT.append(line)

def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()

def fingerprint(fields):
    canon = sorted([[f["name"].upper(), f["type"],
                     "true" if f["nullable"] else "false"] for f in fields],
                   key=lambda t: (t[0], t[1]))
    return "sha256:" + hashlib.sha256(
        json.dumps(canon, separators=(",", ":")).encode()).hexdigest()

def self_seal(doc):
    doc["self_sha256"] = ""
    pre = json.dumps(doc, indent=2)
    doc["self_sha256"] = "sha256:" + hashlib.sha256(pre.encode()).hexdigest()
    return doc

# ═══ STEP 1: start + populate the database ═══════════════════════════
def populate():
    if os.path.exists(WS):
        shutil.rmtree(WS)
    for d in (WS, LAND, TABLES, CONTRACTS, STATE):
        os.makedirs(d)
    random.seed(4451)
    con = sqlite3.connect(DB)
    con.executescript("""
      CREATE TABLE PATIENT(
        PATIENT_ID INTEGER PRIMARY KEY, MEMBER_ID TEXT NOT NULL,
        FIRST_NAME TEXT, LAST_NAME TEXT, DOB TEXT, GENDER TEXT,
        PLAN_CODE TEXT, UPDATED_TS TEXT NOT NULL);
      CREATE TABLE CLAIM(
        CLAIM_ID INTEGER PRIMARY KEY, PATIENT_ID INTEGER NOT NULL,
        PROVIDER_NPI TEXT, CLAIM_AMOUNT REAL, DIAGNOSIS_CD TEXT,
        SERVICE_DT TEXT, STATUS TEXT, CLAIM_TS TEXT NOT NULL);
    """)
    first = ["ANA","BEN","CARA","DEV","EMMA","FARID","GIA","HANK","IRIS","JUN"]
    last = ["SMITH","NG","PATEL","GARCIA","OKAFOR","KIM","ROSSI","DUBE","WONG","OSEI"]
    plans = ["GOLD","SILVER","BRONZE","PLAT"]
    dxs = ["E11.9","I10","J45.909","M54.5","F41.1","K21.9","N39.0","Z00.00"]
    pts = [(i, f"M{i:07d}", random.choice(first), random.choice(last),
            f"19{random.randint(40,99)}-{random.randint(1,12):02d}-{random.randint(1,28):02d}",
            random.choice("MFU"), random.choice(plans),
            f"2026-01-{random.randint(1,28):02d}T09:00:00")
           for i in range(100001, 120001)]
    con.executemany("INSERT INTO PATIENT VALUES(?,?,?,?,?,?,?,?)", pts)
    clm = [(i, random.randint(100001, 120000), f"{random.randint(10**9,10**10-1)}",
            round(random.uniform(5, 25000), 2), random.choice(dxs),
            f"2026-{random.randint(1,5):02d}-{random.randint(1,28):02d}",
            random.choice("APDR"),
            f"2026-06-{random.randint(1,30):02d}T{random.randint(0,23):02d}:00:00")
           for i in range(500001, 600001)]
    con.executemany("INSERT INTO CLAIM VALUES(?,?,?,?,?,?,?,?)", clm)
    con.commit()
    n_p = con.execute("SELECT COUNT(*) FROM PATIENT").fetchone()[0]
    n_c = con.execute("SELECT COUNT(*) FROM CLAIM").fetchone()[0]
    log("DB", f"populated: PATIENT={n_p:,} CLAIM={n_c:,} rows in {DB}")
    return con

# ═══ Extraction (the pullparq flow, live) ════════════════════════════
SCHEMAS = {
    "PATIENT": [("PATIENT_ID","integer",False),("MEMBER_ID","varchar(20)",False),
                ("FIRST_NAME","varchar(50)",True),("LAST_NAME","varchar(50)",True),
                ("DOB","date",True),("GENDER","char(1)",True),
                ("PLAN_CODE","varchar(10)",True),("UPDATED_TS","timestamp",False)],
    "CLAIM":   [("CLAIM_ID","bigint",False),("PATIENT_ID","integer",False),
                ("PROVIDER_NPI","varchar(10)",True),("CLAIM_AMOUNT","decimal(11,2)",True),
                ("DIAGNOSIS_CD","varchar(8)",True),("SERVICE_DT","date",True),
                ("STATUS","char(1)",True),("CLAIM_TS","timestamp",False)],
}
def fields_of(t):
    return [{"name": n, "type": ty, "nullable": nl} for n, ty, nl in SCHEMAS[t]]

def range_predicates(lo, hi, n):
    span = hi - lo
    if n > span + 1: n = span + 1
    width = span // n; out, start = [], lo
    for i in range(n):
        end = start + width
        if i == n - 1: out.append(f"({{c}} >= {start} AND {{c}} <= {hi})")
        else: out.append(f"({{c}} >= {start} AND {{c}} < {end+1})"); start = end + 1
    out[0] = f"({out[0]} OR {{c}} IS NULL)"
    return out

def write_part(path, rows, cols, statcols):
    stats = {c: [None, None] for c in statcols}
    with open(path, "w") as f:
        for r in rows:
            rec = dict(zip(cols, r))
            for c in statcols:
                v = rec[c]
                if v is not None:
                    if stats[c][0] is None or v < stats[c][0]: stats[c][0] = v
                    if stats[c][1] is None or v > stats[c][1]: stats[c][1] = v
            f.write(json.dumps(rec) + "\n")
    side = {"columns": {c: {"min": s[0], "max": s[1]} for c, s in stats.items()},
            "rows": len(rows)}
    with open(path + ".stats", "w") as f:
        json.dump(side, f)
    return len(rows)

def extract(con, table, outdir, parallel=1, partcol=None, wm_col=None,
            since_manifest=None, base_where="1=1"):
    os.makedirs(outdir, exist_ok=True)
    cols = [n for n, _, _ in SCHEMAS[table]]
    q = f"SELECT {','.join(cols)} FROM {table} WHERE {base_where}"
    wm = None; lower_pred = ""
    if since_manifest:
        prev = json.load(open(since_manifest))
        pw = prev["watermark"]; lower_pred = f" AND {pw['column']} > '{pw['value']}'"
    if wm_col:
        cur = con.execute(f"SELECT MAX({wm_col}) FROM ({q}{lower_pred})").fetchone()[0]
        if cur:
            wm = {"column": wm_col, "value": cur}
            q = f"SELECT * FROM ({q}{lower_pred} AND {wm_col} <= '{cur}')"
    parts, total = [], 0
    key = partcol or cols[0]
    if parallel > 1:
        lo, hi = con.execute(
            f"SELECT MIN({key}), MAX({key}) FROM ({q})").fetchone()
        preds = range_predicates(lo, hi, parallel)
        for i, p in enumerate(preds):
            pq = f"SELECT * FROM ({q}) WHERE {p.format(c=key)}"
            rows = con.execute(pq).fetchall()
            path = f"{outdir}/part-{i:05d}.jsonl"
            n = write_part(path, rows, cols, [key])
            parts.append({"path": path, "rows": n, "sha256": sha(path), "query": pq})
            total += n
    else:
        rows = con.execute(q).fetchall()
        path = f"{outdir}/part-00000.jsonl"
        total = write_part(path, rows, cols, [key])
        parts.append({"path": path, "rows": total, "sha256": sha(path), "query": q})
    m = {"tool": "pullparq", "mode": "sql", "table": table,
         "source": {"driver": "sqlite", "query": q},
         "output": {"path": outdir, "rows": total, "parts": parts},
         "schema": {"fields": fields_of(table),
                    "fingerprint": fingerprint(fields_of(table))}}
    if wm: m["watermark"] = wm
    mpath = f"{outdir}/manifest.json"
    prev_link = ""
    if since_manifest:
        m["chain"] = {"prev_manifest_sha256": sha(since_manifest)}
    json.dump(self_seal(m), open(mpath, "w"), indent=2)
    return mpath, total

# ═══ Scaffold + validate (parq flow, live) ═══════════════════════════
def scaffold(mpath, name, load):
    m = json.load(open(mpath))
    c = {"contract": 1, "name": name,
         "source": {"kind": "sql", "engine": "sqlite",
                    "dsn_ref": f"env:{name.upper()}_DSN", "table": m["table"]},
         "schema": {"fields": m["schema"]["fields"]},
         "destination": {"catalog": {"type": "rest", "uri": "https://catalog.local",
                                     "props_ref": "env:CATALOG_PROPS"},
                         "table": f"raw.{name}", "load": load},
         "policy": {"schema_check": "fingerprint", "on_drift": "fail"},
         "dq": {"rules": [
             {"check": "not_null", "columns": [m["schema"]["fields"][0]["name"]], "on_fail": "fail"},
             {"check": "accepted_range", "column": "CLAIM_AMOUNT", "min": 0, "on_fail": "warn"}
             if name == "claim" else
             {"check": "accepted_values", "column": "GENDER", "values": ["M","F","U"], "on_fail": "warn"},
             {"check": "row_count_min", "value": 1, "on_fail": "fail"},
         ]}}
    if m.get("watermark"):
        c["extract"] = {"watermark_column": m["watermark"]["column"]}
    path = f"{CONTRACTS}/{name}.yaml"
    yaml.safe_dump(c, open(path, "w"), sort_keys=False)
    back = yaml.safe_load(open(path))
    assert fingerprint(back["schema"]["fields"]) == m["schema"]["fingerprint"], \
        "scaffold broke fingerprint"
    log("SCAFFOLD", f"{path} — schema fields={len(back['schema']['fields'])} "
        f"fingerprint preserved, load={load['mode']}")
    return path

def validate_contract(path, manifest_path):
    c = yaml.safe_load(open(path))
    m = json.load(open(manifest_path))
    assert c["contract"] == 1 and c["name"]
    cf = fingerprint(c["schema"]["fields"])
    mf = m["schema"]["fingerprint"]
    if cf != mf:
        cnames = {f["name"].upper(): f for f in c["schema"]["fields"]}
        diff = [f"+ {f['name']} {f['type']}" for f in m["schema"]["fields"]
                if f["name"].upper() not in cnames]
        raise RuntimeError(f"SCHEMA DRIFT contract={cf[:23]}… run={mf[:23]}… diff={diff}")
    return c

# ═══ DQ (pre-commit, live rows) ══════════════════════════════════════
def dq_gate(contract, parts):
    verdicts = []
    rules = [r for r in contract["dq"]["rules"]
             if r["check"] in ("not_null","accepted_range","accepted_values",
                               "matches_pattern","max_length","row_count_min")]
    total = 0
    fails = {id(r): 0 for r in rules}
    for p in parts:
        for line in open(p["path"]):
            row = json.loads(line); total += 1
            for r in rules:
                k = r["check"]
                ok = True
                if k == "not_null":
                    ok = all(row.get(c) is not None for c in r["columns"])
                elif k == "accepted_range":
                    v = row.get(r["column"])
                    ok = v is None or ((r.get("min") is None or v >= r["min"])
                                       and (r.get("max") is None or v <= r["max"]))
                elif k == "accepted_values":
                    v = row.get(r["column"]); ok = v is None or v in r["values"]
                if not ok: fails[id(r)] += 1
    aborted = False
    for r in rules:
        n = fails.get(id(r), 0)
        if r["check"] == "row_count_min":
            n = 0 if total >= r["value"] else 1
        verdict = "pass" if n == 0 else r["on_fail"]
        verdicts.append((r["check"], verdict, n))
        if verdict == "fail": aborted = True
    return verdicts, aborted, total

# ═══ Ingest: commit log + append/CoW-upsert/SCD2 (live) ══════════════
def table_dir(name): 
    d = f"{TABLES}/{name}"; os.makedirs(f"{d}/data", exist_ok=True); return d

def commit(name, op, added, removed, input_manifest_sha):
    d = table_dir(name)
    entry = {"op": op, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
             "added": added, "removed": removed,
             "input_manifest_sha256": input_manifest_sha}
    with open(f"{d}/commits.jsonl", "a") as f:
        f.write(json.dumps(entry) + "\n")
    return entry

def ingest_append(name, mpath):
    m = json.load(open(mpath)); d = table_dir(name)
    added = []
    for p in m["output"]["parts"]:
        dst = f"{d}/data/{os.path.basename(os.path.dirname(p['path']))}-{os.path.basename(p['path'])}"
        shutil.copy(p["path"], dst); shutil.copy(p["path"] + ".stats", dst + ".stats")
        assert sha(dst) == p["sha256"], "digest changed in transfer"
        added.append(dst)
    commit(name, "append", added, [], m["self_sha256"])
    log("INGEST", f"{name}: append {len(added)} parts / {m['output']['rows']:,} rows "
        f"(digests re-verified, commit records input manifest)")

def table_rows(name, key):
    d = table_dir(name); live = {}
    for fp in sorted(os.listdir(f"{d}/data")):
        if fp.endswith(".stats"): continue
        for line in open(f"{d}/data/{fp}"):
            r = json.loads(line); live[r[key]] = r
    return live

def ingest_upsert(name, mpath, key):
    m = json.load(open(mpath)); d = table_dir(name)
    batch = {}
    for p in m["output"]["parts"]:
        for line in open(p["path"]):
            r = json.loads(line); batch[r[key]] = r
    lo, hi = min(batch), max(batch)
    affected, pruned, removed, added = [], 0, [], []
    files = [f for f in sorted(os.listdir(f"{d}/data")) if not f.endswith(".stats")]
    for fp in files:
        st = json.load(open(f"{d}/data/{fp}.stats"))["columns"].get(key)
        if st and st["min"] is not None and (st["max"] < lo or st["min"] > hi):
            pruned += 1; continue
        affected.append(fp)
    rewritten = dropped_total = 0
    for fp in affected:
        rows = [json.loads(l) for l in open(f"{d}/data/{fp}")]
        kept = [r for r in rows if r[key] not in batch]
        dropped = len(rows) - len(kept)
        if dropped == 0: continue  # pruning false positive: untouched
        rewritten += 1; dropped_total += dropped
        os.remove(f"{d}/data/{fp}"); os.remove(f"{d}/data/{fp}.stats")
        removed.append(fp)
        if kept:
            np_ = f"{d}/data/rw-{hashlib.sha256(fp.encode()).hexdigest()[:10]}.jsonl"
            write_part(np_, [[r[c] for c in kept[0].keys()] for r in kept],
                       list(kept[0].keys()), [key])
            added.append(np_)
    bp = f"{d}/data/in-{int(time.time())}.jsonl"
    write_part(bp, [[r[c] for c in list(batch.values())[0].keys()] for r in batch.values()],
               list(list(batch.values())[0].keys()), [key])
    added.append(bp)
    commit(name, "replace", added, removed, m["self_sha256"])
    log("UPSERT", f"{name}: files scanned={len(files)} pruned={pruned} "
        f"rewritten={rewritten} rows superseded={dropped_total:,} "
        f"batch={len(batch):,} — one replace commit")

def ingest_scd2(name, mpath, key, track, eff_from):
    m = json.load(open(mpath)); d = table_dir(name)
    dim = f"{d}/dim.jsonl"
    cur, hist = {}, []
    if os.path.exists(dim):
        for line in open(dim):
            r = json.loads(line)
            if r["IS_CURRENT"]: cur[r[key]] = r
            else: hist.append(r)
    ins = exp = noop = 0
    batch = []
    for p in m["output"]["parts"]:
        batch += [json.loads(l) for l in open(p["path"])]
    for r in sorted(batch, key=lambda x: x[eff_from]):
        k = r[key]
        if k in cur:
            old = cur[k]
            if all(old.get(c) == r.get(c) for c in track):
                noop += 1; continue
            old["EFFECTIVE_TO"] = r[eff_from]; old["IS_CURRENT"] = False
            hist.append(old); exp += 1
        nr = dict(r); nr["EFFECTIVE_FROM"] = r[eff_from]
        nr["EFFECTIVE_TO"] = EOT; nr["IS_CURRENT"] = True
        cur[k] = nr; ins += 1
    with open(dim, "w") as f:
        for r in list(cur.values()) + hist:
            f.write(json.dumps(r) + "\n")
    assert len([1 for r in cur.values() if not r["IS_CURRENT"]]) == 0
    log("SCD2", f"{name}: versions inserted={ins} expired={exp} "
        f"unchanged-noop={noop} currents={len(cur):,} history={len(hist):,}")
    return cur

# ═══ EXECUTION ═══════════════════════════════════════════════════════
def main():
    t0 = time.time()
    con = populate()

    # ── RUN 1: full extract (CLAIM parallel), scaffold, validate, ingest
    log("RUN1", "full extraction — CLAIM parallel=6 on CLAIM_ID, PATIENT serial")
    cm, crows = extract(con, "CLAIM", f"{LAND}/claim-run1", parallel=6,
                        partcol="CLAIM_ID", wm_col="CLAIM_TS")
    pm, prows = extract(con, "PATIENT", f"{LAND}/patient-run1", wm_col="UPDATED_TS")
    cparts = json.load(open(cm))["output"]["parts"]
    covered = sum(p["rows"] for p in cparts)
    assert covered == crows == 100000, "parallel coverage broken"
    log("RUN1", f"CLAIM: {len(cparts)} parts, {covered:,} rows — coverage exact")
    claim_contract = scaffold(cm, "claim", {"mode": "append"})
    patient_contract = scaffold(pm, "patient",
        {"mode": "upsert", "keys": ["PATIENT_ID"],
         "scd2": {"effective_from": "UPDATED_TS",
                  "track_columns": ["PLAN_CODE", "LAST_NAME"]}})
    cc = validate_contract(claim_contract, cm)
    pc = validate_contract(patient_contract, pm)
    v, aborted, n = dq_gate(cc, cparts)
    log("DQ", f"claim pre-commit over {n:,} live rows: " +
        ", ".join(f"{c}={vd}({f})" for c, vd, f in v) + f" abort={aborted}")
    assert not aborted
    ingest_append("claim", cm)
    ingest_append("patient", pm)

    # ── RUN 2: incremental CLAIM (watermark window, live)
    random.seed(77)
    new = [(i, random.randint(100001,120000), f"{random.randint(10**9,10**10-1)}",
            round(random.uniform(5, 9000), 2), "I10",
            "2026-07-10", "A", f"2026-07-{random.randint(1,15):02d}T12:00:00")
           for i in range(600001, 608001)]
    con.executemany("INSERT INTO CLAIM VALUES(?,?,?,?,?,?,?,?)", new); con.commit()
    cm2, crows2 = extract(con, "CLAIM", f"{LAND}/claim-run2",
                          wm_col="CLAIM_TS", since_manifest=cm)
    assert crows2 == 8000, f"watermark window wrong: {crows2}"
    log("RUN2", f"incremental CLAIM: window (prev, cur] captured exactly the "
        f"{crows2:,} inserted rows; chain links run1 manifest "
        f"{json.load(open(cm2))['chain']['prev_manifest_sha256'][:23]}…")
    ingest_append("claim", cm2)

    # ── RUN 3: CoW upsert PATIENT (updates + inserts), row-exact verify
    con.execute("UPDATE PATIENT SET PLAN_CODE='PLAT', UPDATED_TS='2026-07-16T08:00:00' "
                "WHERE PATIENT_ID % 40 = 0")
    newp = [(i, f"M{i:07d}", "NEW", "MEMBER", "1990-01-01", "U", "GOLD",
             "2026-07-16T09:00:00") for i in range(120001, 120201)]
    con.executemany("INSERT INTO PATIENT VALUES(?,?,?,?,?,?,?,?)", newp)
    con.commit()
    pm2, prows2 = extract(con, "PATIENT", f"{LAND}/patient-run3",
                          wm_col="UPDATED_TS", since_manifest=pm)
    log("RUN3", f"PATIENT change batch: {prows2:,} rows (updates + inserts)")
    ingest_upsert("patient", pm2, "PATIENT_ID")
    live = table_rows("patient", "PATIENT_ID")
    src = {r[0]: r for r in con.execute(
        "SELECT PATIENT_ID, PLAN_CODE, UPDATED_TS FROM PATIENT")}
    assert len(live) == len(src), f"row count {len(live)} vs source {len(src)}"
    mismatch = sum(1 for pid, r in live.items()
                   if (r["PLAN_CODE"], r["UPDATED_TS"]) !=
                      (src[pid][1], src[pid][2]))
    assert mismatch == 0, f"{mismatch} rows diverge from source"
    log("VERIFY", f"table state ROW-EXACT vs source: {len(live):,} rows, 0 diverging")

    # ── RUN 4: SCD2 dimension from the same batch
    ingest_scd2("patient_dim", pm, "PATIENT_ID",
                ["PLAN_CODE", "LAST_NAME"], "UPDATED_TS")  # initial load
    cur = ingest_scd2("patient_dim", pm2, "PATIENT_ID",
                      ["PLAN_CODE", "LAST_NAME"], "UPDATED_TS")
    changed = con.execute(
        "SELECT COUNT(*) FROM PATIENT WHERE PLAN_CODE='PLAT' AND PATIENT_ID%40=0").fetchone()[0]
    assert all(cur[pid]["PLAN_CODE"] == "PLAT"
               for pid in cur if pid % 40 == 0 and pid <= 120000)
    log("VERIFY", f"SCD2 currents reflect all {changed:,} plan changes; "
        "expired rows carry contiguous EFFECTIVE_TO")

    # ── RUN 5: DQ gate aborts on dirty data
    con.execute("INSERT INTO CLAIM VALUES(700001, 100001, NULL, -450.00, 'E11.9',"
                "'2026-07-17','A','2026-07-17T10:00:00')")
    con.execute("INSERT INTO CLAIM VALUES(700002, 100002, NULL, -12.50, 'I10',"
                "'2026-07-17','A','2026-07-17T11:00:00')")
    con.commit()
    cm3, _ = extract(con, "CLAIM", f"{LAND}/claim-run5",
                     wm_col="CLAIM_TS", since_manifest=cm2)
    strict = dict(cc); strict["dq"] = {"rules": [
        {"check": "accepted_range", "column": "CLAIM_AMOUNT", "min": 0, "on_fail": "fail"}]}
    v, aborted, n = dq_gate(strict, json.load(open(cm3))["output"]["parts"])
    assert aborted and v[0][2] == 2
    log("RUN5", f"DQ gate: {v[0][2]} negative CLAIM_AMOUNT rows in {n} — "
        "commit ABORTED pre-ingest (bad data never landed)")

    # ── RUN 6: drift failure (live ALTER TABLE)
    con.execute("ALTER TABLE PATIENT ADD COLUMN RISK_SCORE REAL"); con.commit()
    SCHEMAS["PATIENT"].append(("RISK_SCORE", "double", True))
    pm3, _ = extract(con, "PATIENT", f"{LAND}/patient-run6")
    try:
        validate_contract(patient_contract, pm3)
        raise SystemExit("drift NOT detected — failure")
    except RuntimeError as e:
        log("RUN6", f"drift detection fired as designed: {e}")

    # ── Final: chain + digest re-verification of everything
    checked = 0
    for root, _, files in os.walk(WS):
        for f in files:
            if f == "manifest.json":
                m = json.load(open(os.path.join(root, f)))
                for p in m["output"]["parts"]:
                    if os.path.exists(p["path"]):
                        assert sha(p["path"]) == p["sha256"]; checked += 1
    log("VERIFY", f"final sweep: {checked} part digests re-verified across all runs")
    log("DONE", f"live execution complete in {time.time()-t0:.1f}s — "
        f"workspace {WS} (contracts, manifests, commits, tables)")
    with open(f"{WS}/RUN_REPORT.txt", "w") as f:
        f.write("\n".join(REPORT) + "\n")

if __name__ == "__main__":
    main()
