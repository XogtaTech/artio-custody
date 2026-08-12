#!/usr/bin/env python3
"""
Deterministic EBCDIC fixture generator + independent oracle.

For each case it emits, into copyparq/testdata/:
  <case>.cpy            the copybook
  <case>.dat            the raw EBCDIC data file
  <case>.expected.json  ground-truth decoded values (the oracle)

The oracle is computed here from first principles (not from copyparq and not
from any external engine), so results are validated *against* it. Numeric values with a
PICTURE scale are emitted as fixed-scale decimal STRINGS so the comparison is
independent of whether an implementation maps them to int or decimal.
"""
import json, struct, os

OUT = os.path.join(os.path.dirname(__file__), "..", "testdata")
os.makedirs(OUT, exist_ok=True)

# ---- EBCDIC / COBOL encoders (cp037) -------------------------------------
def e_text(s, n):
    return s.encode("cp037").ljust(n, b"\x40")[:n]           # space = 0x40

def e_zoned(value, digits, signed):
    """Trailing-sign zoned display. Positive->C, negative->D on last nibble."""
    neg = value < 0
    s = str(abs(value)).rjust(digits, "0")
    raw = bytearray(s.encode("cp037"))                        # digits -> F0..F9
    if signed:
        zone = 0xD0 if neg else 0xC0
        raw[-1] = zone | (raw[-1] & 0x0F)
    return bytes(raw)

def e_packed(value, digits, signed):
    """COMP-3. Sign nibble: C=+, D=-, F=unsigned."""
    neg = value < 0
    s = str(abs(value)).rjust(digits, "0")
    sign = ("D" if neg else "C") if signed else "F"
    seq = list(s) + [sign]
    if len(seq) % 2:                                          # pad leading nibble
        seq = ["0"] + seq
    out = bytearray()
    for i in range(0, len(seq), 2):
        out.append((int(seq[i], 16) << 4) | int(seq[i+1], 16))
    return bytes(out)

def e_packed_unsigned(value, digits):
    """COMP-3U. Every nibble is a digit; odd-width values have a leading zero."""
    seq = list(str(value).rjust(digits, "0"))
    if len(seq) % 2:
        seq = ["0"] + seq
    out = bytearray()
    for i in range(0, len(seq), 2):
        out.append((int(seq[i]) << 4) | int(seq[i+1]))
    return bytes(out)

def bin_width(digits):
    return 2 if digits <= 4 else 4 if digits <= 9 else 8

def e_binary(value, digits, signed):
    w = bin_width(digits)
    return int(value).to_bytes(w, "big", signed=signed)

# ---- oracle helpers -------------------------------------------------------
def dec_str(unscaled, scale):
    """Format an integer 'unscaled' with an implied decimal 'scale'."""
    neg = unscaled < 0
    s = str(abs(unscaled)).rjust(scale + 1, "0")
    if scale:
        s = s[:-scale] + "." + s[-scale:]
    return ("-" if neg else "") + s

def write_case(case, copybook, records_bytes, expected):
    with open(os.path.join(OUT, f"{case}.cpy"), "w") as f:
        f.write(copybook)
    blob = b"".join(records_bytes)
    with open(os.path.join(OUT, f"{case}.dat"), "wb") as f:
        f.write(blob)
    meta = {"case": case, "copybook": f"{case}.cpy", "data": f"{case}.dat",
            "record_format": "fixed", "code_page": "cp037",
            "record_length": len(records_bytes[0]) if records_bytes else 0,
            "records": expected}
    with open(os.path.join(OUT, f"{case}.expected.json"), "w") as f:
        json.dump(meta, f, indent=2)
    # every record must be equal length for fixed format
    assert len({len(r) for r in records_bytes}) == 1, f"{case}: ragged records"
    return len(records_bytes[0]), len(blob)

# ==========================================================================
# Case A: types — the full currently-supported scalar matrix
# ==========================================================================
types_cpy = """      01  TYPES-REC.
          05  F-ZONED-U   PIC 9(5).
          05  F-ZONED-S   PIC S9(4).
          05  F-TEXT      PIC X(10).
          05  F-PACKED-S  PIC S9(7)V99 COMP-3.
          05  F-PACKED-U  PIC 9(5) COMP-3.
          05  F-BIN-H     PIC S9(4) COMP.
          05  F-BIN-F     PIC 9(9) COMP.
          05  F-BIN-D     PIC S9(15) COMP.
"""
types_rows = [
    # zoned_u, zoned_s, text, packed_s(unscaled,scale2), packed_u, binh, binf, bind
    (42,   -1234, "ACME TOOLS",  123456, 12345,   -1,  1000000,  123456789012),
    (7,      500, "BETA",       -9870,       0,  -32768,      0, -123456789012),
    (99999,    0, "Z",              0,   99999,   32767, 999999999,  9),
]
tb, te = [], []
for zu, zs, tx, ps, pu, bh, bf, bd in types_rows:
    rec = (e_zoned(zu,5,False) + e_zoned(zs,4,True) + e_text(tx,10)
           + e_packed(ps,9,True) + e_packed(pu,5,False)
           + e_binary(bh,4,True) + e_binary(bf,9,False) + e_binary(bd,15,True))
    tb.append(rec)
    te.append({"f_zoned_u": zu, "f_zoned_s": zs, "f_text": tx,
               "f_packed_s": dec_str(ps,2), "f_packed_u": pu,
               "f_bin_h": bh, "f_bin_f": bf, "f_bin_d": bd})
rl, tot = write_case("types", types_cpy, tb, te)
print(f"types      reclen={rl} bytes={tot} records={len(tb)}")

# ==========================================================================
# Case B: occurs-group — nested group + fixed OCCURS (list + struct)
# ==========================================================================
og_cpy = """      01  OG-REC.
          05  OG-ID       PIC 9(4).
          05  OG-ADDR.
              10  OG-STREET   PIC X(12).
              10  OG-ZIP      PIC 9(5).
          05  OG-CODES    PIC X(3) OCCURS 4 TIMES.
          05  OG-AMTS     PIC S9(5)V99 COMP-3 OCCURS 3 TIMES.
"""
og_rows = [
    (1001, "MAIN ST",    "90210", ["AAA","BBB","CCC","DDD"], [ 10050,  -2500,      0]),
    (2002, "OAK AVENUE", "10001", ["X1","Y2","Z3","W4"],     [999999, 100000, -50000]),
]
ob, oe = [], []
for oid, street, zipc, codes, amts in og_rows:
    rec = e_zoned(oid,4,False) + e_text(street,12) + e_zoned(int(zipc),5,False)
    for c in codes:
        rec += e_text(c,3)
    for a in amts:
        rec += e_packed(a,7,True)
    ob.append(rec)
    oe.append({"og_id": oid,
               "og_addr": {"og_street": street, "og_zip": int(zipc)},
               "og_codes": codes,
               "og_amts": [dec_str(a,2) for a in amts]})
rl, tot = write_case("occurs_group", og_cpy, ob, oe)
print(f"occurs_grp reclen={rl} bytes={tot} records={len(ob)}")

# ==========================================================================
# Case C: redefines — equal-size redefiner (currently supported)
# 8 alnum bytes reinterpreted as a 15-digit unsigned binary (8 bytes).
# ==========================================================================
rd_cpy = """      01  RD-REC.
          05  RD-KIND     PIC X.
          05  RD-BODY     PIC X(8).
          05  RD-NUM  REDEFINES RD-BODY  PIC 9(15) COMP.
"""
rb_, re_ = [], []
rd_rows = [("N", b"\x00\x00\x00\x00\x00\x00\x00\x2a"),   # 42 as u64 / text=low+'*'
           ("Y", b"\x00\x00\x00\x00\x00\x0f\x42\x40")]   # 1000000
for kind, body in rd_rows:
    rec = e_text(kind,1) + body
    rb_.append(rec)
    re_.append({"rd_kind": kind,
                "rd_body": body.decode("cp037").rstrip(" \x00"),
                "rd_num": int.from_bytes(body, "big", signed=False)})
rl, tot = write_case("redefines", rd_cpy, rb_, re_)
print(f"redefines  reclen={rl} bytes={tot} records={len(rb_)}")

print("\nfixtures written to testdata/")

# ==========================================================================
# Framing cases (Build 2): RDW endianness/adjustment, BDW blocking, record
# offsets. Logical record is the same 10-byte layout across cases; only the
# physical framing differs, which proves the knobs converge to one decode.
# ==========================================================================
import struct as _struct

def _rdw(value, big=True):
    return (_struct.pack(">H", value) if big else _struct.pack("<H", value)) + b"\x00\x00"

def _bdw(value, big=True):
    return (_struct.pack(">H", value) if big else _struct.pack("<H", value)) + b"\x00\x00"

fr_cpy = """      01  FR-REC.
          05  FR-ID       PIC 9(4).
          05  FR-NAME     PIC X(6).
"""
fr_logical = [(1234, "ALPHA"), (5678, "BETA")]
def _fr_body(fid, name):
    return e_zoned(fid, 4, False) + e_text(name, 6)   # 10 bytes
fr_expected = [{"fr_id": fid, "fr_name": name} for fid, name in fr_logical]

def write_framed(case, copybook, blob, expected, framing, record_length=0):
    with open(os.path.join(OUT, f"{case}.cpy"), "w") as f:
        f.write(copybook)
    with open(os.path.join(OUT, f"{case}.dat"), "wb") as f:
        f.write(blob)
    meta = {"case": case, "copybook": f"{case}.cpy", "data": f"{case}.dat",
            "record_format": framing.get("record_format", "fixed"),
            "code_page": "cp037", "record_length": record_length,
            "framing": framing, "records": expected}
    with open(os.path.join(OUT, f"{case}.expected.json"), "w") as f:
        json.dump(meta, f, indent=2)
    print(f"{case:14} bytes={len(blob)} records={len(expected)} framing={framing.get('record_format')}")

# rdw_be: standard RDW, big-endian, value includes the 4-byte RDW
blob = b""
for fid, name in fr_logical:
    body = _fr_body(fid, name)
    blob += _rdw(len(body) + 4, big=True) + body
write_framed("rdw_be", fr_cpy, blob, fr_expected,
             {"record_format": "rdw"})

# rdw_le_adj: little-endian RDW + adjustment (-4), value stored = payload+8
blob = b""
for fid, name in fr_logical:
    body = _fr_body(fid, name)
    blob += _rdw(len(body) + 8, big=False) + body   # eff = (10+8)-4 -4 = 10
write_framed("rdw_le_adj", fr_cpy, blob, fr_expected,
             {"record_format": "rdw", "rdw_big_endian": False, "rdw_adjustment": -4})

# rec_offsets: fixed physical records with a 2-byte prefix + 1-byte suffix
blob = b""
for fid, name in fr_logical:
    body = _fr_body(fid, name)
    blob += b"\xff\xfe" + body + b"\xff"            # 2 + 10 + 1 = 13
write_framed("rec_offsets", fr_cpy, blob, fr_expected,
             {"record_format": "fixed", "record_start_offset": 2, "record_end_offset": 1},
             record_length=13)

# bdw_blocked: one block (big-endian BDW) containing two RDW records
inner = b""
for fid, name in fr_logical:
    body = _fr_body(fid, name)
    inner += _rdw(len(body) + 4, big=True) + body
blob = _bdw(len(inner) + 4, big=True) + inner
write_framed("bdw_blocked", fr_cpy, blob, fr_expected,
             {"record_format": "bdw"})

print("\nframing fixtures written")

# ==========================================================================
# Build 3 cases: COMP-9 (LE binary), COMP-3U (unsigned packed), IBM HFP
# floats, improved_null_detection, strict_integral_precision.
# expected.json carries an "options" block the harness applies to the decode.
# ==========================================================================
import math as _math

def e_bin_le(value, digits, signed):
    w = bin_width(digits)
    return int(value).to_bytes(w, "little", signed=signed)

def e_hfp_single(x):
    if x == 0: return b"\x00\x00\x00\x00"
    sign = 0x80 if x < 0 else 0
    x = abs(x); exp = 64
    while x >= 1.0: x /= 16.0; exp += 1
    while x < 1/16.0: x *= 16.0; exp -= 1
    frac = int(round(x * (1 << 24)))
    return bytes([sign | (exp & 0x7F)]) + frac.to_bytes(3, "big")

def write_optioned(case, copybook, blob, expected, options, record_length=0):
    with open(os.path.join(OUT, f"{case}.cpy"), "w") as f: f.write(copybook)
    with open(os.path.join(OUT, f"{case}.dat"), "wb") as f: f.write(blob)
    meta = {"case": case, "copybook": f"{case}.cpy", "data": f"{case}.dat",
            "record_format": "fixed", "code_page": "cp037",
            "record_length": record_length, "options": options, "records": expected}
    with open(os.path.join(OUT, f"{case}.expected.json"), "w") as f:
        json.dump(meta, f, indent=2)
    print(f"{case:14} bytes={len(blob)} records={len(expected)} options={list(options)}")

# --- types3: comp9 + comp3u + hfp + a normal int ---
t3_cpy = """      01  T3-REC.
          05  T3-COMP9    PIC S9(4) COMP-9.
          05  T3-COMP3U   PIC 9(5) COMP-3U.
          05  T3-HFP1     COMP-1.
          05  T3-PLAIN    PIC 9(3).
"""
t3_rows = [(258, 12345, 1.0, 100), (-1, 99999, 0.5, 7)]
t3b, t3e = [], []
for c9, c3u, hf, pl in t3_rows:
    rec = e_bin_le(c9,4,True) + e_packed_unsigned(c3u,5) + e_hfp_single(hf) + e_zoned(pl,3,False)
    t3b.append(rec)
    t3e.append({"t3_comp9": c9, "t3_comp3u": c3u, "t3_hfp1": hf, "t3_plain": pl})
assert len({len(r) for r in t3b}) == 1
write_optioned("types3", t3_cpy, b"".join(t3b), t3e,
               {"float_ibm": True}, record_length=len(t3b[0]))

# --- nulls: low-values packed + all-spaces text -> null with detection on ---
nl_cpy = """      01  NL-REC.
          05  NL-ID       PIC 9(3).
          05  NL-AMT      PIC S9(5)V99 COMP-3.
          05  NL-NAME     PIC X(5).
"""
# record 1: real values; record 2: NL-AMT low-values, NL-NAME all-spaces
nlb, nle = [], []
# r1
nlb.append(e_zoned(1,3,False) + e_packed(12345,7,True) + e_text("ABC",5))
nle.append({"nl_id": 1, "nl_amt": dec_str(12345,2), "nl_name": "ABC"})
# r2 (nulls)
nlb.append(e_zoned(2,3,False) + b"\x00\x00\x00\x00" + (b"\x40"*5))
nle.append({"nl_id": 2, "nl_amt": None, "nl_name": None})
assert len({len(r) for r in nlb}) == 1
write_optioned("nulls", nl_cpy, b"".join(nlb), nle,
               {"null_detection": True}, record_length=len(nlb[0]))

# --- strict_decimal: integers emitted as fixed-scale decimal strings ---
sd_cpy = """      01  SD-REC.
          05  SD-A        PIC 9(4).
          05  SD-B        PIC S9(6) COMP.
"""
sdb, sde = [], []
for a, b in [(42, -1000), (9999, 500000)]:
    sdb.append(e_zoned(a,4,False) + e_binary(b,6,True))
    sde.append({"sd_a": dec_str(a,0), "sd_b": dec_str(b,0)})   # strings under strict decimal
assert len({len(r) for r in sdb}) == 1
write_optioned("strict_decimal", sd_cpy, b"".join(sdb), sde,
               {"strict_decimal": True}, record_length=len(sdb[0]))

print("\nBuild 3 fixtures written")

# ==========================================================================
# Build 3 finish: P positional scaling + display_pic_always_string
# ==========================================================================
ps_cpy = """      01  PS-REC.
          05  PS-UP     PIC 9(2)PPP.
          05  PS-DOWN   PIC PPP9(2).
          05  PS-NORM   PIC 9(3)V99.
"""
ps_rows = [(42, 42, 12345), (7, 3, 99)]
psb, pse = [], []
for up, dn, nm in ps_rows:
    psb.append(e_zoned(up,2,False) + e_zoned(dn,2,False) + e_zoned(nm,5,False))
    pse.append({"ps_up": up*1000, "ps_down": dec_str(dn,5), "ps_norm": dec_str(nm,2)})
assert len({len(r) for r in psb}) == 1
write_optioned("pscale", ps_cpy, b"".join(psb), pse, {}, record_length=len(psb[0]))

ds_cpy = """      01  DS-REC.
          05  DS-NUM    PIC S9(4).
"""
dsb, dse = [], []
for val in [42, -42]:
    dsb.append(e_zoned(val,4,True))
    dse.append({"ds_num": ("-" if val<0 else "") + str(abs(val)).rjust(4,"0")})
assert len({len(r) for r in dsb}) == 1
write_optioned("dispstr", ds_cpy, b"".join(dsb), dse, {"display_string": True}, record_length=len(dsb[0]))
print("\nBuild 3 finish fixtures written")

# ==========================================================================
# Build 4: OCCURS DEPENDING ON (variable-length records, RDW-framed)
# element = ODO-CODE X(3) + ODO-QTY 9(4) COMP-3 (3 bytes) = 6 bytes/occurrence
# record = ODO-COUNT 9(2) + count * 6
# ==========================================================================
odo_cpy = """      01  ODO-REC.
          05  ODO-COUNT  PIC 9(2).
          05  ODO-ITEM   OCCURS 1 TO 5 TIMES DEPENDING ON ODO-COUNT.
              10  ODO-CODE  PIC X(3).
              10  ODO-QTY   PIC 9(4) COMP-3.
"""
def _odo_rec(items):
    body = e_zoned(len(items), 2, False)
    for code, qty in items:
        body += e_text(code, 3) + e_packed(qty, 4, False)
    return body

odo_data = [
    [("AAA", 10), ("BBB", 20)],
    [("CCC", 1), ("DDD", 2), ("EEE", 3)],
    [("ZZZ", 9999)],
]
blob = b""
odo_exp = []
for items in odo_data:
    body = _odo_rec(items)
    blob += _rdw(len(body) + 4, big=True) + body   # RDW framing (variable length)
    odo_exp.append({
        "odo_count": len(items),
        "odo_item": [{"odo_code": c, "odo_qty": q} for c, q in items],
    })
# framing = rdw; options carries variable_size_occurs implicitly (default on)
with open(os.path.join(OUT, "odo.cpy"), "w") as f: f.write(odo_cpy)
with open(os.path.join(OUT, "odo.dat"), "wb") as f: f.write(blob)
json.dump({"case": "odo", "copybook": "odo.cpy", "data": "odo.dat",
           "record_format": "rdw", "code_page": "cp037", "record_length": 0,
           "framing": {"record_format": "rdw"},
           "records": odo_exp},
          open(os.path.join(OUT, "odo.expected.json"), "w"), indent=2)
print(f"odo            bytes={len(blob)} records={len(odo_exp)} (variable length, RDW)")

# --- larger redefiner: RD2-BIG (10 bytes) redefines RD2-SMALL (4 bytes) ---
rd2_cpy = """      01  RD2-REC.
          05  RD2-KIND    PIC X.
          05  RD2-SMALL   PIC X(4).
          05  RD2-BIG  REDEFINES RD2-SMALL  PIC X(10).
          05  RD2-TAIL    PIC 9(2).
"""
# record length must be 1 + max(4,10) + 2 = 13
rd2b, rd2e = [], []
for kind, big, tail in [("A", "HELLOWORLD", 42), ("B", "GOODBYE-XX", 7)]:
    # RD2-TAIL starts at offset 1+10=11
    rec = e_text(kind,1) + e_text(big,10) + e_zoned(tail,2,False)
    assert len(rec) == 13, len(rec)
    rd2b.append(rec)
    rd2e.append({"rd2_kind": kind, "rd2_small": big[:4], "rd2_big": big, "rd2_tail": tail})
write_optioned("redefines_big", rd2_cpy, b"".join(rd2b), rd2e, {}, record_length=13)
print("redefines_big  larger-redefiner sizing")
print("\nBuild 4 fixtures written")

# ==========================================================================
# Build 4: record_length_field and record_length_map (variable records whose
# length comes from a header field).
# ==========================================================================
def write_lenfield(case, copybook, blob, expected, options, record_length=0):
    with open(os.path.join(OUT, f"{case}.cpy"), "w") as f: f.write(copybook)
    with open(os.path.join(OUT, f"{case}.dat"), "wb") as f: f.write(blob)
    json.dump({"case": case, "copybook": f"{case}.cpy", "data": f"{case}.dat",
               "record_format": "fixed", "code_page": "cp037",
               "record_length": record_length, "options": options, "records": expected},
              open(os.path.join(OUT, f"{case}.expected.json"), "w"), indent=2)
    print(f"{case:14} bytes={len(blob)} records={len(expected)} opts={list(options)}")

# rlfield: RL-LEN 9(2) value = total record length; RL-CODE X(3)
rlf_cpy = """      01  RL-REC.
          05  RL-LEN    PIC 9(2).
          05  RL-CODE   PIC X(3).
"""
blob = e_zoned(5,2,False) + e_text("AAA",3)                # 5 bytes
blob += e_zoned(8,2,False) + e_text("BBB",3) + e_text("XYZ",3)  # 8 bytes (3 trailing ignored)
write_lenfield("rlfield", rlf_cpy, blob,
               [{"rl_len": 5, "rl_code": "AAA"}, {"rl_len": 8, "rl_code": "BBB"}],
               {"record_length_field": "RL-LEN"})

# rlmap: RM-TYPE X (discriminator) -> length via map; RM-CODE X(3)
rlm_cpy = """      01  RM-REC.
          05  RM-TYPE   PIC X.
          05  RM-CODE   PIC X(3).
"""
blob = e_text("A",1) + e_text("AAA",3) + e_text("x",1)             # 5 bytes (A->5)
blob += e_text("B",1) + e_text("BBB",3) + e_text("xxxx",4)         # 8 bytes (B->8)
write_lenfield("rlmap", rlm_cpy, blob,
               [{"rm_type": "A", "rm_code": "AAA"}, {"rm_type": "B", "rm_code": "BBB"}],
               {"record_length_field": "RM-TYPE", "record_length_map": {"A": 5, "B": 8}})

print("\nrecord-length-field fixtures written")

# ==========================================================================
# Build 5: multisegment — one file, two record types selected by MS-TYPE.
# MS-COMPANY (10 bytes) and MS-PERSON REDEFINES it (6 bytes); record length by
# record_length_map; only the matching redefine is populated; generate_record_id.
# ==========================================================================
ms_cpy = """      01  MS-REC.
          05  MS-TYPE     PIC X.
          05  MS-COMPANY.
              10  MS-CNAME  PIC X(6).
              10  MS-CID    PIC 9(4).
          05  MS-PERSON  REDEFINES MS-COMPANY.
              10  MS-PNAME  PIC X(4).
              10  MS-PAGE   PIC 9(2).
"""
blob = e_text("C",1) + e_text("ACME",6) + e_zoned(42,4,False)     # 11 bytes (C)
blob += e_text("P",1) + e_text("BOB",4) + e_zoned(30,2,False)     # 7 bytes  (P)
ms_exp = [
    {"ms_type": "C", "ms_company": {"ms_cname": "ACME", "ms_cid": 42},
     "ms_person": None, "record_id": 0},
    {"ms_type": "P", "ms_company": None,
     "ms_person": {"ms_pname": "BOB", "ms_page": 30}, "record_id": 1},
]
json.dump({"case": "multiseg", "copybook": "multiseg.cpy" and "ms.cpy", "data": "ms.dat",
           "record_format": "fixed", "code_page": "cp037", "record_length": 0,
           "options": {
               "record_length_field": "MS-TYPE",
               "record_length_map": {"C": 11, "P": 7},
               "segment_field": "MS-TYPE",
               "redefine_segment_id_map": {"MS-COMPANY": "C", "MS-PERSON": "P"},
               "generate_record_id": True,
           },
           "records": ms_exp},
          open(os.path.join(OUT, "multiseg.expected.json"), "w"), indent=2)
open(os.path.join(OUT, "ms.cpy"), "w").write(ms_cpy)
open(os.path.join(OUT, "ms.dat"), "wb").write(blob)
print(f"multiseg       bytes={len(blob)} records={len(ms_exp)} (segment selection + record_id)")

# ==========================================================================
# Build 5.1: hierarchical Seg_Id, FILLER dropping, keep_original
# ==========================================================================
# hier: root ('R') / child ('C') records -> Seg_Id0 groups roots, Seg_Id1 per child
hi_cpy = """      01  HI-REC.
          05  HI-TYPE   PIC X.
          05  HI-VAL    PIC X(3).
"""
hi_rows = [("R","AAA"),("C","BBB"),("C","CCC"),("R","DDD"),("C","EEE")]
blob = b"".join(e_text(t,1)+e_text(v,3) for t,v in hi_rows)
seg0=0; seg1=0; hi_exp=[]
for t,v in hi_rows:
    if t=="R":
        seg0+=1; seg1=0; s0=seg0; s1=None
    else:
        seg1+=1; s0=seg0; s1=seg1
    hi_exp.append({"hi_type":t,"hi_val":v,"seg_id0":s0,"seg_id1":s1})
write_optioned("hier", hi_cpy, blob, hi_exp,
               {"segment_field":"HI-TYPE","segment_id_level0":"R"}, record_length=4)

# filler: drop_value_fillers removes FILLER columns
fl_cpy = """      01  FL-REC.
          05  FL-A      PIC X(2).
          05  FILLER    PIC X(3).
          05  FL-B      PIC 9(2).
"""
fl_rows = [("XY",42),("ZW",7)]
blob = b"".join(e_text(a,2)+e_text("...",3)+e_zoned(b,2,False) for a,b in fl_rows)
fl_exp = [{"fl_a":a,"fl_b":b} for a,b in fl_rows]
write_optioned("filler", fl_cpy, blob, fl_exp, {"drop_value_fillers":True}, record_length=7)

# keepog: keep_original wraps fields under the 01 name
ko_cpy = """      01  KO-REC.
          05  KO-A      PIC 9(2).
          05  KO-B      PIC X(3).
"""
ko_rows = [(42,"ABC"),(7,"XYZ")]
blob = b"".join(e_zoned(a,2,False)+e_text(b,3) for a,b in ko_rows)
ko_exp = [{"ko_rec":{"ko_a":a,"ko_b":b}} for a,b in ko_rows]
write_optioned("keepog", ko_cpy, blob, ko_exp, {"schema_keep_original":True}, record_length=5)

print("\nBuild 5.1 fixtures written")

# ==========================================================================
# Build 5.2/6.2 close-out: ascii, non_terminals, debug, nest_children,
# segment_id_prefix, on_field_error=null
# ==========================================================================
def write_opt(case, cpy, blob, exp, options, record_length=0, code_page="cp037"):
    open(os.path.join(OUT, f"{case}.cpy"),"w").write(cpy)
    open(os.path.join(OUT, f"{case}.dat"),"wb").write(blob)
    json.dump({"case":case,"copybook":f"{case}.cpy","data":f"{case}.dat",
               "record_format":options.get("_format","fixed"),"code_page":code_page,
               "record_length":record_length,
               "options":{k:v for k,v in options.items() if not k.startswith("_")},
               "records":exp}, open(os.path.join(OUT,f"{case}.expected.json"),"w"), indent=2)
    print(f"{case:12} bytes={len(blob)} records={len(exp)}")

# ascii: newline-delimited ASCII text; numeric digits are ASCII
as_cpy = """      01  AS-REC.
          05  AS-NAME   PIC X(5).
          05  AS-NUM    PIC 9(3).
"""
blob = b"ALICE042\nBOB  007\n"
as_exp = [{"as_name":"ALICE","as_num":42},{"as_name":"BOB","as_num":7}]
write_opt("ascii", as_cpy, blob, as_exp, {"_format":"d"}, code_page="ascii")

# non_terminals: NT-GRP kept as raw string too
nt_cpy = """      01  NT-REC.
          05  NT-GRP.
              10  NT-A   PIC X(2).
              10  NT-B   PIC X(2).
          05  NT-C   PIC 9(1).
"""
blob = e_text("AB",2)+e_text("CD",2)+e_zoned(5,1,False)
nt_exp = [{"nt_grp":{"nt_a":"AB","nt_b":"CD"},"nt_grp_raw":"ABCD","nt_c":5}]
write_opt("nonterm", nt_cpy, blob, nt_exp, {"non_terminals":"NT-GRP"}, record_length=5)

# debug: per-field debug hex column
db_cpy = """      01  DB-REC.
          05  DB-A   PIC 9(2).
"""
blob = e_zoned(42,2,False)
db_exp = [{"db_a":42,"db_a_debug":blob.hex()}]
write_opt("debug", db_cpy, blob, db_exp, {"debug":True}, record_length=2)

# nest_children: level-1 children nested under level-0 roots
ns_cpy = """      01  NS-REC.
          05  NS-TYPE  PIC X.
          05  NS-VAL   PIC X(3).
"""
rows=[("R","AAA"),("C","BBB"),("C","CCC"),("R","DDD"),("C","EEE")]
blob=b"".join(e_text(t,1)+e_text(v,3) for t,v in rows)
ns_exp=[
 {"ns_type":"R","ns_val":"AAA","children":[
    {"ns_type":"C","ns_val":"BBB"},{"ns_type":"C","ns_val":"CCC"}]},
 {"ns_type":"R","ns_val":"DDD","children":[
    {"ns_type":"C","ns_val":"EEE"}]},
]
write_opt("nest", ns_cpy, blob, ns_exp,
          {"segment_field":"NS-TYPE","segment_id_level0":"R","nest_children":True}, record_length=4)

# segment_id_prefix: seg ids as prefixed strings
pf_cpy = """      01  PF-REC.
          05  PF-TYPE  PIC X.
          05  PF-VAL   PIC X(3).
"""
rows=[("R","AAA"),("C","BBB")]
blob=b"".join(e_text(t,1)+e_text(v,3) for t,v in rows)
pf_exp=[
 {"pf_type":"R","pf_val":"AAA","seg_id0":"seg_1","seg_id1":None},
 {"pf_type":"C","pf_val":"BBB","seg_id0":"seg_1","seg_id1":"seg_1"},
]
write_opt("segprefix", pf_cpy, blob, pf_exp,
          {"segment_field":"PF-TYPE","segment_id_level0":"R","segment_id_prefix":"seg"}, record_length=4)

# on_field_error=null: invalid packed nibble -> null
fe_cpy = """      01  FE-REC.
          05  FE-A   PIC 9(2).
          05  FE-B   PIC 9(2) COMP-3.
"""
blob = e_zoned(12,2,False) + bytes([0xAB,0xCD])   # FE-B has invalid packed nibbles
fe_exp = [{"fe_a":12,"fe_b":None}]
write_opt("fielderr", fe_cpy, blob, fe_exp, {"on_field_error_null":True}, record_length=4)

print("\nclose-out fixtures written")

# ==========================================================================
# Close-out tails: ascii_charset (latin1) and corrupt_fields
# ==========================================================================
# latin1: byte 0xE9 -> 'é'
ac_cpy = """      01  AC-REC.
          05  AC-NAME  PIC X(2).
"""
blob = bytes([0x41, 0xE9])  # "Aé" in latin1
ac_exp = [{"ac_name": "A\u00e9"}]
open(os.path.join(OUT,"latin1.cpy"),"w").write(ac_cpy)
open(os.path.join(OUT,"latin1.dat"),"wb").write(blob)
json.dump({"case":"latin1","copybook":"latin1.cpy","data":"latin1.dat",
           "record_format":"fixed","code_page":"latin1","record_length":2,
           "options":{},"records":ac_exp},
          open(os.path.join(OUT,"latin1.expected.json"),"w"),indent=2)
print("latin1        ascii_charset (ISO-8859-1)")

# corrupt_fields: invalid packed nibble nulls CF-B and lists it
cf_cpy = """      01  CF-REC.
          05  CF-A   PIC 9(2).
          05  CF-B   PIC 9(2) COMP-3.
"""
blob = e_zoned(12,2,False) + bytes([0xAB,0xCD])
cf_exp = [{"cf_a":12,"cf_b":None,"_corrupt_fields":["cf_b"]}]
write_opt("corruptf", cf_cpy, blob, cf_exp,
          {"on_field_error_null":True,"corrupt_fields":True}, record_length=4)

print("\ntails fixtures written")
