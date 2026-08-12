#!/usr/bin/env python3
"""Generate DB2 (z/OS) UNLOAD conformance fixtures for copyparq.

DB2 UNLOAD has no copybook. Its schema lives in the LOAD control statement DB2
emits alongside the data (the SYSPUNCH card). This script emits, for each table:

  testdata/db2/<name>.ctl     the LOAD control card (schema source)
  testdata/db2/<name>.dat     the EBCDIC binary unload data (fixed-length records)
  testdata/db2/<name>.oracle.json   hand-computed expected decoded values

The .dat encodings follow DB2 for z/OS physical formats:
  CHAR(n)          n bytes EBCDIC, space (0x40) padded
  VARCHAR(n)       2-byte big-endian length + n bytes EBCDIC (fixed area)
  SMALLINT/INT/BIGINT  2/4/8-byte big-endian two's-complement
  DECIMAL(p,s)     packed decimal, ceil((p+1)/2) bytes, sign nibble C/D
  DOUBLE           8-byte IBM hexadecimal floating point (HFP)
  DATE             10-byte EBCDIC 'YYYY-MM-DD'
  TIMESTAMP        26-byte EBCDIC 'YYYY-MM-DD-HH.MM.SS.NNNNNN'
  nullable column  1-byte null indicator (0xFF = null) at NULLIF(pos)

The oracle is computed independently (in Python) so it does not depend on the Go
decoder under test — the whole point of the harness.
"""
import json
import os
import struct
from decimal import Decimal

OUT = os.path.join(os.path.dirname(__file__), "..", "testdata", "db2")

EBCDIC_SPACE = 0x40


# ---- encoders (DB2 z/OS physical formats) ----------------------------------

def eb(s: str, n: int) -> bytes:
    """EBCDIC (cp037), right-padded with EBCDIC space to n bytes."""
    b = s.encode("cp037")
    if len(b) > n:
        raise ValueError(f"{s!r} exceeds {n} bytes")
    return b + bytes([EBCDIC_SPACE]) * (n - len(b))


def packed(value, p: int, s: int) -> bytes:
    """DECIMAL(p,s) as packed decimal: ceil((p+1)/2) bytes, sign nibble C/D."""
    d = Decimal(str(value))
    scaled = int((d * (Decimal(10) ** s)).to_integral_value())
    neg = scaled < 0
    nbytes = (p + 1 + 1) // 2
    ndigits = nbytes * 2 - 1
    digits = str(abs(scaled)).rjust(ndigits, "0")
    if len(digits) > ndigits:
        raise ValueError(f"{value} overflows DECIMAL({p},{s})")
    nibbles = [int(c) for c in digits] + [0x0D if neg else 0x0C]
    out = bytearray()
    for i in range(0, len(nibbles), 2):
        out.append((nibbles[i] << 4) | nibbles[i + 1])
    return bytes(out)


def hfp_double(f: float) -> bytes:
    """IBM System/390 hexadecimal floating point, 8 bytes (double)."""
    if f == 0.0:
        return b"\x00" * 8
    sign = 1 if f < 0 else 0
    m = abs(f)
    exp = 0
    while m >= 1.0:
        m /= 16.0
        exp += 1
    while m < 1.0 / 16.0:
        m *= 16.0
        exp -= 1
    char = exp + 64
    frac = int(round(m * (1 << 56)))
    if frac >= (1 << 56):  # rounding carried out of range
        frac >>= 4
        char += 1
    if not 0 <= char <= 127:
        raise ValueError(f"HFP exponent out of range for {f}")
    return bytes([(sign << 7) | (char & 0x7F)]) + frac.to_bytes(7, "big")


def hfp_double_decode(b: bytes) -> float:
    """Inverse of hfp_double — used to compute the exact oracle value."""
    if b == b"\x00" * 8:
        return 0.0
    sign = -1.0 if (b[0] & 0x80) else 1.0
    char = b[0] & 0x7F
    frac = int.from_bytes(b[1:8], "big")
    return sign * frac / (1 << 56) * (16.0 ** (char - 64))


# ---- DECFLOAT (IEEE 754 decimal64/decimal128, DPD) --------------------------

def _bcd2dpd(d1, d2, d3):
    bits = lambda v: [(v >> i) & 1 for i in range(3, -1, -1)]
    a, b, c, d = bits(d1); e, f, g, h = bits(d2); i, j, k, m = bits(d3)
    nt = lambda z: z ^ 1
    p = b | (a & j) | (a & f & i); q = c | (a & k) | (a & g & i); r = d
    s = (f & (nt(a) | nt(i))) | (nt(a) & e & j) | (e & i)
    t = g | (nt(a) & e & k) | (a & i); u = h
    v = a | e | i; w = a | (e & i) | (nt(e) & j); x = e | (a & i) | (nt(a) & k); y = m
    return (p << 9) | (q << 8) | (r << 7) | (s << 6) | (t << 5) | (u << 4) | (v << 3) | (w << 2) | (x << 1) | y


_DF = {8: (5, 8, 398), 16: (11, 12, 6176)}


def decfloat(dstr: str, nbytes: int) -> bytes:
    """Encode a decimal string as DECFLOAT (DPD), big-endian."""
    ndec, ecbits, bias = _DF[nbytes]
    ndigits = 1 + ndec * 3
    neg = dstr.startswith("-")
    body = dstr.lstrip("+-")
    if "." in body:
        ip, fp = body.split(".")
        digits, exp = (ip + fp), -len(fp)
    else:
        digits, exp = body, 0
    ds = digits.rjust(ndigits, "0")
    if len(ds) > ndigits:
        raise ValueError(f"{dstr} exceeds DECFLOAT capacity")
    biased = exp + bias
    emsb = (biased >> ecbits) & 3
    expcont = biased & ((1 << ecbits) - 1)
    msd = int(ds[0])
    combo = ((emsb << 3) | msd) if msd < 8 else ((0b11 << 3) | (emsb << 1) | (msd & 1))
    val = ((1 if neg else 0) << (nbytes * 8 - 1)) | (combo << (nbytes * 8 - 6)) | (expcont << (nbytes * 8 - 6 - ecbits))
    rest = ds[1:]
    cb = 0
    for i in range(0, len(rest), 3):
        cb = (cb << 10) | _bcd2dpd(int(rest[i]), int(rest[i + 1]), int(rest[i + 2]))
    return (val | cb).to_bytes(nbytes, "big")


def decfloat_oracle(dstr: str, nbytes: int) -> str:
    """The normalized string copyparq's Go decoder produces (leading zeros
    stripped, decimal point placed by the exponent)."""
    neg = dstr.startswith("-")
    body = dstr.lstrip("+-")
    if "." in body:
        ip, fp = body.split(".")
        digits, exp = (ip + fp), -len(fp)
    else:
        digits, exp = body, 0
    d = digits.lstrip("0") or "0"
    if exp >= 0:
        out = d + "0" * exp
    else:
        f = -exp
        out = (d[:len(d) - f] + "." + d[len(d) - f:]) if len(d) > f else "0." + "0" * (f - len(d)) + d
    if neg and any(ch in "123456789" for ch in out):
        out = "-" + out
    return out


def _dpd2bcd(D):
    b = [(D >> i) & 1 for i in range(9, -1, -1)]
    p, q, r, s, t, u, v, w, x, y = b
    nt = lambda z: z ^ 1
    a = (v & w) & (nt(s) | t | nt(x)); bb = p & (nt(v) | nt(w) | (s & nt(t) & x)); c = q & (nt(v) | nt(w) | (s & nt(t) & x)); d = r
    e = v & ((nt(w) & x) | (nt(t) & x) | (s & x)); f = (s & (nt(v) | nt(x))) | (p & nt(s) & t & v & w & x); g = (t & (nt(v) | nt(x))) | (q & nt(s) & t & w); h = u
    i = v & ((nt(w) & nt(x)) | (w & x & (s | t))); j = (nt(v) & w) | (s & v & nt(w) & x) | (p & w & (nt(x) | (nt(s) & nt(t)))); k = (nt(v) & x) | (t & nt(w) & x) | (q & v & w & (nt(x) | (nt(s) & nt(t)))); m = y
    return (a << 3 | bb << 2 | c << 1 | d, e << 3 | f << 2 | g << 1 | h, i << 3 | j << 2 | k << 1 | m)


def decfloat_decode(raw: bytes) -> str:
    """Decode DECFLOAT bytes (mirrors the Go decoder) — for round-trip verify."""
    ndec, ecbits, bias = _DF[len(raw)]
    val = int.from_bytes(raw, "big"); nbits = len(raw) * 8
    sign = (val >> (nbits - 1)) & 1
    combo = (val >> (nbits - 6)) & 0x1F
    g0, g1, g2, g3, g4 = (combo >> 4) & 1, (combo >> 3) & 1, (combo >> 2) & 1, (combo >> 1) & 1, combo & 1
    if g0 and g1:
        if g2 and g3:
            return "NaN" if g4 else ("-Infinity" if sign else "Infinity")
        msd = 8 | g4; emsb = (g2 << 1) | g3
    else:
        msd = (g2 << 2) | (g3 << 1) | g4; emsb = (g0 << 1) | g1
    expcont = (val >> (nbits - 6 - ecbits)) & ((1 << ecbits) - 1)
    exp = ((emsb << ecbits) | expcont) - bias
    coefbits = val & ((1 << (ndec * 10)) - 1)
    digs = str(msd)
    for i in range(ndec - 1, -1, -1):
        digs += "".join(str(x) for x in _dpd2bcd((coefbits >> (i * 10)) & 0x3FF))
    d = digs.lstrip("0") or "0"
    if exp >= 0:
        out = d + "0" * exp
    else:
        f = -exp
        out = (d[:len(d) - f] + "." + d[len(d) - f:]) if len(d) > f else "0." + "0" * (f - len(d)) + d
    if sign and any(ch in "123456789" for ch in out):
        out = "-" + out
    return out


# ---- schema definition ------------------------------------------------------
# Each column: (name, type, spec). Positions are computed automatically.
# A nullable column is preceded by a 1-byte null indicator.

def build():
    os.makedirs(OUT, exist_ok=True)

    # Table SCHEMA.CUSTOMER
    columns = [
        # (name, type, args, nullable)
        ("ACCT_ID",  "INTEGER",   {},                False),
        ("REGION",   "SMALLINT",  {},                False),
        ("CUST_NAME","CHAR",      {"n": 20},         False),
        ("BALANCE",  "DECIMAL",   {"p": 13, "s": 2}, False),
        ("RATE",     "DOUBLE",    {},                False),
        ("FEE",      "DECFLOAT",  {"bytes": 8},      False),
        ("BIGNUM",   "DECFLOAT",  {"bytes": 16},     True),
        ("OPEN_DATE","DATE",      {},                False),
        ("LAST_TS",  "TIMESTAMP", {},                False),
        ("STATUS",   "CHAR",      {"n": 1},          True),
        ("NOTE",     "VARCHAR",   {"n": 20},         True),
    ]

    rows = [
        {"ACCT_ID": 42,     "REGION": 1,  "CUST_NAME": "ACME TOOLS",
         "BALANCE": "1234.56", "RATE": 3.5, "FEE": "12.50", "BIGNUM": "1234567890.12345",
         "OPEN_DATE": "2021-03-14",
         "LAST_TS": "2021-03-14-09.30.00.000000", "STATUS": "A", "NOTE": "priority"},
        {"ACCT_ID": 7,      "REGION": -3, "CUST_NAME": "BETA CORP",
         "BALANCE": "-98.70", "RATE": -0.125, "FEE": "-3.14159", "BIGNUM": None,
         "OPEN_DATE": "2019-11-02",
         "LAST_TS": "2019-11-02-23.59.59.500000", "STATUS": None, "NOTE": "on hold"},
        {"ACCT_ID": 99999,  "REGION": 250, "CUST_NAME": "Z",
         "BALANCE": "0.00", "RATE": 0.0, "FEE": "0.00", "BIGNUM": "99999999999999999999999999999999",
         "OPEN_DATE": "2000-01-01",
         "LAST_TS": "2000-01-01-00.00.00.000000", "STATUS": "C", "NOTE": None},
        {"ACCT_ID": -2147483648, "REGION": 32767, "CUST_NAME": "MAX EDGE NAME HERE!!",
         "BALANCE": "99999999999.99", "RATE": 1234.5,
         "FEE": "9999999999999.99", "BIGNUM": "-0.000001", "OPEN_DATE": "1999-12-31",
         "LAST_TS": "1999-12-31-12.00.00.123456", "STATUS": "X", "NOTE": "twenty-char-string!!"},
    ]

    # Assign 1-based positions, build the LOAD card and the record encoders.
    pos = 1
    card_lines = []
    plan = []  # (col, start, encoders/meta)
    for name, typ, args, nullable in columns:
        nullif = None
        if nullable:
            nullif = pos
            pos += 1  # 1-byte null indicator
        start = pos
        if typ == "CHAR":
            width = args["n"]
            ctl = f"CHAR({width})"
        elif typ == "VARCHAR":
            width = 2 + args["n"]
            ctl = "VARCHAR"
        elif typ == "SMALLINT":
            width = 2; ctl = "SMALLINT"
        elif typ == "INTEGER":
            width = 4; ctl = "INTEGER"
        elif typ == "BIGINT":
            width = 8; ctl = "BIGINT"
        elif typ == "DECIMAL":
            width = (args["p"] + 1 + 1) // 2
            ctl = f"DECIMAL({args['p']},{args['s']})"
        elif typ == "DOUBLE":
            width = 8; ctl = "FLOAT"
        elif typ == "DECFLOAT":
            width = args["bytes"]; ctl = "DECFLOAT" if width == 8 else "DECFLOAT(34)"
        elif typ == "DATE":
            width = 10; ctl = "DATE EXTERNAL"
        elif typ == "TIMESTAMP":
            width = 26; ctl = "TIMESTAMP EXTERNAL"
        else:
            raise ValueError(typ)
        end = start + width - 1
        clause = f"  {name:<10} POSITION({start}:{end}) {ctl}"
        if nullif is not None:
            clause += f" NULLIF({nullif})=X'FF'"
        card_lines.append(clause)
        plan.append((name, typ, args, nullable, start, width, nullif))
        pos = end + 1

    reclen = pos - 1

    # LOAD control card
    card = "LOAD DATA INDDN SYSREC LOG NO\n"
    card += "INTO TABLE SCHEMA.CUSTOMER\n(\n"
    card += "\n,\n".join(card_lines) + "\n)\n"
    with open(os.path.join(OUT, "customer.ctl"), "w") as f:
        f.write(card)

    # Encode records + build oracle
    data = bytearray()
    oracle = []
    for r in rows:
        rec = bytearray([EBCDIC_SPACE]) * reclen
        exp = {}
        for name, typ, args, nullable, start, width, nullif in plan:
            v = r[name]
            off = start - 1
            if nullable:
                is_null = v is None
                rec[nullif - 1] = 0xFF if is_null else 0x00
                if is_null:
                    exp[name] = None
                    continue
            if typ == "CHAR":
                rec[off:off + width] = eb(v, width)
                exp[name] = v.rstrip()
            elif typ == "VARCHAR":
                body = v.encode("cp037")
                rec[off:off + 2] = struct.pack(">H", len(body))
                rec[off + 2:off + 2 + len(body)] = body
                # pad remainder with EBCDIC space (already spaces)
                exp[name] = v
            elif typ == "SMALLINT":
                rec[off:off + 2] = struct.pack(">h", v); exp[name] = v
            elif typ == "INTEGER":
                rec[off:off + 4] = struct.pack(">i", v); exp[name] = v
            elif typ == "BIGINT":
                rec[off:off + 8] = struct.pack(">q", v); exp[name] = v
            elif typ == "DECIMAL":
                rec[off:off + width] = packed(v, args["p"], args["s"]); exp[name] = str(v)
            elif typ == "DOUBLE":
                b = hfp_double(v); rec[off:off + 8] = b
                exp[name] = hfp_double_decode(b)  # exact bytes interpretation
            elif typ == "DECFLOAT":
                rec[off:off + width] = decfloat(str(v), width)
                exp[name] = decfloat_oracle(str(v), width)
            elif typ in ("DATE", "TIMESTAMP"):
                rec[off:off + width] = eb(v, width); exp[name] = v
        data += rec
        oracle.append(exp)

    with open(os.path.join(OUT, "customer.dat"), "wb") as f:
        f.write(data)
    with open(os.path.join(OUT, "customer.oracle.json"), "w") as f:
        json.dump({"table": "SCHEMA.CUSTOMER", "record_length": reclen, "rows": oracle},
                  f, indent=2)

    return reclen, len(rows), plan, data, oracle


def verify(reclen, nrows, plan, data, oracle):
    """Round-trip decode in Python to prove the encodings match the oracle."""
    assert len(data) == reclen * nrows, f"data {len(data)} != {reclen}*{nrows}"
    for i in range(nrows):
        rec = data[i * reclen:(i + 1) * reclen]
        exp = oracle[i]
        for name, typ, args, nullable, start, width, nullif in plan:
            off = start - 1
            if nullable and rec[nullif - 1] == 0xFF:
                assert exp[name] is None
                continue
            if typ == "CHAR":
                got = rec[off:off + width].decode("cp037").rstrip()
            elif typ == "VARCHAR":
                ln = struct.unpack(">H", rec[off:off + 2])[0]
                got = rec[off + 2:off + 2 + ln].decode("cp037")
            elif typ == "SMALLINT":
                got = struct.unpack(">h", rec[off:off + 2])[0]
            elif typ == "INTEGER":
                got = struct.unpack(">i", rec[off:off + 4])[0]
            elif typ == "BIGINT":
                got = struct.unpack(">q", rec[off:off + 8])[0]
            elif typ == "DECIMAL":
                got = decode_packed(rec[off:off + width], args["s"])
            elif typ == "DOUBLE":
                got = hfp_double_decode(rec[off:off + 8])
            elif typ == "DECFLOAT":
                got = decfloat_decode(rec[off:off + width])
            elif typ in ("DATE", "TIMESTAMP"):
                got = rec[off:off + width].decode("cp037").rstrip()
            assert str(got) == str(exp[name]), f"row {i} {name}: {got!r} != {exp[name]!r}"
    return True


def decode_packed(b: bytes, s: int) -> str:
    digits = ""
    for i, byte in enumerate(b):
        hi, lo = byte >> 4, byte & 0x0F
        digits += str(hi)
        if i < len(b) - 1:
            digits += str(lo)
        else:
            sign = "-" if lo in (0x0B, 0x0D) else ""
    intval = int(digits) if digits else 0
    if s:
        q = str(intval).rjust(s + 1, "0")
        out = q[:-s] + "." + q[-s:]
    else:
        out = str(intval)
    return sign + out


if __name__ == "__main__":
    reclen, nrows, plan, data, oracle = build()
    verify(reclen, nrows, plan, data, oracle)
    print(f"wrote testdata/db2/customer.{{ctl,dat,oracle.json}}  "
          f"({nrows} rows x {reclen} bytes = {len(data)} bytes) — round-trip verified")
