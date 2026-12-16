#!/usr/bin/env python3
"""
two_time_pad.py - keystream-hergebruik kraken op NIEUWE data.

Zelfde keystream twee keer gebruikt (stream cipher, RC4, CTR met vaste nonce,
"Office 97 met zelfde wachtwoord", ...) =>  C1 xor C2 = P1 xor P2.

GEBRUIK (bestanden mogen hex of ruwe bytes zijn):
  # je kent de plaintext van bestand 1 -> ontsleutel de rest:
  python3 two_time_pad.py a.enc b.enc --known-plain-file a.txt
  python3 two_time_pad.py a.enc b.enc --known-plain "EmployeeID,Dept,..."
  # je kent niks -> crib-dragging met woordenlijst:
  python3 two_time_pad.py a.enc b.enc --crib "flag" --crib "CONFIDENTIAL"
Opties: --kpi N (welk bestand je plaintext kent, default 0), --flag-prefix cns
"""
import sys, re, argparse

def read_blob(path):
    raw = open(path, "rb").read()
    compact = "".join(raw.decode("latin1").split())
    if compact and len(compact) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact):
        return bytes.fromhex(compact)          # hex-bestand
    return raw                                  # ruwe bytes
def xor(a, b): return bytes(x ^ y for x, y in zip(a, b))
def printable(b): return all(32 <= c < 127 or c in (9, 10, 13) for c in b)

def solve_known(cts, kp, kpi, flagpat):
    ks = xor(cts[kpi], kp)                       # keystream = C_known xor P_known
    for i, ct in enumerate(cts):
        pt = xor(ct, ks)
        shown = "".join(chr(c) if 32 <= c < 127 or c == 10 else "·" for c in pt)
        print(f"\n=== bestand {i} (· = buiten bekende keystream) ===\n{shown}")
        m = re.search(flagpat, shown)
        if m: print(">>> FLAG:", m.group(0))

def crib_drag(cts, cribs, flagpat):
    c1, c2 = cts[0], cts[1]
    X = xor(c1, c2)                              # = P1 xor P2
    allcribs = list(cribs) + [flagpat.split("\\")[0], "the ", "CONFIDENTIAL", "Date", "Dear"]
    for crib in allcribs:
        cb = crib.encode()
        for i in range(len(X) - len(cb) + 1):
            o = xor(X[i:i+len(cb)], cb)
            if printable(o) and sum(chr(c).isalpha() or c == 32 for c in o) >= max(2, len(cb)-1):
                print(f"crib {crib!r:16} @ {i:3d} -> andere kant: {o!r}")

if __name__ == "__main__" and "--selftest" not in sys.argv:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--known-plain"); ap.add_argument("--known-plain-file")
    ap.add_argument("--kpi", type=int, default=0)
    ap.add_argument("--crib", action="append", default=[])
    ap.add_argument("--flag-prefix", default="cns")
    a = ap.parse_args()
    cts = [read_blob(f) for f in a.files]
    flagpat = a.flag_prefix + r"\{[^}]*\}"
    if a.known_plain or a.known_plain_file:
        kp = a.known_plain.encode() if a.known_plain else open(a.known_plain_file, "rb").read()
        solve_known(cts, kp, a.kpi, flagpat)
    else:
        if len(cts) < 2: sys.exit("crib-dragging heeft 2 bestanden nodig")
        crib_drag(cts, a.crib, flagpat)

# ===== ZELFTEST op VERSE random data (geen examendata) =====
if "--selftest" in sys.argv:
    import os
    ks = os.urandom(300)                          # geheime keystream
    p1 = b"EmployeeID,Dept,Budget\n1033,Finance,6700\n2044,Security,9001\n" + b"x"*200
    p2 = b"CONFIDENTIAL memo. The password rotation flag is cns{fresh_reuse_demo} ok." + b"y"*100
    c1 = xor(p1, ks); c2 = xor(p2, ks)
    open("/tmp/t1.enc","wb").write(c1.hex().encode())
    open("/tmp/t2.enc","wb").write(c2.hex().encode())
    print("[zelftest] ik ken p1, ontsleutel p2:")
    solve_known([read_blob("/tmp/t1.enc"), read_blob("/tmp/t2.enc")], p1, 0, r"cns\{[^}]*\}")
