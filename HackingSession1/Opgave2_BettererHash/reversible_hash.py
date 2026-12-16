#!/usr/bin/env python3
"""
reversible_hash.py - keer een "zelfgemaakte" hash terug op NIEUWE opgaven.

TWEE manieren:

(A) AUTO (aanbevolen op het examen): black-box byte-voor-byte brute-force.
    Werkt als de hash LENGTE-BEHOUDEND is (input evenveel bytes als output) en
    de diffusie één kant op loopt (s[i] hangt van s[i-1] af, of van s[i+1]).
    Je plakt alleen de hash-functie erin; je hoeft NIETS met de hand om te keren.

(B) HANDMATIG: de bouwstenen rol/ror + een round-trip-check, als je zelf wil
    inverteren (sneller, maar foutgevoelig).

STAPPENPLAN examen:
  1. kopieer de hash-functie uit de opgave naar forward() hieronder
     (laat hem BYTES innemen en een hex-string teruggeven).
  2. zet de doel-digest in DIGEST.
  3. draai: python3 reversible_hash.py   -> hij print de preimage (de flag).
Lukt (A) niet, dan is de hash NIET omkeerbaar -> het is een brute-force/botsing-
opgave (beperkte charset of korte input).
"""

def rol(x, n): return ((x << n) | (x >> (8 - n))) & 0xff
def ror(x, n): return ((x >> n) | (x << (8 - n))) & 0xff

# ---------- (A) generieke black-box inverter ----------
def invert_auto(forward, digest):
    """forward(bytes)->hexstr ; digest=bytes. Probeert links->rechts en rechts->links."""
    L = len(digest)
    for direction in ("ltr", "rtl"):
        sol = bytearray(L)
        okdir = True
        order = range(L) if direction == "ltr" else range(L-1, -1, -1)
        for i in order:
            for b in range(256):
                sol[i] = b
                out = bytes.fromhex(forward(bytes(sol)))
                if len(out) != L: return None  # niet lengte-behoudend
                if direction == "ltr" and out[:i+1] == digest[:i+1]: break
                if direction == "rtl" and out[i:] == digest[i:]: break
            else:
                okdir = False; break
        if okdir and bytes.fromhex(forward(bytes(sol))) == digest:
            return bytes(sol)
    return None

# =================== PLAK HIER DE OPGAVE ===================
def forward(data: bytes) -> str:
    # <-- vervang dit door de hash uit de opgave; 'data' = bytes ipv msg.encode()
    s = bytearray(data)
    for rnd in range(8):
        for i in range(len(s)):
            x = s[i]
            x = rol(x ^ ((rnd * 23 + i * 17) & 0xff), (rnd ^ i) & 7)
            x = (x + ((rnd + 1) * (i + 3))) & 0xff
            s[i] = x
        for i in range(1, len(s)):
            s[i] ^= rol(s[i - 1], i & 7)
    return s.hex()

DIGEST = bytes.fromhex(
    "2647457a3b8ecb1cfedef2ce42958eeaa0016bb097c81b0948913d08e619a42e59f30e")
# ==========================================================

if __name__ == "__main__" and "--selftest" not in __import__("sys").argv:
    res = invert_auto(forward, DIGEST)
    if res is None:
        print("[-] niet auto-omkeerbaar -> brute-force/botsing-opgave")
    else:
        print("[+] preimage:", res)
        try: print("[+] FLAG:", res.decode())
        except: print("    (niet-printbaar)")

# ===== ZELFTEST op een ANDERE, verzonnen reversible hash =====
if "--selftest" in __import__("sys").argv:
    def other_hash(data: bytes) -> str:        # 5 rondes, andere ops/constanten
        s = bytearray(data)
        for rnd in range(5):
            for i in range(len(s)):
                x = s[i]
                x = (x + (rnd*rnd + i*13 + 7)) & 0xff
                x = ror(x, (i + rnd) & 7)
                x ^= (i * 91) & 0xff
                s[i] = x
            for i in range(1, len(s)):          # andere diffusie-ketting
                s[i] = (s[i] + rol(s[i-1], (i+1) & 7)) & 0xff
        return s.hex()
    secret = b"cns{a_totally_different_hash_variant}"
    dig = bytes.fromhex(other_hash(secret))
    print("[zelftest] onbekende hash, digest:", dig.hex())
    rec = invert_auto(other_hash, dig)
    print("[zelftest] hersteld:", rec)
    print("GESLAAGD" if rec == secret else "mislukt")
