#!/usr/bin/env python3
"""
verify_parts.py - detached-signature opgave, op NIEUWE data.

=== HOE WERKT HET (de kwetsbaarheid) ===
Een "detached signature" (.sig) is een losse handtekening over EEN bestand.
Ze bewijst: dit exacte bestand is niet gewijzigd sinds de ondertekenaar het tekende.
BELANGRIJK: een geldige handtekening over het NOTITIE-bericht (message.txt) zegt
NIETS over de bijlagen. Integriteit is PER ARTEFACT: elk bestand heeft zijn eigen
.sig en moet apart geverifieerd worden. De opgave buit dat uit: het bericht is
keurig ondertekend, maar een van de bijlagen is NA het tekenen aangepast -> die
.sig faalt. Je mag alleen de FLAG_PART-waarden van de GOED-geverifieerde bijlagen
gebruiken, op numerieke volgorde aan elkaar geplakt.

Wat 'goed' betekent hier: gpg zegt GOODSIG en VALIDSIG, en de ondertekenaar is
ECHT de verwachte sleutel (we checken de fingerprint), niet zomaar een geldige
handtekening van een willekeurige sleutel.

=== GEBRUIK ===
  python3 verify_parts.py --dir pad/naar/dist
  (importeert archivist.asc, verifieert elke *.txt.sig, plakt de geldige parts)
Opties: --pubkey archivist.asc  --glob "attachments/*.txt"  --field FLAG_PART
"""
import os, re, glob, subprocess, tempfile, argparse

def run(home, *a, extra=None):
    cmd = ["gpg","--batch","--homedir",home]+list(a)
    return subprocess.run(cmd, capture_output=True, text=True)

def signer_fprs(home, pubkey):
    """fingerprints die bij de geimporteerde sleutel(s) horen (de verwachte signer)."""
    out = run(home,"--with-colons","--import-options","show-only","--import",pubkey).stdout
    return {l.split(":")[9] for l in out.splitlines() if l.startswith("fpr")}

def verify(home, sigfile, datafile):
    """True alleen bij GOODSIG + VALIDSIG. Geeft ook de signer-fpr terug."""
    r = run(home,"--status-fd","1","--verify",sigfile,datafile)
    good = "GOODSIG" in r.stdout
    m = re.search(r"VALIDSIG ([0-9A-F]+)", r.stdout)
    return (good and m is not None), (m.group(1) if m else None)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--pubkey", default="archivist.asc")
    ap.add_argument("--glob", default="attachments/*.txt")
    ap.add_argument("--field", default="FLAG_PART")
    a = ap.parse_args()
    D = a.dir
    home = tempfile.mkdtemp(prefix="sig_"); os.chmod(home,0o700)
    pub = os.path.join(D, a.pubkey)
    run(home,"--import",pub)
    trusted = signer_fprs(home, pub)        # verwachte ondertekenaar(s)

    parts = []
    for datafile in sorted(glob.glob(os.path.join(D, a.glob))):
        sig = datafile + ".sig"
        if not os.path.exists(sig): continue
        ok, fpr = verify(home, sig, datafile)
        trusted_signer = ok and fpr in trusted
        txt = open(datafile, encoding="utf-8", errors="replace").read()
        m = re.search(a.field + r"(\d+)\s*=\s*(.+)", txt)
        label = os.path.basename(datafile)
        if trusted_signer and m:
            n, val = int(m.group(1)), m.group(2).strip()
            parts.append((n, val))
            print(f"GOED ✓  {label}  -> {a.field}{n}={val}")
        else:
            reason = "slechte/vervalste handtekening" if not trusted_signer else "geen FLAG_PART"
            print(f"BAD  ✗  {label}  ({reason}) -> GENEGEERD")

    parts.sort()
    flag = "".join(v for _, v in parts)
    print("\nFLAG:", flag)

if __name__ == "__main__":
    main()
