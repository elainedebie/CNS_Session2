#!/usr/bin/env python3
"""
wot_solve.py - Web of Trust: volg de handtekening-keten vanaf de root,
vind de sleutel aan het einde, zoek de bijbehorende secret in de vaults,
ontsleutel message.asc. Werkt op NIEUWE keyrings.

GEBRUIK:
  python3 wot_solve.py --dir pad/naar/dist --root <ROOT_FINGERPRINT>
Mappen/bestanden die hij zoekt in --dir: root.asc, keys/*.asc, pubring.asc,
secrets/vault-*.asc (of --secrets GLOB), message.asc (of --message BESTAND).

Waarom dit generiek is (varianten):
  * langere/kortere keten        -> BFS vanaf root, elke diepte
  * lok-clusters los van de root -> alleen bereikbare sleutels tellen
  * cycli in de graaf            -> visited-set
  * vervalste/verlopen sigs      -> alleen 'sig:!:' (crypto-geverifieerd) + cert-types 10-13
  * dubbelzinnig 'einde'         -> probeer alle bereikbare sleutels, diepste eerst,
                                    en laat de ontsleuteling beslissen welke klopt
"""
import os, sys, glob, subprocess, tempfile, argparse, re

def gpg(home, *args, inp=None):
    cmd = ["gpg", "--batch", "--pinentry-mode", "loopback", "--homedir", home] + list(args)
    return subprocess.run(cmd, input=inp, capture_output=True)

def keyid_of(home, path):
    out = gpg(home, "--list-packets", path).stdout.decode(errors="replace")
    m = re.search(r"keyid ([0-9A-Fa-f]+)", out)
    return m.group(1).upper() if m else None

def build_graph(home):
    """edges: signer_fpr -> set(signed_fpr), via crypto-geverifieerde certificeringen."""
    out = gpg(home, "--check-sigs", "--with-colons").stdout.decode(errors="replace")
    edges = {}; cur = None; kid2fpr = {}
    for line in out.splitlines():
        f = line.split(":")
        if f[0] == "pub": cur = None
        elif f[0] == "fpr" and cur is None:
            cur = f[9]; kid2fpr[cur[-16:]] = cur
        elif f[0] == "sig" and cur:
            good = (f[1] == "!")                      # crypto-geverifieerd
            cls  = f[10][:2] if len(f) > 10 else ""
            if good and cls in ("10","11","12","13"): # echte certificering (geen 18=subkey)
                signer_fpr = f[12] if len(f) > 12 and f[12] else kid2fpr.get(f[4], f[4])
                if signer_fpr != cur:
                    edges.setdefault(signer_fpr, set()).add(cur)
    return edges

def reachable(edges, root):
    """BFS; geeft {fpr: diepte}."""
    seen = {root: 0}; stack = [root]
    while stack:
        n = stack.pop()
        for m in edges.get(n, ()):
            if m not in seen:
                seen[m] = seen[n] + 1; stack.append(m)
    return seen

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--root", required=True, help="root fingerprint (spaties mogen)")
    ap.add_argument("--secrets", default="secrets/vault-*.asc")
    ap.add_argument("--message", default="message.asc")
    ap.add_argument("--passphrases", default=",", help="komma-lijst wachtwoorden om te proberen")
    a = ap.parse_args()
    D = a.dir; root = a.root.replace(" ", "").upper()
    home = tempfile.mkdtemp(prefix="wot_"); os.chmod(home, 0o700)

    pubs = [os.path.join(D,"root.asc")] + glob.glob(os.path.join(D,"keys","*.asc")) \
           + glob.glob(os.path.join(D,"pubring.asc"))
    gpg(home, "--import", *[p for p in pubs if os.path.exists(p)])

    edges = build_graph(home)
    reach = reachable(edges, root)
    print("[*] bereikbaar vanaf root (fpr: diepte):")
    for fpr, d in sorted(reach.items(), key=lambda kv: kv[1]):
        print(f"    d{d}  {fpr}")

    vaults = {keyid_of(home, v): v for v in sorted(glob.glob(os.path.join(D, a.secrets)))}
    msg = os.path.join(D, a.message)

    # kandidaten: bereikbare sleutels, DIEPSTE eerst (einde van de keten)
    cands = [f for f,_ in sorted(reach.items(), key=lambda kv:-kv[1]) if f != root]
    for fpr in cands:
        v = vaults.get(fpr[-16:])
        if not v: continue
        for pw in a.passphrases.split(","):
            gpg(home, "--passphrase", pw, "--import", v)
            r = gpg(home, "--passphrase", pw, "--decrypt", msg)
            text = r.stdout.decode(errors="replace")
            if "cns{" in text or (r.returncode == 0 and text.strip()):
                print(f"\n[+] eind-sleutel: {fpr}  (vault {os.path.basename(v)})")
                print("[+] bericht:\n" + text)
                m = re.search(r"cns\{[^}]*\}", text)
                if m: print("[+] FLAG:", m.group(0))
                return
    print("[-] geen bereikbare sleutel kon message.asc ontsleutelen.")

if __name__ == "__main__":
    main()
