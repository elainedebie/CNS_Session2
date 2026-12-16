#!/usr/bin/env python3
"""
dsa_solve.py - herstel DSA private key x en ontsleutel de flag, op NIEUWE data.

GEBRUIK:  python3 dsa_solve.py challenge.json
JSON: p, q, g, y (getal OF hex-string) en "signatures":[{"message":..,"r":..,"s":..}, ...]
      optioneel "encrypted_flag": hex. message mag tekst of getal zijn.

Kernvergelijking:  s*k = H(m) + x*r (mod q).  Ken je k -> x = (s*k - H)*r^-1 mod q.

Probeert automatisch, per hash-variant (sha1/256/512, elk zowel %q als FIPS-truncatie,
plus 'message is al een getal'):
  1. nonce-hergebruik   (twee sigs met gelijke r)
  2. gerelateerde nonce (k2 = a*k1+b; scant a in 1..3, b in -64..64, of forceer met --rel)
  3. kleine nonce       (brute-force k tot 2^bits)
  4. bekende k          (--k K)
Stopt zodra pow(g,x,p)==y. Daarna ontsleutelt het de flag (diverse schema's).
"""
import sys, json, hashlib, argparse

def toint(v): return int(v,0) if isinstance(v,str) else v

def hash_variants(q):
    N=q.bit_length()
    bases={"sha256":hashlib.sha256,"sha1":hashlib.sha1,"sha512":hashlib.sha512}
    for name,h in bases.items():
        outbits=h().digest_size*8
        for mode in ("mod","trunc"):
            def mk(h=h,outbits=outbits,mode=mode):
                def H(msg):
                    if isinstance(msg,int): return msg%q
                    b=msg.encode() if isinstance(msg,str) else msg
                    hi=int(h(b).hexdigest(),16)
                    if mode=="trunc" and outbits>N: hi>>=(outbits-N)   # FIPS 186: leftmost N bits
                    return hi%q
                return H
            yield f"{name}-{mode}", mk()
    yield "raw-int", (lambda msg: (msg if isinstance(msg,int) else int(msg,0))%q)

def x_from_k(s,k,h,r,q): return ((s*k-h)*pow(r,-1,q))%q
def ok(g,x,p,y): return pow(g,x,p)==y

def attack(p,q,g,y,sigs,H,small_bits,known_k,rel):
    S=[(H(s.get("message",s.get("m",0))), toint(s["r"]), toint(s["s"])) for s in sigs]
    # 1 nonce-hergebruik
    for i in range(len(S)):
        for j in range(i+1,len(S)):
            (h1,r1,s1),(h2,r2,s2)=S[i],S[j]
            if r1!=r2: continue
            den=(s1-s2)%q
            if den==0: continue
            k=((h1-h2)*pow(den,-1,q))%q
            x=x_from_k(s1,k,h1,r1,q)
            if ok(g,x,p,y): return x,f"nonce-hergebruik sig{i},{j}"
    # 2 gerelateerde nonce k2=A*k1+B
    rels=[rel] if rel else [(A,B) for A in (1,2,3) for B in range(-64,65)]
    for A,B in rels:
        for i in range(len(S)):
            for j in range(len(S)):
                if i==j: continue
                (h1,r1,s1),(h2,r2,s2)=S[i],S[j]
                den=(s1*r2 - A*s2*r1)%q
                if den==0: continue
                x=((A*s2*h1 - s1*h2 + B*s1*s2)*pow(den,-1,q))%q
                if ok(g,x,p,y): return x,f"gerelateerde nonce k2={A}*k1+({B}) sig{i},{j}"
    # 3 kleine nonce
    for (h,r,s) in S:
        for k in range(1,1<<small_bits):
            x=x_from_k(s,k,h,r,q)
            if ok(g,x,p,y): return x,f"kleine nonce k={k}"
    # 4 bekende k
    if known_k is not None:
        h,r,s=S[0]; x=x_from_k(s,known_k,h,r,q)
        if ok(g,x,p,y): return x,f"bekende k={known_k}"
    return None

def _ks(block,n):
    out=b""; i=0
    while len(out)<n: out+=block(i); i+=1
    return out[:n]
def decrypt_flag(ct,x,q):
    schemes={
        "sha256(x:i)": lambda:_ks(lambda i:hashlib.sha256(f"{x}:{i}".encode()).digest(),len(ct)),
        "sha256(xi)":  lambda:_ks(lambda i:hashlib.sha256(f"{x}{i}".encode()).digest(),len(ct)),
        "sha1(x:i)":   lambda:_ks(lambda i:hashlib.sha1(f"{x}:{i}".encode()).digest(),len(ct)),
        "md5(x:i)":    lambda:_ks(lambda i:hashlib.md5(f"{x}:{i}".encode()).digest(),len(ct)),
        "sha256(x)rep":lambda:(hashlib.sha256(str(x).encode()).digest()*(len(ct)//32+1))[:len(ct)],
        "x_as_bytes":  lambda:(x.to_bytes((x.bit_length()+7)//8 or 1,"big")*(len(ct)+1))[:len(ct)],
    }
    hit=False
    for name,f in schemes.items():
        try: pt=bytes(a^b for a,b in zip(ct,f()))
        except Exception: continue
        if b"{" in pt and all(9<=c<127 for c in pt if c):
            print(f"[flag-schema {name}] {pt!r}"); hit=True
    if not hit: print("[!] flag niet met standaard-schema's ontsleuteld; x is wel correct (zie boven).")

def solve_file(path,small_bits=20,known_k=None,rel=None):
    d=json.load(open(path))
    p,q,g,y=map(toint,(d["p"],d["q"],d["g"],d["y"]))
    for hname,H in hash_variants(q):
        res=attack(p,q,g,y,d["signatures"],H,small_bits,known_k,rel)
        if res:
            x,how=res
            print(f"[+] x = {x}\n[+] via {how}  (hash={hname})")
            if "encrypted_flag" in d: decrypt_flag(bytes.fromhex(d["encrypted_flag"]),x,q)
            return x
    print("[-] geen variant werkte. Opties: --small-bits hoger, --k K, --rel A,B.")
    print("    Niet gedekt (zeg het, dan bouw ik het): ECDSA, of biased/partiële nonce (lattice/HNP).")

if __name__=="__main__" and "--selftest" not in sys.argv:
    ap=argparse.ArgumentParser(); ap.add_argument("challenge")
    ap.add_argument("--small-bits",type=int,default=20); ap.add_argument("--k",type=int)
    ap.add_argument("--rel",help="forceer lineaire nonce-relatie, bv. --rel 1,1 voor k2=k1+1")
    a=ap.parse_args()
    rel=tuple(int(x) for x in a.rel.split(",")) if a.rel else None
    solve_file(a.challenge,a.small_bits,a.k,rel)

# ===== ZELFTEST: opeenvolgende nonce (full hash) EN FIPS-truncatie =====
if "--selftest" in sys.argv:
    import random
    def isp(n,k=16):
        if n<2: return False
        for pr in (2,3,5,7,11,13,17,19,23,29,31):
            if n%pr==0: return n==pr
        d=n-1;r=0
        while d%2==0:d//=2;r+=1
        for _ in range(k):
            a=random.randrange(2,n-1);x=pow(a,d,n)
            if x in(1,n-1):continue
            for _ in range(r-1):
                x=pow(x,2,n)
                if x==n-1:break
            else:return False
        return True
    def gen(trunc):
        q=0xFFFFFFFFFFFFFFC5
        while not isp(q): q+=2
        t=2
        while not isp(q*t+1): t+=1
        p=q*t+1
        while True:
            g=pow(random.randrange(2,p-1),t,p)
            if g!=1: break
        x=random.randrange(1,q); y=pow(g,x,p)
        N=q.bit_length()
        def H(m):
            hi=int(hashlib.sha256(m.encode()).hexdigest(),16)
            if trunc: hi>>=(256-N)
            return hi%q
        k1=random.randrange(1,q); k2=(k1+1)%q
        def sign(m,k):
            r=pow(g,k,p)%q; return {"message":m,"r":r,"s":(pow(k,-1,q)*(H(m)+x*r))%q}
        flag=b"cns{fresh_dsa}"
        ks=_ks(lambda i:hashlib.sha256(f"{x}:{i}".encode()).digest(),len(flag))
        ch={"p":p,"q":q,"g":g,"y":y,"signatures":[sign("a",k1),sign("b",k2)],
            "encrypted_flag":bytes(a^b for a,b in zip(flag,ks)).hex()}
        import json as J; J.dump(ch,open("/tmp/dsa_ch.json","w")); return x
    for trunc in (False,True):
        xx=gen(trunc)
        print(f"\n[zelftest trunc={trunc}]"); solve_file("/tmp/dsa_ch.json")
