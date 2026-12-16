#!/usr/bin/env python3
"""
tls_rsa_decrypt.py - ontsleutel een TLS_RSA-sessie met een ZWAKKE (factoriseerbare)
server-RSA-sleutel, op NIEUWE pcaps.  Benodigd: pip install scapy pycryptodome

Gebruik:  python3 tls_rsa_decrypt.py capture.pcap   [--fermat-steps N] [--flag-regex ...]

Werkt alleen bij RSA-key-exchange (suite begint met TLS_RSA_..., geen (EC)DHE):
de client versleutelt de premaster met de server-RSA-sleutel uit het certificaat.
Is die sleutel te klein/zwak -> factoriseer n -> private key -> premaster ->
TLS-sleutels (RFC) -> applicatiedata (de HTTP-response met de flag).

Varianten:
  * factorisatie: Fermat (dichte priemen), Pollard p-1 (smooth), Pollard rho, kleine factoren
  * TLS 1.0/1.1/1.2 (juiste PRF: MD5+SHA1 vs SHA256/SHA384; IV in keyblock vs expliciet)
  * cipher: AES-128/256-CBC (-SHA / -SHA256) en AES-128/256-GCM
"""
import sys, struct, hmac, hashlib, math, random, argparse, re

# ---------- mini-DER: haal (n,e) uit een X.509-cert ----------
def tlvs(b):
    i=0; out=[]
    while i<len(b):
        tag=b[i]; l=b[i+1]; i+=2
        if l&0x80: k=l&0x7f; l=int.from_bytes(b[i:i+k],"big"); i+=k
        out.append((tag,b[i:i+l])); i+=l
    return out
def find_rsa(der):
    best=None
    def walk(b):
        nonlocal best
        for tag,val in tlvs(b):
            if tag==0x30:                      # SEQUENCE
                kids=tlvs(val)
                if len(kids)==2 and kids[0][0]==2 and kids[1][0]==2:
                    n=int.from_bytes(kids[0][1],"big"); e=int.from_bytes(kids[1][1],"big")
                    if n.bit_length()>200 and (best is None or n>best[0]): best=(n,e)
                walk(val)
            elif tag==0x03:                    # BIT STRING (SPKI-sleutel zit hierin)
                walk(val[1:])
            elif tag in (0xa0,0xa3): walk(val)
    walk(der); return best

# ---------- factorisatie ----------
def factor(n, fermat_steps=10_000_000):
    for pr in range(3,200000,2):
        if n%pr==0: return pr,n//pr
    a=math.isqrt(n); a+= (a*a<n)
    for _ in range(fermat_steps):              # Fermat: dichte priemen
        b2=a*a-n; b=math.isqrt(b2)
        if b*b==b2: return a-b,a+b
        a+=1
    x=2                                        # Pollard p-1
    for j in range(2,300000):
        x=pow(x,j,n)
        if j%500==0:
            g=math.gcd(x-1,n)
            if 1<g<n: return g,n//g
    for _ in range(10):                        # Pollard rho
        x=random.randrange(2,n); y=x; c=random.randrange(1,n); g=1
        while g==1:
            x=(x*x+c)%n; y=(y*y+c)%n; y=(y*y+c)%n; g=math.gcd(abs(x-y),n)
        if 1<g<n: return g,n//g
    return None

# ---------- PRF ----------
def P_hash(secret,seed,n,h):
    out=b""; A=seed
    while len(out)<n:
        A=hmac.new(secret,A,h).digest(); out+=hmac.new(secret,A+seed,h).digest()
    return out[:n]
def prf(version,secret,label,seed,n,sha384=False):
    if version<=0x0302:                        # TLS1.0/1.1: MD5 XOR SHA1
        L=(len(secret)+1)//2
        a=P_hash(secret[:L],label+seed,n,hashlib.md5)
        b=P_hash(secret[-L:],label+seed,n,hashlib.sha1)
        return bytes(x^y for x,y in zip(a,b))
    return P_hash(secret,label+seed,n,hashlib.sha384 if sha384 else hashlib.sha256)

# ---------- cipher-suite tabel ----------
SUITES={  # value: (keylen, mac_hash+len, aead, prf_sha384)
 0x2f:(16,("sha1",20),False,False), 0x35:(32,("sha1",20),False,False),
 0x3c:(16,("sha256",32),False,False), 0x3d:(32,("sha256",32),False,False),
 0x0a:(24,("sha1",20),False,False),  # 3DES
 0x9c:(16,None,"gcm",False), 0x9d:(32,None,"gcm",True),
}
def is_rsa_kx(suite): return True  # alleen TLS_RSA-suites belanden hier; (EC)DHE sturen een ServerKeyExchange

# ---------- TLS parsing ----------
def records(stream):
    r=[]; i=0
    while i+5<=len(stream):
        ct=stream[i]; ln=struct.unpack(">H",stream[i+3:i+5])[0]
        r.append((ct,stream[i+1:i+3],stream[i+5:i+5+ln])); i+=5+ln
    return r
def handshakes(stream):
    hs=b"".join(r[2] for r in records(stream) if r[0]==22); out=[]; i=0
    while i+4<=len(hs):
        t=hs[i]; ln=int.from_bytes(hs[i+1:i+4],"big"); out.append((t,hs[i+4:i+4+ln])); i+=4+ln
    return out

def key_block_layout(version,keylen,maclen,aead,ivlen=16):
    if aead:  # GCM: mac=0, fixed_iv=4
        parts=[("cmac",0),("smac",0),("cenc",keylen),("senc",keylen),("civ",4),("siv",4)]
    elif version<=0x0301:  # TLS1.0: IV's in keyblock
        parts=[("cmac",maclen),("smac",maclen),("cenc",keylen),("senc",keylen),("civ",ivlen),("siv",ivlen)]
    else:                  # TLS1.1/1.2 CBC: expliciete IV per record
        parts=[("cmac",maclen),("smac",maclen),("cenc",keylen),("senc",keylen)]
    return parts

def decrypt_server(stream,version,suite,senc,siv,aead):
    from Crypto.Cipher import AES
    try: from Crypto.Cipher import DES3
    except Exception: DES3=None
    out=b""; seq=0; enc=False; iv_chain=siv
    for ct,ver,rec in records(stream):
        if ct==20: enc=True; continue
        if not enc: continue
        if aead:
            exp=rec[:8]; ctag=rec[8:]; nonce=siv+exp
            plen=len(ctag)-16
            aad=struct.pack(">Q",seq)+bytes([ct])+ver+struct.pack(">H",plen)
            c=AES.new(senc,AES.MODE_GCM,nonce=nonce); c.update(aad)
            try: pt=c.decrypt(ctag[:-16])
            except Exception: pt=b""
            content=pt
        else:
            blk=8 if suite==0x0a else 16
            if version<=0x0301:
                iv=iv_chain; ctext=rec
            else:
                iv=rec[:16]; ctext=rec[16:]
            cipher=(DES3.new(senc,DES3.MODE_CBC,iv) if suite==0x0a else AES.new(senc,AES.MODE_CBC,iv))
            pt=cipher.decrypt(ctext); iv_chain=rec[-blk:]
            pad=pt[-1]; body=pt[:-(pad+1)]
            maclen=SUITES[suite][1][1]
            content=body[:-maclen]
        if ct==23: out+=content
        seq+=1
    return out

def solve(c2s,s2c,fermat_steps,flagre,priv=None):
    ch=dict(handshakes(c2s)); sh=dict(handshakes(s2c))
    CH,SH,CERT,CKE=ch[1],sh[2],sh[11],ch[16]
    cr=CH[2:34]; sr=SH[2:34]
    o=2+32; o+=1+SH[o]; suite=struct.unpack(">H",SH[o:o+2])[0]
    version=struct.unpack(">H",SH[0:2])[0]
    if (suite&0xff00)!=0 and suite not in SUITES and (suite>>8)==0xc0:
        return None  # ECDHE etc.
    suite&=0xffff
    o=3; clen=int.from_bytes(CERT[o:o+3],"big"); der=CERT[o+3:o+3+clen]
    n,e=find_rsa(der)
    elen=struct.unpack(">H",CKE[0:2])[0]; c=int.from_bytes(CKE[2:2+elen],"big")
    if priv:                                  # GEGEVEN private key (bv. uit Heartbleed)
        n_given,d=priv
        if n_given!=n: print(f"[!] let op: gegeven sleutel (n {n_given.bit_length()} bit) != cert-sleutel (n {n.bit_length()} bit)")
        p=q=None
    else:                                     # anders: zwakke sleutel KRAKEN
        pq=factor(n,fermat_steps)
        if not pq: return None
        p,q=pq; d=pow(e,-1,(p-1)*(q-1))
    mb=pow(c,d,n).to_bytes((n.bit_length()+7)//8,"big")
    pms=mb[mb.index(0,2)+1:]
    keylen,mac,aead,sha384=SUITES[suite]
    maclen=0 if aead else mac[1]
    master=prf(version,pms,b"master secret",cr+sr,48,sha384)
    parts=key_block_layout(version,keylen,maclen,aead,8 if suite==0x0a else 16)
    kb=prf(version,master,b"key expansion",sr+cr,sum(l for _,l in parts),sha384)
    off={}; i=0
    for name,l in parts: off[name]=kb[i:i+l]; i+=l
    content=decrypt_server(s2c,version,suite,off["senc"],off.get("siv",b""),aead)
    txt=content.decode("latin1"); m=re.search(flagre,txt)
    return dict(nbits=n.bit_length(),suite=suite,version=version,p=p,q=q,d=d,pms=pms.hex(),
                flag=(m.group(0) if m else None),output=txt)

_SECRET_PATTERNS=[
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),"PRIVATE KEY"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"),"JWT"),
    (re.compile(r"(?i)authorization:\s*[^\r\n]+"),"auth header"),
    (re.compile(r"(?i)(set-)?cookie:\s*[^\r\n]+"),"cookie"),
    (re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|user(name)?)\s*[=:]\s*[^\s&\"'<>]+"),"credential"),
    (re.compile(r"(cns|CTF|flag)\{[^}]*\}"),"flag"),
]
def highlight_secrets(text):
    found=[]
    for rx,label in _SECRET_PATTERNS:
        for mm in rx.finditer(text): found.append((label,mm.group(0)[:200]))
    if found:
        print("\n=== INTERESSANTE GEHEIMEN (voor chaining) ===")
        seen=set()
        for label,val in found:
            if (label,val) in seen: continue
            seen.add((label,val)); print(f"  [{label}] {val}")
    else: print("\n(geen opvallende geheimen; scroll zelf door de dump)")

def main():
    ap=argparse.ArgumentParser(); ap.add_argument("pcap")
    ap.add_argument("--fermat-steps",type=int,default=10_000_000)
    ap.add_argument("--flag-regex",default=r"cns\{[^}]*\}|CTF\{[^}]*\}|flag\{[^}]*\}")
    ap.add_argument("--dump",action="store_true",help="toon ALLES (RSA-sleutel, premaster, volledige HTTP) voor chaining")
    ap.add_argument("--key",help="gegeven RSA private key (PEM-bestand, bv. uit Heartbleed) i.p.v. kraken")
    ap.add_argument("--nd",help="gegeven sleutel als 'n,d' (dec of 0x-hex) i.p.v. een PEM")
    a=ap.parse_args()
    priv=None
    if a.key:
        from Crypto.PublicKey import RSA
        k=RSA.import_key(open(a.key).read()); priv=(k.n,k.d)
        print(f"[*] gegeven private key geladen ({k.n.bit_length()} bit) — niet kraken, direct ontsleutelen")
    elif a.nd:
        nn,dd=a.nd.split(","); priv=(int(nn,0),int(dd,0))
        print(f"[*] gegeven n,d geladen ({priv[0].bit_length()} bit)")
    from scapy.all import rdpcap, IP, TCP
    pk=rdpcap(a.pcap); st={}
    for p in pk:
        if p.haslayer(TCP) and p.haslayer(IP):
            k=(p[IP].src,p[TCP].sport,p[IP].dst,p[TCP].dport); d=bytes(p[TCP].payload)
            if d: st.setdefault(k,{})[p[TCP].seq]=d
    dirs={k:b"".join(v[s] for s in sorted(v)) for k,v in st.items()}
    c2s=[d for k,d in dirs.items() if k[3]==443][0]; s2c=[d for k,d in dirs.items() if k[1]==443][0]
    r=solve(c2s,s2c,a.fermat_steps,a.flag_regex,priv)
    if not r: sys.exit("[-] mislukt: geen TLS_RSA, niet-factoriseerbare/onjuiste sleutel, of onbekende suite")
    how="met gegeven sleutel" if priv else "gefactoriseerd"
    print(f"[+] RSA {r['nbits']} bits {how}; suite=0x{r['suite']:04x} TLS 0x{r['version']:04x}")
    if a.dump:
        print(f"[+] p={r['p']}\n[+] q={r['q']}\n[+] d={r['d']}\n[+] premaster={r['pms']}")
        print("\n=== VOLLEDIGE ONTSLEUTELDE HTTP (server->client) ===\n"+r["output"])
        highlight_secrets(r["output"])
    else:
        idx=r["output"].find("HTTP/")
        print("\n[*] HTTP:\n"+(r["output"][idx:idx+400] if idx>=0 else r["output"][:400]))
    print("\n[+] FLAG:", r["flag"] or "(niet gevonden)")

if __name__=="__main__" and "--selftest" not in sys.argv:
    main()
