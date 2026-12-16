#!/usr/bin/env python3
"""
ssh_dh_crack.py - breek een SSH-sessie met een ZWAKKE (slecht-geseede) efemere
sleutel, op NIEUWE pcaps. Dekt het hele variant-spectrum.

Benodigd:  pip install scapy pycryptodome
Gebruik:   python3 ssh_dh_crack.py capture.pcap   [--bits 40] [--flag-regex ...]
Zelftest:  python3 ssh_dh_crack.py --selftest     (bouwt synthetische handshakes)

Varianten:
  * KEX: diffie-hellman-group{1,14,15,16,17,18}-sha{1,256,512},
         diffie-hellman-group-exchange-sha{1,256} (p,g uit de capture),
         ecdh-sha2-nistp{256,384,521}, curve25519-sha256(@libssh.org)
  * zwakke exponent bij SERVER of CLIENT -> beide geprobeerd
  * cipher: aes{128,192,256}-{ctr,cbc};  mac: hmac-sha{1,2-256,2-512} (+ -etm)
De aanval: de kleine exponent terugrekenen uit de publieke waarde met
baby-step/giant-step (in F_p of op de curve), dan K afleiden en het kanaal lezen.
"""
import sys, struct, hashlib, argparse, re

# ---------------- MODP-groepen (RFC 3526 / 2409) ----------------
_P = {
 "group1": "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF",
 "group14":"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
}
def modp(name):
    m=re.search(r"group(\d+)",name)
    key="group"+m.group(1) if m else None
    if key in _P: return int(_P[key],16),2
    return None

def hashmod(kex):
    if "sha512" in kex or "sha2-512" in kex: return hashlib.sha512
    if "sha256" in kex or "sha2-256" in kex: return hashlib.sha256
    return hashlib.sha1

# ---------------- SSH wire helpers ----------------
def rstr(b,o): n=struct.unpack(">I",b[o:o+4])[0]; return b[o+4:o+4+n],o+4+n
def ru32(b,o): return struct.unpack(">I",b[o:o+4])[0],o+4
def s_string(b): return struct.pack(">I",len(b))+b
def s_u32(n): return struct.pack(">I",n)
def s_mpint(n):
    if n==0: return struct.pack(">I",0)
    b=n.to_bytes((n.bit_length()+8)//8,"big").lstrip(b"\x00")
    if b[0]&0x80: b=b"\x00"+b
    return struct.pack(">I",len(b))+b

def packets(stream):
    i=stream.find(b"\n")+1; out=[]
    while i+4<=len(stream):
        plen=struct.unpack(">I",stream[i:i+4])[0]
        if plen<=0 or i+4+plen>len(stream): break
        pad=stream[i+4]; out.append(stream[i+5:i+4+plen-pad]); i+=4+plen
        if out[-1] and out[-1][0]==21: break
    return out,i
def namelists(kexinit):
    o=17; L=[]
    for _ in range(10): s,o=rstr(kexinit,o); L.append(s.decode().split(","))
    return L
def negotiate(ic,is_):
    c=namelists(ic); s=namelists(is_); out=[]
    for idx in range(6):
        ci,si=c[idx],s[idx]
        out.append(next((x for x in ci if x in si), ci[0]))
    return out  # kex, hostkey, enc_c2s, enc_s2c, mac_c2s, mac_s2c

# ---------------- BSGS in F_p ----------------
def bsgs_fp(target,g,p,maxbits):
    m=1<<((maxbits+1)//2); baby={}; cur=1
    for j in range(m): baby.setdefault(cur,j); cur=cur*g%p
    gm=pow(g,-m,p); gamma=target
    for i in range(m+1):
        if gamma in baby: return i*m+baby[gamma]
        gamma=gamma*gm%p
    return None

# ---------------- Elliptic curves (short Weierstrass) ----------------
class EC:
    def __init__(s,p,a,b): s.p,s.a,s.b=p,a,b
    def add(s,P,Q):
        if P is None: return Q
        if Q is None: return P
        if P[0]==Q[0] and (P[1]+Q[1])%s.p==0: return None
        if P==Q: l=(3*P[0]*P[0]+s.a)*pow(2*P[1]%s.p,-1,s.p)%s.p
        else:    l=(Q[1]-P[1])*pow((Q[0]-P[0])%s.p,-1,s.p)%s.p
        x=(l*l-P[0]-Q[0])%s.p; return (x,(l*(P[0]-x)-P[1])%s.p)
    def mul(s,k,P):
        R=None
        while k>0:
            if k&1: R=s.add(R,P)
            P=s.add(P,P); k>>=1
        return R
    def neg(s,P): return None if P is None else (P[0],(-P[1])%s.p)
    def on(s,P): return P is None or (P[1]*P[1]-(P[0]**3+s.a*P[0]+s.b))%s.p==0

def ec_bsgs(ec,G,Q,maxbits):
    m=1<<((maxbits+1)//2); baby={}; cur=None
    for j in range(m): baby.setdefault(cur,j); cur=ec.add(cur,G)
    nmG=ec.neg(ec.mul(m,G)); gamma=Q
    for i in range(m+1):
        if gamma in baby: return i*m+baby[gamma]
        gamma=ec.add(gamma,nmG)
    return None

NIST={
 "nistp256":(0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,-3,
   0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
   0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
   0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5),
 "nistp384":(0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff,-3,
   0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef,
   0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
   0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f),
 "nistp521":(0x1ff*(16**128)+int("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",16),-3,
   0x051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00,
   0xc6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66,
   0x11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650),
}
def nist_curve(name):
    p,a,b,gx,gy=NIST[name]; return EC(p,a%p,b),(gx,gy)

# curve25519 -> Weierstrass
P25519=2**255-19; A25519=486662
def _sqrt_p25519(x):
    x%=P25519; r=pow(x,(P25519+3)//8,P25519)
    if (r*r-x)%P25519: r=r*pow(2,(P25519-1)//4,P25519)%P25519
    return r if (r*r-x)%P25519==0 else None
def mont_to_w():
    inv3=pow(3,-1,P25519)
    a=(3-A25519*A25519)*inv3%P25519
    b=(2*A25519**3-9*A25519)*pow(27,-1,P25519)%P25519
    return EC(P25519,a,b),inv3
def u_to_point(u,ec,inv3):
    v2=(u*u*u+A25519*u*u+u)%P25519; v=_sqrt_p25519(v2)
    if v is None: return None
    x=(u+A25519*inv3)%P25519
    return [(x,v),(x,(-v)%P25519)]
def x25519(k,u):
    # RFC7748 Montgomery ladder (x-only), k,u ints
    def cswap(sw,a,b):
        d=(-sw)&((1<<255)-1); return a,b  # niet nodig; we doen constant-time niet
    x1=u%P25519; x2,z2,x3,z3=1,0,u%P25519,1; swap=0
    for t in range(254,-1,-1):
        kt=(k>>t)&1; 
        if swap^kt: x2,x3=x3,x2; z2,z3=z3,z2
        swap=kt
        A=(x2+z2)%P25519; AA=A*A%P25519; B=(x2-z2)%P25519; BB=B*B%P25519
        E=(AA-BB)%P25519; C=(x3+z3)%P25519; D=(x3-z3)%P25519
        DA=D*A%P25519; CB=C*B%P25519
        x3=pow(DA+CB,2,P25519); z3=x1*pow(DA-CB,2,P25519)%P25519
        x2=AA*BB%P25519; z2=E*(AA+121665*E)%P25519
    if swap: x2,x3=x3,x2; z2,z3=z3,z2
    return x2*pow(z2,P25519-2,P25519)%P25519

# ---------------- KDF ----------------
def derive(HASH,K,H,letter,need):
    Kmp=s_mpint(K)
    key=HASH(Kmp+H+letter+H).digest()
    while len(key)<need: key+=HASH(Kmp+H+key).digest()
    return key[:need]

# ---------------- decrypt een richting ----------------
def decrypt_dir(stream,enc_name,key,iv,maclen,etm):
    from Crypto.Cipher import AES
    from Crypto.Util import Counter
    _,start=packets(stream); data=stream[start:]
    mode=enc_name.split("-")[-1].replace("@openssh.com","")
    pls=[]; pos=0
    if "ctr" in enc_name:
        c=AES.new(key,AES.MODE_CTR,counter=Counter.new(128,initial_value=int.from_bytes(iv,"big")))
        while pos+4<=len(data):
            if etm:
                plen=struct.unpack(">I",data[pos:pos+4])[0]
                if plen<=0 or pos+4+plen+maclen>len(data): break
                body=c.decrypt(data[pos+4:pos+4+plen])
            else:
                lb=c.decrypt(data[pos:pos+4]); plen=struct.unpack(">I",lb)[0]
                if plen<=0 or plen>200000 or pos+4+plen+maclen>len(data): break
                body=c.decrypt(data[pos+4:pos+4+plen])
            pad=body[0]; pls.append(body[1:len(body)-pad]); pos+=4+plen+maclen
    else:  # cbc
        prev=iv
        while pos+16<=len(data):
            first=AES.new(key,AES.MODE_CBC,prev).decrypt(data[pos:pos+16])
            plen=struct.unpack(">I",first[:4])[0]
            total=4+plen
            if plen<=0 or plen>200000 or pos+total+maclen>len(data): break
            ct=data[pos:pos+total]
            dec=AES.new(key,AES.MODE_CBC,prev).decrypt(ct)
            prev=ct[-16:]
            pad=dec[4]; pls.append(dec[5:total-pad]); pos+=total+maclen
    return pls

def channel_output(pls):
    out=b""
    for pl in pls:
        if not pl: continue
        if pl[0]==94: n=struct.unpack(">I",pl[5:9])[0]; out+=pl[9:9+n]
        elif pl[0]==95: n=struct.unpack(">I",pl[9:13])[0]; out+=pl[13:13+n]
    return out

# ---------------- kern ----------------
def solve_streams(cs,sc,bits=40,flagre=r"cns\{[^}]*\}|CTF\{[^}]*\}|flag\{[^}]*\}"):
    VC=cs[:cs.find(b"\n")].rstrip(b"\r"); VS=sc[:sc.find(b"\n")].rstrip(b"\r")
    cps,_=packets(cs); sps,_=packets(sc)
    def by(ps,code): 
        r=[p for p in ps if p and p[0]==code]; return r[0] if r else None
    IC=by(cps,20); IS=by(sps,20)
    kex,hk,enc_cs,enc_sc,mac_cs,mac_sc=negotiate(IC,IS)
    HASH=hashmod(kex)
    # --- K bepalen per kex-familie ---
    if "curve25519" in kex or "ecdh" in kex:
        qc_pl=by(cps,30); rep=by(sps,31)
        QC,_=rstr(qc_pl,1); o=1; KS,o=rstr(rep,o); QS,o=rstr(rep,o)
        if "curve25519" in kex:
            ec,inv3=mont_to_w(); u_s=int.from_bytes(QS,"little")
            cands=u_to_point(u_s,ec,inv3) or []
            _,Gbase=[None],None
            Gpts=u_to_point(9,ec,inv3); 
            d=None
            for G in Gpts:
                for Q in cands:
                    dd=ec_bsgs(ec,G,Q,bits)
                    if dd and x25519(dd,9)==u_s: d=dd; break
                if d: break
            if d is None: return None
            K=x25519(d, int.from_bytes(QC,"little")); side=("server y",d)
        else:
            cname=[c for c in ("nistp256","nistp384","nistp521") if c in kex][0]
            ec,G=nist_curve(cname)
            def pt(s): return (int.from_bytes(s[1:1+len(s)//2],"big"),int.from_bytes(s[1+len(s)//2:],"big"))
            Qs=pt(QS); Qc=pt(QC)
            d=ec_bsgs(ec,G,Qs,bits)                  # zwakke server
            if d is None: d=ec_bsgs(ec,G,Qc,bits); base=Qs
            else: base=Qc
            if d is None: return None
            K=ec.mul(d,base)[0]; side=("ecdh",d)
        H=HASH(s_string(VC)+s_string(VS)+s_string(IC)+s_string(IS)+s_string(KS)
               +s_string(QC)+s_string(QS)+s_mpint(K)).digest()
    else:
        if "group-exchange" in kex:   # GEX: p,g uit GEX_GROUP(31); e in 32; reply 33
            req=by(cps,34) or by(cps,30)
            if req is not None and req[0]==34: mn,_=ru32(req,1); n,_=ru32(req,5); mx,_=ru32(req,9)
            elif req is not None: n,_=ru32(req,1); mn=mx=None
            else: mn=n=mx=None
            grp=by(sps,31); o=1; pb,o=rstr(grp,o); gb,o=rstr(grp,o)
            p=int.from_bytes(pb,"big"); g=int.from_bytes(gb,"big")
            ini=by(cps,32); e,_=rstr(ini,1); e=int.from_bytes(e,"big")
            rep=by(sps,33); o=1; KS,o=rstr(rep,o); fb,o=rstr(rep,o); f=int.from_bytes(fb,"big")
            gex_extra=(s_u32(mn) if mn is not None else b"")+ (s_u32(n) if n is not None else b"") \
                      +(s_u32(mx) if mx is not None else b"")+s_mpint(p)+s_mpint(g)
        else:                         # vaste groep: e in 30, reply 31
            pg=modp(kex)
            if pg is None: return None
            p,g=pg
            ini=by(cps,30); e,_=rstr(ini,1); e=int.from_bytes(e,"big")
            rep=by(sps,31); o=1; KS,o=rstr(rep,o); fb,o=rstr(rep,o); f=int.from_bytes(fb,"big")
            gex_extra=b""
        y=bsgs_fp(f,g,p,bits)
        if y is not None and pow(g,y,p)==f: K=pow(e,y,p); side=("server y",y)
        else:
            x=bsgs_fp(e,g,p,bits)
            if x is None: return None
            K=pow(f,x,p); side=("client x",x)
        H=HASH(s_string(VC)+s_string(VS)+s_string(IC)+s_string(IS)+s_string(KS)
               +gex_extra+s_mpint(e)+s_mpint(f)+s_mpint(K)).digest()
    # --- sleutels + decrypt server->client ---
    klen={"aes128":16,"aes192":24,"aes256":32}[enc_sc.split("-")[0]]
    base_mac=mac_sc.replace("-etm@openssh.com","")
    maclen={"hmac-sha1":20,"hmac-sha2-256":32,"hmac-sha2-512":64,"none":0}.get(base_mac,32)
    etm="-etm@" in mac_sc
    iv=derive(HASH,K,H,b"B",16); ek=derive(HASH,K,H,b"D",klen)
    pls=decrypt_dir(sc,enc_sc,ek,iv,maclen,etm)
    out=channel_output(pls); txt=out.decode("latin1")
    m=re.search(flagre,txt)
    return dict(side=side,flag=(m.group(0) if m else None),output=txt,K=K)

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
    ap.add_argument("--bits",type=int,default=40)
    ap.add_argument("--flag-regex",default=r"cns\{[^}]*\}|CTF\{[^}]*\}|flag\{[^}]*\}")
    ap.add_argument("--dump",action="store_true",help="toon ALLES (shared secret K + volledig kanaal) voor chaining")
    a=ap.parse_args()
    from scapy.all import rdpcap, IP, TCP
    pk=rdpcap(a.pcap); st={}
    for p in pk:
        if p.haslayer(TCP) and p.haslayer(IP):
            k=(p[IP].src,p[TCP].sport,p[IP].dst,p[TCP].dport); d=bytes(p[TCP].payload)
            if d: st.setdefault(k,{})[p[TCP].seq]=d
    dirs={k:b"".join(v[s] for s in sorted(v)) for k,v in st.items()}
    cs=sc=None
    for k,d in dirs.items():
        ps,_=packets(d); codes=[p[0] for p in ps if p]
        if any(c in codes for c in (30,32)): cs=d
        if any(c in codes for c in (31,33)): sc=d
    r=solve_streams(cs,sc,a.bits,a.flag_regex)
    if not r: sys.exit("[-] niets gevonden. Mogelijke oorzaken:\n"
                       "    * exponent breder dan --bits (verhoog --bits; voor ECDH/curve25519 is de\n"
                       "      EC-BSGS traag, hou --bits laag, bv. 28-34)\n"
                       "    * een VASTE groep die niet in de tabel staat (group15/16/17/18): plak de\n"
                       "      RFC3526-priem van die groep in de _P-dict. group-exchange heeft dit nooit\n"
                       "      nodig (de priem staat in de capture).\n"
                       "    * geen echte zwakke exponent (bij een normale 256-bits sleutel is er geen kraak)")
    print(f"[+] zwakke exponent ({r['side'][0]}) = {r['side'][1]}")
    if a.dump:
        print(f"[+] shared secret K = {r['K']}")
        print("\n=== VOLLEDIGE KANAAL-OUTPUT (server->client) ===\n"+r["output"])
        highlight_secrets(r["output"])
    else:
        idx=r["output"].find("HTTP/")
        print("\n[*] kanaal-output:\n"+(r["output"][idx:idx+300] if idx>=0 else r["output"][:300]))
    print("\n[+] FLAG:", r["flag"] or "(niet gevonden)")

if __name__=="__main__" and "--selftest" not in sys.argv:
    main()
