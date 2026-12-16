def parse(s): return bytes.fromhex("".join(s.split()))
excel_ct = parse(open("/tmp/ex.hex").read())
word_ct  = parse(open("/tmp/wo.hex").read())
def xor(a,b): return bytes(x^y for x,y in zip(a,b))
X = xor(excel_ct, word_ct)          # = excel_pt XOR word_pt

def printable(b): return all(32<=c<127 or c in (9,10,13) for c in b)

cribs = [b"EmployeeID", b"Department", b"University", b"QuarterlyBudget", b"Status",
         b"Project", b"Finance", b"Operations", b"Security", b"IT Support",
         b"Approved", b"Pending", b"Review", b"1033", b"1040", b"1044", b"1022",
         b"Microsoft", b"Document", b"Worksheet", b"Workbook", b"Confidential",
         b"Sheet1", b"Cell", b"<?xml", b"xmlns", b"CONFIDENTIAL", b"Memo",
         b"Subject:", b"flag", b"cns{", b"password", b"Budget"]

for crib in cribs:
    for i in range(len(X)-len(crib)+1):
        out = xor(X[i:i+len(crib)], crib)
        if printable(out):
            # alleen tonen als de "andere kant" er ook als tekst uitziet (letters)
            if sum(chr(c).isalpha() or chr(c) in " :,._-{}0123456789" for c in out) >= len(crib)-1:
                print(f"crib {crib!r:20} @ {i:3d} -> andere kant: {out!r}")
