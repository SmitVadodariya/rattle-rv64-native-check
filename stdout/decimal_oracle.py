#!/usr/bin/env python3
"""Independent numeric oracle, compared to the fully original 040 x64 receipt hash."""
import hashlib,json,pathlib,re,sys
p=pathlib.Path(sys.argv[1]); data=json.loads((p/"edges.json").read_text())
src=data["original_source"]
assert hashlib.sha256(src.encode()).hexdigest()=="710dbe4f7b13fa5c00193243ff2118a5b16d933024f6aff2fa1943dd6350006f"
m=re.search(r"let edges = \[([^\]]+)\]",src)
edges=[int(x.strip().removesuffix("u32"),0) for x in m[1].split(",")]
assert len(edges)==7
mask=(1<<32)-1
def scalar(a,b):return ((a+b)*b)&mask
out=[scalar(a,b) for a in edges for b in edges]
assert list(map(str,out))==data["x64_golden_first_49"]
state=39
for _ in range(65536):
    a=(1664525*state+1013904223)&mask
    state=(1664525*a+1013904223)&mask
    out.append(scalar(a,state))
o=("\n".join(map(str,out))+"\n").encode()
assert len(out)==65585 and len(o)==704099 and hashlib.sha256(o).hexdigest()=="9c0502312a633b6ea83298b8ae6c758a53929b46e190875bc587f10abbdae1da"
(p/"expected-040.txt").write_bytes(o)
