#!/usr/bin/env python3
"""Bounded RV64 lowering of accepted K10 u32,7 constructor/drop typed MIR."""
import json,pathlib,re,sys
from lower import RV64,digest,generate,geometry,need
D,C,W,A,P,S,U,I,F=("8449337010140951690","17078354789434516078","17924270456139803606","8293809470383543647","7281988228242725011","4249293567927217184","15874053545103134875","13964988360723914664","12401001413336440019")
ORDER=(U,S,P,A,C,W,D,F,I)
NAMES=dict(zip(ORDER,("k10_u32_drops_nothing","k10_slot_drops_nothing","k10_needs_drop","k10_drop_array","k10_clear","k10_drop_window","k10_drop_iter","k10_from_array","k10_into_iter")))
HASH=dict(zip(ORDER,("df1fb07dfe99adf0cb8a03f3606c7ffa7b2f1cb36199d7dbb730ad57656d6c4d","7d953e929d4ab6c26694643d1ffc0c97e285c838952519a2ac9f0f83d787fd7e","7ae8ab3c66a329cf733ebe02b6efb8565d09cbe7d381f24daca478991882cc2d","6bf177195503b3a84b2da0c8a42dc82991733a3ebe46a9eb90ff8c3dab30faa8","da7ba9097ab345e077f778476dd0480c5ca0b348e75b0fc96af2d798feeda564","f9e56680be27718ff0aa71f5d3012e25ae551c7e9bbae0653727a2a7d59131ee","183f8d11f25751763c6aae64bf90296ddbb4cb73defe26419a6712d042d8cb0c","ed39de32e79f5a6be5ede4cb23d895d4eb5ac64e02c2d3ef46a69dc791e5551e","31c56f2105b3606a0f115f96c76a939c7621f01f1c0c17893b22d3442831da9e")))
CALLS={(D,C):4,(D,W):1,(C,P):0,(W,A):1,(I,F):2}

class Life(RV64):
    def addr(self, expr):
        m=re.fullmatch(r"Place \{ pointer: Copy\((\d+)\), ty: Term\(\d+\), projections: \[(.*)\] \}",expr)
        need(m,"unknown place")
        offsets={"":0,"Field(0, 0), Field(0, 0)":self.g["start_offset"],"Field(0, 0), Field(0, 1)":self.g["end_offset"],"Field(0, 0), Field(0, 2)":self.g["items_offset"],"Field(0, 2)":self.g["items_offset"],"Field(0, 0)":self.g["window_offset"]}
        need(m[2] in offsets,"unknown projection")
        self.value(f"Copy({m[1]})","t0")
        self.emit(f"addi t0,t0,{offsets[m[2]]}")

    def value(self, src, r):
        # Clear's original slice is a virtual nonescaping (pointer,len) pair.
        # Use the private ABI (ptr,len,start,end), shifting source locals after parameter 0.
        if m:=re.fullmatch(r"Copy\((\d+)\)",src):
            i=int(m[1]); super().value(f"Copy({i+(self.item==C and i>0)})",r)
        elif m:=re.fullmatch(r"Constant\(Bool, ([01])\)",src):
            self.emit(f"li {r},{0 if self.fault==self.item else int(m[1])}")
        else:
            super().value(src,r)

    def local(self, n, r="t0"):
        i=int(n)+(self.item==C and int(n)>0)
        need(0<=i<=20,"unknown local")
        self.emit(f"sd {r},{8*i}(sp)")

    def copy_slots(self, src, dst, bias=0):
        need(self.g["slots_size"]==28 and self.g["slot_size"]==4,"different slot carrier")
        for off in range(0,28,4):
            self.emit(f"lwu t2,{off}({src})",f"sw t2,{bias+off}({dst})")

    def fn(self, item, body, fault):
        need(digest(body.encode())==HASH[item],f"unrecognized original MIR item {item}")
        self.item,self.name,self.serial,self.code,self.fault=item,NAMES[item],0,[],fault
        pairs={}
        end=self.label()
        self.emit(".p2align 2", f".globl {self.name}", f".type {self.name},@function", f"{self.name}:",
                  "addi sp,sp,-272","sd ra,264(sp)")
        if item not in (U,S,P):self.emit("sd a0,0(sp)")
        if item in (F,I):self.emit("sd a1,168(sp)")
        if item==C:self.emit("sd a1,8(sp)","sd a2,16(sp)","sd a3,24(sp)")
        cold=False
        for line in body.splitlines()[2:]:
            if line.startswith(("DIRECT:","IMPL:","METHOD:","total_statements=")):continue
            p,s=line.split(":",1);need(p.isdigit(),"unknown source statement prefix")
            if m:=re.fullmatch(r"Assign\((\d+), (.+)\)",s):
                n,x=m[1],m[2]
                if item==F and x=="Intrinsic(Transmute(Term(4), Term(3)), [Copy(0)])":
                    self.value("Copy(0)","t1");self.emit("ld t0,168(sp)");self.copy_slots("t1","t0")
                elif item==I and x=="Construct(Term(4), 0, [Constant(Usize, 0), Copy(3), Copy(4)])":
                    self.emit("addi t0,sp,208","sd zero,0(t0)")
                    self.value("Copy(3)","t1");self.emit("sd t1,8(t0)")
                    self.value("Copy(4)","t1");self.copy_slots("t1","t0",16)
                elif item==I and x=="Construct(Term(2), 0, [Copy(2)])":
                    self.value("Copy(2)","t1");self.emit("ld t0,168(sp)","ld t2,0(t1)","sd t2,0(t0)","ld t2,8(t1)","sd t2,8(t0)","addi t1,t1,16")
                    # Trailing alignment bytes are not initialized data and do not escape.
                    self.copy_slots("t1","t0",16)
                elif y:=re.fullmatch(r"Construct\(Term\((5|8)\), 0, \[Copy\((\d+)\), Copy\((\d+)\)\]\)",x):
                    need(item==D,"unexpected virtual pair");pairs[n]=(y[2],y[3]);continue
                elif y:=re.fullmatch(r"Extract\(Copy\((\d+)\), 0, ([01])\)",x):
                    self.value(f"Copy({pairs[y[1]][int(y[2])]})","t0")
                elif y:=re.fullmatch(r"(Load|AddressOf)\((Place .+)\)",x):
                    self.addr(y[2])
                    if y[1]=="Load":
                        need(item==D,"unexpected wide write/view");self.emit("ld t0,0(t0)")
                elif y:=re.fullmatch(r"Operand\((.+)\)",x):
                    self.value(y[1],"t0")
                elif y:=re.fullmatch(r"Unary\(Not, Bool, Copy\((\d+)\)\)",x):
                    self.value(f"Copy({y[1]})","t0");self.emit("seqz t0,t0")
                elif x=="ConstValue(1)":
                    self.emit("li t0,7")
                elif x=="SizeOf(Term(0))" and item==A:
                    self.emit(f"li t0,{self.g['slot_size']}")
                else:
                    raise ValueError("unsupported reachable assignment: "+x)
                self.local(n)
            elif m:=re.fullmatch(r"Store\((Place .+), (Copy\(\d+\))\)",s):
                need(item==D,"unexpected lifecycle store");self.addr(m[1]);self.value(m[2],"t1");self.emit("sd t1,0(t0)")
            elif m:=re.fullmatch(r"Call\((\d+), Function\(ItemId \{ hash: (\d+) \}, \[.+\]\), \[(.*)\]\)",s):
                args=re.findall(r"Copy\((\d+)\)",m[3]);callee=m[2]
                need((item,callee) in CALLS,"unexpected exact original callee")
                if callee==C:
                    args=[*pairs[args[0]],*args[1:]]
                for k,a in enumerate(args):self.value(f"Copy({a})",f"a{k}")
                if callee==F:self.emit("addi a1,sp,176")
                need(len(args)+int(callee==F)==CALLS[item,callee],"unexpected call arity")
                self.emit(f"call {NAMES[callee]}");self.local(m[1],"a0")
            elif m:=re.fullmatch(r"Call\((\d+), Method\(Known\((\d+)\), ItemId \{ hash: 13506221361873095196 \}, 1, \[\]\), \[\]\)",s):
                need((item,m[2]) in ((P,"1"),(A,"2")),"unresolved Drop method")
                self.emit(f"call {NAMES[U if item==P else S]}");self.local(m[1],"a0")
            elif m:=re.fullmatch(r"Cond\(Copy\((\d+)\)\)",s):
                need((item,m[1]) in ((C,"3"),(A,"6")),"unvetted branch")
                trap=self.label();self.value(f"Copy({m[1]})","t0");self.emit(f"beqz t0,{trap}")
            elif s=="Then":continue
            elif s=="Else":
                need(item in (C,A) and ":Loop" in body and ":Return(Constant(Unit, 0))" in body,"unvetted cold branch")
                self.emit(trap+":","unimp");cold=True;break
            elif m:=re.fullmatch(r"Return\((.+)\)",s):
                self.value(m[1],"a0");self.emit(f"j {end}")
            else:
                raise ValueError("unsupported lifecycle statement: "+s)
        need(cold==(item in (C,A)),"missing checked cold guard")
        self.emit("unimp",end+":","ld ra,264(sp)","addi sp,sp,272","ret",f".size {self.name},.-{self.name}")
        return "\n".join(self.code)+"\n"

def verify_witness(w):
    need(w["trait"]=="13506221361873095196" and w["u32_drops_nothing"]==U and w["slot_drops_nothing"]==S,"wrong drop slot resolution")
    need(w["concrete_drops_nothing"]==[True,True] and w["rejected_mutations"]==4,"unverified Drop evidence")
    need(w["client_iterator_witness"][1]=="1587781380744789540" and w["client_u32_witness"][1]=="3713296701635248778" and w["array_glue_args"][2][1]=="18245947947399123029","incorrect concrete witnesses")

def produce(d,w,g,fault=None):
    verify_witness(w)
    need(set(d)==set(ORDER),"unexpected MIR set")
    p=Life(g)
    return ".text\n"+"".join(p.fn(i,d[i],fault) for i in ORDER)+'.section .note.GNU-stack,"",@progbits\n'

def main(work):
    generate(work)
    def read(n):return (work/n).read_text()
    g=geometry(read("k5.antt"),read("k8.antt"))
    d=json.loads(read("core.json")); w=json.loads(read("witness.json"))
    pos=produce(d,w,g)
    for k,n in ((None,"lifecycle.s"),(U,"bad_element.s"),(S,"bad_slot.s")):
        (work/n).write_text(pos if k is None else produce(d,w,g,k))
    bad=dict(w,u32_drops_nothing=S)
    try:produce(d,bad,g)
    except ValueError:pass
    else:raise ValueError("forged witness accepted")
    x=json.loads(read("edges.json")); src=x["original_source"]
    need(digest(src.encode())==x["source_sha256"]=="710dbe4f7b13fa5c00193243ff2118a5b16d933024f6aff2fa1943dd6350006f","wrong original 040 entry")
    m=re.search(r"let edges = \[([^\]]+)\]",src); need(m,"no original edge list")
    edges=[int(z.strip().removesuffix("u32"),0) for z in m[1].split(",")]
    golden=list(map(int,x["x64_golden_first_49"]))
    expect=[((a+b)*b) & 0xffffffff for a in edges for b in edges]
    need(len(edges)==7 and len(golden)==49 and golden==expect,"wrong original x64/numeric oracle")
    (work/"edges.h").write_text("static const uint32_t edges[7]={"+",".join(f"UINT32_C({x})" for x in edges)+"};\n")
    with (work/"expected.txt").open("a") as f:
        f.write("\n".join(map(str,golden))+"\n")
    print("Nine original lifecycle bodies sealed; concrete K7 witness bound; forgery refused.")

if __name__=="__main__":
    main(pathlib.Path(sys.argv[1]))
