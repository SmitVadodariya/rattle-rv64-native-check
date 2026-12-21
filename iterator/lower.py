#!/usr/bin/env python3
"""Restricted K9 scalar iterator MIR to Linux RV64GC assembly; not Rattle's production backend."""
import hashlib
import json
import pathlib
import re
import sys

N, T = 3101176498261701519, 8072197529895318436
BODY_HASH = {
    N: "7996249d49852fe99415c55ffc061eec6fe3c3a70a09ff07c6e3e44e2abef64a",
    T: "4b50b606d5670f994942a2ede6ee96f92b6571f1f2f653350b2f6fe90ef1270a",
}
INPUT_HASH = (
    "2db98ba9803af1eeecd3390b0793e2df5e36644704a43702ee266a3bef5ed4c6",
    "9e7b831ed67253659af53e7794408d5deb0d0fbb4f58a044d07e300c9b3c0a30",
    "f17affcefc385e9027639d215b43341dfcfbef52dfbd72754f21f8ed56dfd86f",
)
SHAPE = {
    "slot_size":4, "slots_size":28, "window_size":48, "start_offset":0,
    "end_offset":8, "items_offset":16, "iterator_size":48, "window_offset":0,
    "size":8, "tag_offset":0, "tag_width":4, "payload":4,
}

def need(predicate, msg):
    if not predicate:
        raise ValueError(msg)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def body(text, item):
    m = re.search(r"^entry=[^\n]*\titem=" + str(item) + r"\t[\s\S]*?^total_statements=\d+\n", text, re.M)
    need(m and digest(m[0].encode()) == BODY_HASH[item], f"unknown typed MIR for item {item}")
    return m[0]

def geometry(k5, k8):
    got = {}
    for key in SHAPE:
        m = re.search(r"^pub native_" + key + r" : [^\n]* ≡ (\d+)$", k5 + "\n" + k8, re.M)
        need(m, f"missing accepted 64-bit layout equality {key}")
        got[key] = int(m[1])
    need(got == SHAPE, "wrong 64-bit geometry")
    for n, tag in enumerate(("none","some")):
        need(f"pub native_{tag}_tag : tag x86_64 {n} ≡ some {n}" in k8, "wrong Option tag")
    return got

class RV64:
    # Private psABI adapter: a0 -> 48-byte owner, a1 -> distinct 8-byte Option,
    # returned a0 denotes that same Option. Usize/pointers are u64, payload/tag u32.
    # Locals are 8-byte stack slots at 0..160, saved a1 at 168, leaf scratch at 176.
    def __init__(self, g, mutant=False):
        self.g, self.mutant = g, mutant

    def emit(self, *lines):
        self.code.extend(lines)

    def label(self):
        self.serial += 1
        return f".L{self.name}_{self.serial}"

    def value(self, operand, r):
        if m := re.fullmatch(r"Copy\((\d+)\)", operand):
            i = int(m[1]); need(i <= 20, "bad MIR local")
            self.emit(f"ld {r},{8*i}(sp)")
        elif m := re.fullmatch(r"Constant\((?:Usize|Unit), (\d+)\)", operand):
            self.emit(f"li {r},{m[1]}")
        else:
            raise ValueError(f"unrecognized value: {operand}")

    def place(self, expr):
        m = re.fullmatch(r"Place \{ pointer: Copy\((\d+)\), ty: Term\((\d+)\), projections: \[(.*)\] \}", expr)
        need(m, "unrecognized Place: " + expr)
        ptr, ty, proj = int(m[1]), int(m[2]), m[3]
        self.value(f"Copy({ptr})", "t0")
        if not proj:
            # Current sealed take specialization loads/stores a Slot<u32> view,
            # or the u32 behind that same private storage, never an external pointer.
            return 4
        need(self.item == N and ptr == 0 and ty == 3, "foreign dynamic base")
        for idx, key in enumerate(("start_offset","end_offset")):
            if proj == f"Field(0, 0), Field(0, {idx})":
                self.emit(f"addi t0,t0,{self.g['window_offset']+self.g[key]}")
                return 8
        m = re.fullmatch(r"Field\(0, 0\), Field\(0, 2\), Element\(Copy\((\d+)\)\)", proj)
        need(m, f"unsupported projection: {proj}")
        self.value(f"Copy({m[1]})", "t2")
        self.emit("li t2,0" if self.mutant else "slli t2,t2,2",
                  f"addi t0,t0,{self.g['window_offset']+self.g['items_offset']}", "add t0,t0,t2")
        return 4

    def expr(self, s):
        if m := re.fullmatch(r"Operand\((.*)\)", s):
            self.value(m[1], "t0")
        elif m := re.fullmatch(r"(AddressOf|Load)\((Place .+)\)", s):
            width = self.place(m[2])
            if m[1] == "Load":
                self.emit(("ld" if width == 8 else "lwu") + " t0,0(t0)")
        elif m := re.fullmatch(r"Binary\((Ge|Eq|Gt|Add\(Strict\)), Usize, (Copy\(\d+\)), (Copy\(\d+\)|Constant\(Usize, \d+\))\)", s):
            self.value(m[2], "t0"); self.value(m[3], "t1")
            table = {"Ge":("sltu t0,t0,t1","xori t0,t0,1"),"Eq":("xor t0,t0,t1","seqz t0,t0"),"Gt":("sltu t0,t1,t0",),"Add(Strict)":("add t0,t0,t1",)}
            # In this pinned body, the preceding unsigned <7 gate bounds the only Add(Strict).
            self.emit(*table[m[1]])
        elif s == "SizeOf(Term(0))" and self.item == T:
            self.emit(f"li t0,{self.g['slot_size']}")
        elif s == "ConstValue(1)" and self.item == N:
            self.emit("li t0,7")
        elif m := re.fullmatch(r"Construct\(Term\(2\), ([01]), \[(.*)\]\)", s):
            tag = int(m[1]); need(self.item == N and ((tag == 0 and not m[2]) or (tag == 1 and re.fullmatch(r"Copy\(\d+\)",m[2]))),"bad enum")
            self.emit("ld t0,168(sp)", f"li t1,{tag}", f"sw t1,{self.g['tag_offset']}(t0)")
            if tag:
                self.value(m[2], "t1"); self.emit(f"sw t1,{self.g['payload']}(t0)")
        else:
            raise ValueError("unsupported expression: " + s)

    def function(self, text, item, name):
        self.item, self.name, self.serial, self.code = item, name, 0, []
        ep = self.label()
        stack = []
        self.emit(".p2align 2", f".globl {name}", f".type {name},@function", f"{name}:",
                  "addi sp,sp,-192", "sd ra,184(sp)", "sd a0,0(sp)")
        if item == N:
            self.emit("sd a1,168(sp)")
        count = 0
        for stmt in body(text,item).splitlines()[2:]:
            if stmt.startswith(("DIRECT:","METHOD:","total_statements=")):
                continue
            depth, s = stmt.split(":",1); need(depth.isdigit(),"wrong statement prefix")
            count += 1
            if m := re.fullmatch(r"WithStorage\((\d+),Term\(1\)\)",s):
                need(item == T and not stack and m[1]=="2", "unknown storage lifetime")
                self.emit("addi t0,sp,176","sd t0,16(sp)"); stack.append(("storage",))
            elif s == "EndStorage":
                need(stack.pop()[0]=="storage", "storage scope error")
            elif s == "Block":
                stack.append(("block",self.label()))
            elif s == "EndBlock":
                kind, dest = stack.pop(); need(kind=="block","block scope error"); self.emit(dest+":")
            elif m := re.fullmatch(r"Cond\((Copy\(\d+\))\)",s):
                no, end = self.label(), self.label()
                self.value(m[1],"t0"); self.emit(f"beqz t0,{no}"); stack.append(("then",no,end))
            elif s == "Then":
                need(stack[-1][0]=="then","unexpected Then")
            elif s == "Else":
                kind, no, end = stack.pop(); need(kind=="then","unexpected Else")
                self.emit(f"j {end}",no+":"); stack.append(("else",no,end))
            elif s == "EndCond":
                kind, no, end = stack.pop(); need(kind=="else","unexpected EndCond")
                self.emit(end+":")
            elif m := re.fullmatch(r"Exit\((\d+)\)",s):
                dest = [x[1] for x in reversed(stack) if x[0]=="block"][int(m[1])]
                self.emit(f"j {dest}")
            elif m := re.fullmatch(r"Assign\((\d+), (.+)\)",s):
                self.expr(m[2]); self.emit(f"sd t0,{8*int(m[1])}(sp)")
            elif m := re.fullmatch(r"Store\((Place .+), (Copy\(\d+\))\)",s):
                width = self.place(m[1]); self.value(m[2],"t1"); self.emit(("sd" if width==8 else "sw")+" t1,0(t0)")
            elif m := re.fullmatch(r"Return\((Copy\(\d+\))\)",s):
                self.value(m[1],"a0")
                if item == T: self.emit("sext.w a0,a0")
                self.emit(f"j {ep}")
            elif m := re.fullmatch(r"Call\((\d+), Function\(ItemId \{ hash: (\d+) \}, \[Known\(0\)\]\), \[(Copy\(\d+\))\]\)",s):
                need(item==N and int(m[2])==T,"unexpected original call target")
                self.value(m[3],"a0"); self.emit("call k9_take_u32",f"sd a0,{8*int(m[1])}(sp)")
            else:
                raise ValueError("unsupported statement: "+s)
        # Serialized Then/Else/End are not themselves counted as typed operations.
        need(not stack and count > 15,"unclosed block or short input")
        self.emit("unimp", ep+":", "ld ra,184(sp)", "addi sp,sp,192","ret",f".size {name},.-{name}")
        return "\n".join(self.code) + "\n"

def lower(core,k5,k8,mutant=False):
    p=RV64(geometry(k5,k8),mutant)
    return ".text\n" + p.function(core,T,"k9_take_u32") + p.function(core,N,"k9_next_u32") + '.section .note.GNU-stack,"",@progbits\n'

def generate(work):
    inputs=[(work/p).read_bytes() for p in ("source.json","k5.antt","k8.antt")]
    need(tuple(map(digest,inputs))==INPUT_HASH,"source or layout archive digest mismatch")
    cap=json.loads(inputs[0]); k5,k8=(a.decode() for a in inputs[1:])
    core=cap["core"]
    (work/"scalar.s").write_text(lower(core,k5,k8))
    (work/"wrong-stride.s").write_text(lower(core,k5,k8,True))
    for a,b,c in (
        (core.replace("Binary(Ge, Usize", "Binary(Eq, Usize"),k5,k8),
        (core.replace(str(T),str(T-1)),k5,k8),
        (core,k5.replace("window_ty 1 ≡ 8","window_ty 1 ≡ 4"),k8),
        (core,k5,k8.replace("tag_width x86_64 ≡ 4","tag_width x86_64 ≡ 8")),
    ):
        need((a,b,c)!=(core,k5,k8),"ineffective mutation")
        try:lower(a,b,c)
        except ValueError:continue
        raise ValueError("source/layout mutation accepted")
    sets=[[int(x) for x in re.findall(r"(\d+)u32", row)] for row in cap["client"].splitlines() if row.strip().startswith("check([")]
    words=cap["words"].splitlines()
    need(len(sets)==37 and all(len(x)==7 for x in sets) and len(words)==1185 and words[0]=="0","bad witness dimensions")
    # This does not claim to compile the real client's needs_drop call.
    (work/"expected.txt").write_text("\n".join(words[1:])+"\n")
    (work/"samples.h").write_text("static const uint32_t samples[37][7] = {\n"+"\n".join(
        "    {"+", ".join(f"UINT32_C({v})" for v in values)+"}," for values in sets)+"\n};\n")
    print("Two sealed original MIR bodies accepted; four source/layout mutations refused.")

if __name__=="__main__":
    generate(pathlib.Path(sys.argv[1]))
