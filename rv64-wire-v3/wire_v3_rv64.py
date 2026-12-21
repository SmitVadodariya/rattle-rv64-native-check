"""RV64 v3: sealed, acyclic byte-copy closure over fresh compiler wire.

Concept adapted from Wasm K27 (a30a7ccd9cae2e694ea4990218b87964f4d81a2b); do not consume those packets.

No target-native Rattle layout is inferred. Packed x86 MIR is used only for
the target-independent fixed-width scalar subset, never for usize or pointers.
"""
from pathlib import Path
import importlib.util
import json
import re
import sys

K25=Path(__file__).resolve().parents[1]/'rv64-wire'/'wire_v1_rv64.py'
sp=importlib.util.spec_from_file_location('rv64_v1_integrity',K25)
v1=importlib.util.module_from_spec(sp)
sys.modules[sp.name]=v1
sp.loader.exec_module(v1)

need,keys,j,nat,sha,Refused=v1.need,v1.keys,v1.j,v1.integer,v1.digest,v1.Refused
SCALARS={'unit':(0,'u8'),'bool':(1,'u8'),'u8':(8,'u8'),'u32':(32,'u32'),'u64':(64,'u64')}
NUM={'u8','u32','u64'}
OPAQUE={'nonnull','raw_pointer','uword','i32'}
COMPS={'lt':'<','le':'<=','eq':'==','ne':'!=','gt':'>','ge':'>='}
TARGET=('rv64-linux-lp64d',64,'little')
SCHEMA='rattle.rv64.copy-scalar-candidate'
PRELUDE='''typedef __UINT8_TYPE__ u8;
typedef __UINT32_TYPE__ u32;
typedef __UINT64_TYPE__ u64;
_Static_assert(sizeof(void*)==8 && _Alignof(void*)==8 && sizeof(u8)==1 && sizeof(u32)==4 && sizeof(u64)==8 &&
 __BYTE_ORDER__==__ORDER_LITTLE_ENDIAN__,"RV64 LP64D only");
#if !defined(__riscv) || __riscv_xlen != 64 || !defined(__riscv_float_abi_double)
#error "RV64GC/LP64D compiler required"
#endif
static __attribute__((noreturn,unused)) void trap(void){__builtin_trap();}
'''


def pin(s):
    need(type(s) is str and re.fullmatch(r'[0-9a-f]{64}',s),'invalid digest')
    return s


def bounded_decimal(s,limit):
    need(type(s) is str and re.fullmatch(r'(?:0|[1-9][0-9]{0,19})',s),'noncanonical bits')
    return nat(int(s),limit,'value outside scalar width')


def identity(s):
    need(bounded_decimal(s,(1<<64)-1)>0,'invalid closed item ID')
    return s


def symbol(s):
    need(type(s) is str and len(s)<=128 and
         re.fullmatch(r'[A-Za-z0-9_]+(?:::[A-Za-z0-9_]+)+',s),'invalid compiler symbol')
    return s


def scalar(s):
    need(type(s) is str and s in SCALARS,'borrow/pointer or non-fixed-width scalar not admitted')
    return s


def local_ty(x):
    return x if type(x) is str and x in OPAQUE else scalar(x)


def signature_type(x):
    return {'mode':'copy_scalar','type':x}


def agreeing(states):
    valid=[s for s in states if s is not None]
    return set.intersection(*(set(s) for s in valid)) if valid else None


class Function:
    def __init__(self,raw):
        need(type(raw) is bytes and 0<len(raw)<=131072 and raw.endswith(b'\n'),'bounded completed compiler packet')
        try: lines=raw.decode('ascii').split('\n')[:-1]
        except UnicodeDecodeError as e: raise Refused('non-ASCII fixed wire') from e
        need(3<=len(lines)<=1200 and all(lines),'record count')
        h=keys(j(lines[0]),'wire version target pointer_bits byte_order kind name item_id result locals parameters')
        need(h['wire']==v1.WIRE and type(h['version']) is int and h['version']==3
             and h['kind']=='function','unrecognized copy-call packet')
        need(type(h['pointer_bits']) is int and (h['target'],h['pointer_bits'],h['byte_order'])==TARGET,'wrong target')
        self.id=identity(h['item_id']);self.name=symbol(h['name']);self.result=scalar(h['result'])
        n=nat(h['parameters'],8);m=nat(h['locals'],96)
        need(len(lines)>2+n+m,'incomplete parameter/local/body partition')
        params=[keys(j(l),'parameter mode') for l in lines[1:1+n]]
        need(all(p['mode']=='copy_scalar' for p in params),'unsupported formal ownership mode')
        self.params=[scalar(p['parameter']) for p in params]
        need(self.result=='u8' and all(p=='u8' for p in self.params),'RV64 proof admits only u8 arguments and results')
        self.types=self.params+[local_ty(keys(j(l),'local')['local']) for l in lines[1+n:1+n+m]]
        self.rows=[j(l) for l in lines[1+n+m:-1]]
        nrows=nat(keys(j(lines[-1]),'complete')['complete'],512)
        need(nrows>0,'empty real body')
        self.count=0;self.pos=0
        self.ast=self.parse((),0)
        need(self.pos==len(self.rows) and self.count==nrows,'incomplete typed function')
        self.label=0
        self.used_labels=set()
        self.edges=[]
        self.ret=0

    def parse(self,until,depth):
        need(depth<=16,'control depth')
        out=[]
        while self.pos<len(self.rows):
            r=self.rows[self.pos]
            need(type(r) is dict and type(r.get('op')) is str,'bad typed statement')
            op=r['op']
            if op in until:return out
            self.pos+=1;self.count+=1
            need(self.count<=512,'statement budget')
            if op=='block':
                keys(r,'op')
                out.append((op,self.parse(('end_block',),depth+1)))
                self.terminator('end_block')
            elif op=='cond':
                o=keys(r,'op test')['test']
                a=self.parse(('else',),depth+1);self.terminator('else')
                b=self.parse(('end_cond',),depth+1);self.terminator('end_cond')
                out.append((op,o,a,b))
            elif op=='assign':
                q=keys(r,'op dst value');out.append((op,q['dst'],q['value']))
            elif op=='direct_call':
                q=keys(r,'op dst callee args generic_args')
                need(q['generic_args']==[] and type(q['args']) is list and len(q['args'])<=8,'not a closed direct call')
                out.append((op,q['dst'],identity(q['callee']),q['args']))
            elif op=='return':
                out.append((op,keys(r,'op value')['value']))
            elif op=='exit':
                out.append((op,nat(keys(r,'op depth')['depth'],15)))
            else: raise Refused('unrecognized body op '+op)
        need(not until,'scope missing terminator')
        return out

    def terminator(self,op):
        need(self.pos<len(self.rows) and keys(self.rows[self.pos],'op')['op']==op,'crossed scope')
        self.pos+=1

    def local(self,k):
        k=nat(k,103)
        need(k<len(self.types),'unknown local')
        return scalar(self.types[k]),f'v{k}'

    def operand(self,o,live):
        need(type(o) is dict,'invalid operand')
        if 'copy' in o:
            i=keys(o,'copy')['copy'];t,v=self.local(i)
            need(live is None or i in live,'copy before dominating initialization')
            return t,v
        a=keys(keys(o,'const')['const'],'type bits')
        t=scalar(a['type']);w,c=SCALARS[t]
        bits=bounded_decimal(a['bits'],(1<<w)-1)
        return t,f'(({c})0x{bits:x}ull)'

    def value(self,r,live):
        need(type(r) is dict and type(r.get('op')) is str,'invalid rvalue')
        op=r['op']
        if op=='operand': return self.operand(keys(r,'op value')['value'],live)
        if op=='cast':
            q=keys(r,'op from to value');t,v=self.operand(q['value'],live)
            a,b=scalar(q['from']),scalar(q['to'])
            need(a==t and a in NUM and b in NUM,'unsupported cast')
            return b,f'(({SCALARS[b][1]}){v})'
        need(op in COMPS or op in ('add_strict','sub_strict','add_wrap','div_strict'),'unknown scalar rvalue')
        q=keys(r,'op type lhs rhs')
        a,x=self.operand(q['lhs'],live);b,y=self.operand(q['rhs'],live)
        need(a==b==scalar(q['type']),'operand type mismatch')
        if op in COMPS:
            need(a in NUM or (a=='bool' and op in ('eq','ne')),'invalid comparison')
            return 'bool',f'({x}{COMPS[op]}{y})'
        need(a in NUM,'arithmetic needs unsigned integer')
        c=SCALARS[a][1]
        if op=='add_wrap': return a,f'(({c})({x}+{y}))'
        return a,(op,x,y)

    def lower(self,program):
        code=[]
        self.label=0;self.used_labels=set();self.edges=[];self.ret=0
        def set_(dst,actual,x,live):
            expect,d=self.local(dst)
            need(actual==expect,'assignment/result type mismatch')
            if type(x) is tuple:
                name,a,b=x
                if name=='div_strict':
                    code.extend((f'if ({b}==0) trap();',f'{d}={a}/{b};'))
                else:
                    c='add' if name=='add_strict' else 'sub'
                    code.append(f'if (__builtin_{c}_overflow({a},{b},&{d})) trap();')
            else:code.append(f'{d}={x};')
            return None if live is None else live|{dst}

        def walk(rows,live,stack):
            for op,*a in rows:
                if op=='block':
                    i=self.label;self.label+=1
                    exits=[]
                    end=walk(a[0],live,stack+[(i,exits)])
                    if i in self.used_labels: code.append(f'end{i}: ;')
                    live=agreeing([end]+exits)
                elif op=='cond':
                    t,v=self.operand(a[0],live);need(t=='bool','non-Bool branch')
                    code.append(f'if ({v}) {{')
                    x=walk(a[1],live,stack)
                    code.append('} else {')
                    y=walk(a[2],live,stack)
                    code.append('}')
                    live=agreeing((x,y))
                elif op=='exit':
                    need(a[0]<len(stack),'non-local exit')
                    i,vals=stack[-a[0]-1]
                    self.used_labels.add(i);vals.append(live);code.append(f'goto end{i};')
                    live=None
                elif op=='assign':
                    t,v=self.value(a[1],live)
                    live=set_(a[0],t,v,live)
                elif op=='direct_call':
                    dst,cid,actuals=a
                    need(cid in program and cid!=self.id,'unbound or recursive ItemId')
                    dest=program[cid]
                    xs=[self.operand(o,live) for o in actuals]
                    need([t for t,_ in xs]==dest.params,'callee arity/type mismatch')
                    self.edges.append({'callee':cid,'args':[signature_type(t) for t,_ in xs],
                                       'destination':nat(dst,103),'result':dest.result})
                    ex=link_name(cid)+'('+', '.join(v for _,v in xs)+')'
                    live=set_(dst,dest.result,ex,live)
                elif op=='return':
                    t,v=self.operand(a[0],live);need(t==self.result,'return type mismatch')
                    if live is not None:self.ret+=1
                    code.append('return '+v+';')
                    live=None
            return live
        fallthrough=walk(self.ast,set(range(len(self.params))),[])
        need(fallthrough is None and self.ret>0,'reachable fallthrough or missing return')
        vars_=[f'{SCALARS[t][1]} v{i} __attribute__((unused))=0u;'
               for i,t in enumerate(self.types) if i>=len(self.params) and t in SCALARS]
        ps=', '.join(f'{SCALARS[t][1]} v{i} __attribute__((unused))' for i,t in enumerate(self.params)) or 'void'
        return f'__attribute__((noinline,noclone)) {SCALARS[self.result][1]} {link_name(self.id)}({ps}) {{\n'+'\n'.join(vars_+code)+'\n}\n'


def link_name(uid):return 'rattle_fn_'+uid


def packet_graph(raws,root):
    need(type(raws) is dict and 2<=len(raws)<=16,'closed function set size')
    root=symbol(root)
    program={}
    for name,blob in raws.items():
        f=Function(blob)
        need(f.name==symbol(name) and f.id not in program,'packet/name mismatch or duplicate ItemId')
        program[f.id]=f
    uid=[i for i,f in program.items() if f.name==root]
    need(len(uid)==1,'unbound root name')
    uid=uid[0]
    need(not program[uid].params and program[uid].result=='u8','RV64 root shape')
    bodies={i:f.lower(program) for i,f in program.items()}
    ordered=[]; active=set(); done=set()
    def visit(i):
        need(i not in active,'call-closure cycle')
        if i in done:return
        active.add(i)
        for x in program[i].edges:visit(x['callee'])
        active.remove(i);done.add(i);ordered.append(i)
    visit(uid)
    need(len(done)==len(program),'unreachable/extraneous packet')
    need(any(program[i].params for i in program),'not a parameterized closure')
    closure={'root':uid,
             'functions':[{'item_id':i,'symbol':program[i].name,
                           'parameters':[signature_type(t) for t in program[i].params],
                           'result':program[i].result,'calls':program[i].edges}
                          for i in ordered]}
    protos=[]
    for i in ordered:
        f=program[i]
        protos.append(f'{SCALARS[f.result][1]} {link_name(i)}('+
                      (', '.join(SCALARS[t][1] for t in f.params) or 'void')+');')
    header=PRELUDE+'\n'.join(protos)+'\n'
    sources={i:header+text for i,text in bodies.items()}
    sources[uid]+='u8 rattle_lowered_main(void){return '+link_name(uid)+'();}\n'
    return closure,sources


def admit(reg,blobs,reader):
    keys(reg,'schema version target pointer_bits byte_order upstream compiler_sha256 compiler_archive_sha256 typed_exporter_elf_sha256 typed_exporter_source_sha256 native_oracle_artifact native_oracle_sha256 borrow_control_artifact borrow_control_sha256 files')
    need(reg['schema']==SCHEMA and type(reg['version']) is int and reg['version']==3 and
         type(reg['pointer_bits']) is int and (reg['target'],reg['pointer_bits'],reg['byte_order'])==TARGET,
         'closure manifest schema/version/target mismatch')
    need((reg['upstream'],reg['compiler_sha256'],reg['compiler_archive_sha256'])==
         (v1.COMMIT,v1.COMPILER,v1.COMPILER_ARCHIVE),'untrusted compiler provenance')
    need((reg['native_oracle_artifact'],reg['native_oracle_sha256'],reg['borrow_control_artifact'],reg['borrow_control_sha256'])==
         (17414973965,'44ecbf1236b8fc8f7cbb27f1bcca62ef64ecab84ccc2f9ba65bf2ada6610bfed',
          17412934715,'e554cbb425666147a6a21ff2769506385a2c82e763d966e1cd84e3f3df5d362c'),'untrusted native or borrow oracle')
    need(type(reader) is bytes and sha(reader)==pin(reg['typed_exporter_elf_sha256']),'exporter binary mismatch')
    need(type(reg['files']) is dict and len(reg['files'])==28 and set(blobs)==set(reg['files']),'missing/unsealed artifact')
    for n,b in blobs.items():
        need(type(b) is bytes and 0<len(b)<=524288 and sha(b)==pin(reg['files'][n]),n+' provenance mismatch')
    need(sha(blobs['export-call-closure.rt'])==pin(reg['typed_exporter_source_sha256']),'exporter source mismatch')
    need(blobs['borrowed.rejection']==b'v3 cannot infer borrow ownership\n','authoritative borrowed MIR was not refused')
    for key in ('wasm32-wasi-preview1','x86_64-linux','rv64-linux-lp64'):
        need(blobs[key+'.rejection']==b'unrecognized RV64 v3 target\n','authoritative target was not refused')
