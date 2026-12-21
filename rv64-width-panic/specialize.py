#!/usr/bin/env python3
"""Closed original runtime width specialization of sealed typed MIR, including add overflow.

Keep genuine K17 enter/leave bodies and lower the one authenticated diverging edge.
This is not an interpreter or general-purpose translation of panic or Rust MIR.
"""
from hashlib import sha256
from pathlib import Path
from verify_oracles import valid_typed_panic_core, expected_panic
import json,re,sys

TARGET='rv64-linux-lp64d'
WIDTH={'bool':1,'unit':0,'u8':8,'u32':32,'u64':64}
C={'bool':'uint8_t','unit':'uint8_t','u8':'uint8_t','u32':'uint32_t','u64':'uint64_t',
   'nonnull':'const uint64_t*','raw_pointer':'const uint64_t*'}
ROOT='2466604359787714382'
LEAF='2483081117579014608'
FILE='17347336592707379144'
ENTER='18098866507862808553'
LEAVE='7110896757933255108'
PANIC='4175302284485605729'
ABORT=object()

class Refused(RuntimeError):pass

def need(b,m):
    if not b:raise Refused(m)

def keys(r,s):
    need(type(r) is dict and set(r)==set(s.split()),'invalid record fields')
    return r

def parse_json(data):
    def fold(p):
        d={}
        for k,v in p:
            need(k not in d,'duplicate field'); d[k]=v
        return d
    return json.loads(data,object_pairs_hook=fold,parse_constant=lambda _:need(False,'nonfinite record'))

def items(data):
    need(0<len(data)<131072 and data.endswith(b'\n'),'partial/oversize typed packet')
    raw=data.decode('ascii').splitlines()
    need(raw and 2<=len(raw)<=600 and all(raw),'wrong typed row budget')
    return [parse_json(r) for r in raw]

def num(x,typ):
    need(typ in WIDTH and type(x) is str and re.fullmatch(r'0|[1-9]\d{0,19}',x),'invalid constant encoding')
    v=int(x)
    need(0<=v<1<<WIDTH[typ],'wrong scalar width')
    return v

def bytefile(data):
    rs=items(data)
    need(rs[0]=={'item_id':FILE,'word_bits':64,'word_count':32,'writable':False} and rs[-1]=={'complete':32} and len(rs)==34,'wrong File declaration')
    words=[num(keys(r,'word')['word'],'u64') for r in rs[1:-1]]
    b=b''.join(x.to_bytes(8,'little') for x in words)
    n=b[0]
    need(1<=n<=255 and all(32<=x<127 for x in b[1:1+n]) and not any(b[1+n:]),'wrong stored path geometry')
    return words,b[1:1+n].decode('ascii')

class F:
    def __init__(self,data,n):
        p=items(data); h=keys(p.pop(0),'wire version target pointer_bits byte_order kind name item_id result locals parameters inert_terms')
        need((h['wire'],h['version'],h['target'],h['pointer_bits'],h['byte_order'],h['kind'],h['item_id'])==
             ('rattle.typed-mir',5,TARGET,64,'little','function',n),'incorrect target or typed identity')
        need(h['name']=={ROOT:'width_mixed::main',LEAF:'width_mixed::add_lanes'}[n],'bad selected name')
        self.id=n; self.result=h['result'];self.locals=[];self.args=[]
        need(type(h['parameters']) is int and type(h['locals']) is int and 0<=h['parameters']<=9 and 0<h['locals']<=96,'invalid local budget')
        self.args=[keys(r,'parameter mode') for r in p[:h['parameters']]]
        need(all(a['mode']=='copy_scalar' and a['parameter'] in ('u8','u32','u64') for a in self.args),'non-scalar arguments')
        self.args=[a['parameter'] for a in self.args]
        self.locals=self.args+[keys(r,'local')['local'] for r in p[h['parameters']:h['parameters']+h['locals']]]
        need(all(t in set(C)|{'opaque_term','i32','uword'} for t in self.locals),'unreviewed scratch type')
        need(({ROOT:[] ,LEAF:['u64','u8','u64','u32','u64','u8','u64','u32','u64']}[n],{ROOT:'u8',LEAF:'u64'}[n])==(self.args,self.result),'wrong original signature')
        need(type(h['inert_terms']) is list and len(h['inert_terms'])<=1 and all(x=='named' for x in h['inert_terms']),'runtime type term')
        self.rows=p[h['parameters']+h['locals']:-1];self.pos=0;self.nc=0
        self.body=self.parse(())
        need(self.pos==len(self.rows) and self.nc==keys(p[-1],'complete')['complete'],'partial typed body')
    def parse(self,until):
        out=[]
        while self.pos<len(self.rows):
            line=self.rows[self.pos]
            need(type(line) is dict and type(line.get('op')) is str,'invalid statement')
            op=line['op']
            if op in until:return out
            self.pos+=1;self.nc+=1
            if op=='block':
                keys(line,'op');out.append((op,self.parse(('end_block',)))); self.consume('end_block')
            elif op=='cond':
                value=keys(line,'op test')['test']
                a=self.parse(('else',)); self.consume('else')
                b=self.parse(('end_cond',)); self.consume('end_cond')
                out.append((op,value,a,b))
            elif op=='assign':
                z=keys(line,'op dst value');out.append((op,z['dst'],z['value']))
            elif op=='direct_call':
                z=keys(line,'op dst callee args generic_args')
                need(z['generic_args']==[] and type(z['args']) is list and len(z['args'])<=9 and z['callee'] in (ENTER,LEAVE,LEAF,PANIC),'outside closed-graph call')
                out.append((op,z['dst'],z['callee'],z['args']))
            elif op=='return':
                out.append((op,keys(line,'op value')['value']))
            elif op=='unreachable':
                keys(line,'op');out.append((op,))
            else:raise Refused('unimplemented typed statement: '+op)
        need(not until,'partial structure')
        return out
    def consume(self,w):
        need(self.pos<len(self.rows) and self.rows[self.pos]=={'op':w},'unbalanced condition')
        self.pos+=1

def lit(t,v):
    return f'(({C[t]})0x{v:x}ULL)'

def analyze(fn,params,leaf,words,outputs,oracle,panic_ok):
    live={}
    code=[]
    entered=left=False
    for i,(typ,v) in enumerate(zip(fn.args,params,strict=True)):
        need(0<=v<1<<WIDTH[typ],'argument width')
        live[i]=(typ,v,f'v{i}')
        code.append(f'if(v{i}!={lit(typ,v)}) refuse();')
    def loc(i):
        need(type(i) is int and 0<=i<len(fn.locals),'bad local index')
        return fn.locals[i]
    def op(rec):
        if 'copy' in rec:
            i=keys(rec,'copy')['copy']; loc(i)
            need(i in live,'copy before initialization')
            return live[i]
        c=keys(keys(rec,'const')['const'],'type bits')
        t=c['type']; v=num(c['bits'],t)
        return t,v,lit(t,v)
    def set_(i,t,v,x):
        actual=loc(i)
        need((actual==t and t in C) or (actual=='raw_pointer' and t=='nonnull'),'unsafe destination or mismatched type')
        live[i]=(actual,v,f'v{i}')
        code.append(f'v{i}={x};')
    def walk(rows):
        nonlocal entered,left
        for ordinal,(action,*p) in enumerate(rows):
            if action=='block':
                r=walk(p[0])
                if r is not None:return r
            elif action=='cond':
                t,v,x=op(p[0]);need(t=='bool' and v in (0,1),'branch not proven Bool')
                oracle['branches'].append({'function':fn.id,'taken':bool(v)})
                code.append(f'if(({x}!=0)!={v}) refuse();')
                r=walk(p[1] if v else p[2])
                if r is not None:return r
            elif action=='assign':
                i,r=p;n=r.get('op')
                if n=='operand':
                    set_(i,*op(keys(r,'op value')['value']));continue
                if n=='static_pointer':
                    need(fn.id==LEAF and keys(r,'op item_id')['item_id']==FILE,'unauthorized static use')
                    set_(i,'nonnull',FILE,'actual_file');continue
                if n=='bit_not_u64':
                    t,v,x=op(keys(r,'op value')['value'])
                    need(t=='u64','typed bit-not width');set_(i,t,v^((1<<64)-1),f'~({x})');continue
                r=keys(r,'op type lhs rhs');a,x,l=op(r['lhs']);b,y,z=op(r['rhs'])
                need(a==b==r['type'] and a in ('u8','u32','u64'),'wrong typed binary argument')
                if n in ('ne','gt','eq'):
                    opstr={'ne':'!=','gt':'>','eq':'=='}[n]; x0={'ne':x!=y,'gt':x>y,'eq':x==y}[n]
                    set_(i,'bool',int(x0),f'({l}){opstr}({z})')
                elif n=='add_strict':
                    need(x+y<(1<<WIDTH[a]),'overflow reached without required runtime edge')
                    set_(i,a,x+y,f'({l})+({z})')
                else:raise Refused('unlowered rvalue '+str(n))
            elif action=='direct_call':
                i,c,arguments=p; ps=[op(x) for x in arguments]
                ts=[x[0] for x in ps]; vs=[x[1] for x in ps]; es=[x[2] for x in ps]
                oracle['executed_edges'].append(c)
                if c==PANIC:
                    need(fn.id==LEAF and ts==['u8','nonnull','u64'] and vs[1]==FILE,'invalid source panic ABI')
                    need(ordinal+1<len(rows) and rows[ordinal+1]==('unreachable',),'panic edge lacks canonical Unreachable')
                    need(panic_ok and vs[0]==0,'unsupported panic kind or unapproved admission')
                    oracle['panic']={'typed_panic_callee':PANIC,'reason':vs[0],'file_id':vs[1],'position_bits':vs[2]}
                    code.append('rattle_failed_operator_at('+', '.join(es)+');')
                    return ABORT
                if c==ENTER:
                    need(fn.id==ROOT and not entered and not left and ts==['unit'] and vs==[0],'unproved runtime start')
                    code.append('rv64_stream_start();\n#ifdef RATTLE_OBSERVE\nif(rv64_stream_state()!=(1ULL<<48)) refuse();\n#endif');entered=True
                    set_(i,'unit',0,'0')
                elif c==LEAF:
                    need(fn.id==ROOT and entered and not left and ts==leaf.args,'invalid original call')
                    _,rv=analyze(leaf,vs,None,words,outputs,oracle,panic_ok)
                    if rv is ABORT:
                        code.append('original_leaf('+', '.join(es)+');')
                        code.append('refuse();')
                        return ABORT
                    set_(i,'u64',rv,'original_leaf('+', '.join(es)+')')
                elif c==LEAVE:
                    need(fn.id==ROOT and entered and not left and ts==['u8'],'unproved runtime teardown')
                    set_(i,'u8',vs[0],f'(uint8_t)rv64_stream_leave({es[0]})')
                    code.append('#ifdef RATTLE_OBSERVE\nif(rv64_stream_state()!=0) refuse();\n#endif')
                    left=True
                else:raise Refused('unknown reached call')
            elif action=='return':
                t,v,x=op(p[0]);need(t==fn.result,'wrong return kind')
                code.append(f'return {x};');return v
            else:raise Refused('unreachable marker reached')
        return None
    val=walk(fn.body)
    need(val is not None and (fn.id==LEAF or (entered and (left!=(val is ABORT)))),'incomplete or inconsistent lifecycle')
    need(val is not ABORT or panic_ok,'unapproved diverging result')
    vars_=[]
    for i,t in enumerate(fn.locals):
        if t in C and i>=len(fn.args):vars_.append(f'{C[t]} v{i} __attribute__((unused));')
    args=', '.join(f'{C[t]} v{i}' for i,t in enumerate(fn.args)) or 'void'
    if fn.id==LEAF:
        defs='static const uint64_t actual_file[32] = {'+', '.join(lit('u64',x) for x in words)+'};\n'
        defs+='extern __attribute__((noreturn)) void rattle_failed_operator_at(uint8_t,const uint64_t*,uint64_t);\n'
        name='original_leaf'
    else:
        defs='extern uint64_t original_leaf('+', '.join(C[t] for t in leaf.args)+');\n'
        defs+='extern void rv64_stream_start(void);\nextern uint32_t rv64_stream_leave(uint32_t);\nextern uint64_t rv64_stream_state(void);\n'
        name='rattle_lowered_main'
    result='#include <stdint.h>\nstatic __attribute__((noreturn)) void refuse(void){__builtin_trap();}\n'+defs
    result+=f'__attribute__((noinline,noclone)) {C[fn.result]} {name}({args}){{\n'+'\n'.join(vars_+code)+'\n}\n'
    outputs[name]=result
    return name,val

def run(data,k):
    cases={}; panic_ok=k in ('overflow','relocated')
    need(panic_ok or k in ('original','mutant'),'unlisted input')
    for suffix,id in (('main',ROOT),('add_lanes',LEAF)):
        cases[id]=F((data/f'{k}-{suffix}.jsonl').read_bytes(),id)
    ws,path=bytefile((data/f'{k}-file.jsonl').read_bytes())
    proof={'branches':[],'executed_edges':[],'static_file_path':path}
    outputs={}
    if panic_ok:valid_typed_panic_core(data)
    _,n=analyze(cases[ROOT],[],cases[LEAF],ws,outputs,proof,panic_ok)
    if panic_ok:
        need(n is ABORT and proof['executed_edges']==[ENTER,LEAF,PANIC],'incorrect abort closure')
        loc,msg=expected_panic(data,k,path,proof['panic']['position_bits'])
        proof.update({'admitted':True,'expected_signal':'SIGILL','source_location':loc,'stderr_bytes':len(msg)})
        return proof,outputs
    need(n is not ABORT and proof['executed_edges']==[ENTER,LEAF,LEAVE],'wrong observed normal closure')
    need((data/f'{k}-native.status').read_text()==f'{n}\n' and (data/f'{k}-interpreter.status').read_text()==f'returned {n}\n','independent verdict disagreement')
    proof.update({'admitted':True,'expected_exit':n})
    return proof,outputs

def main(data,out):
    d,o=Path(data),Path(out)
    all_p={}
    for case in ('original','mutant','overflow','relocated'):
        p,code=run(d,case); all_p[case]=p
        for name,s in code.items():(o/f'{case}-{name}.c').write_text(s)
    need(all_p['original']['expected_exit']==73 and all_p['mutant']['expected_exit']==91,'wrong compared results')
    need(all_p['overflow']['source_location']!=all_p['relocated']['source_location'],'relocated source did not vary')
    (o/'proof.json').write_text(json.dumps(all_p,indent=2,sort_keys=True)+'\n')
    print((o/'proof.json').read_text(),end='')
if __name__=='__main__':main(*sys.argv[1:])
