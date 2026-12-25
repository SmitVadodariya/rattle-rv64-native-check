"""Fail-closed translation of original K46 signed scalar and loop packets.
Strict signed arithmetic and narrowing are computed in an explicit wider type
and fault before any out-of-range C narrowing. The native fault adapter reports
the real interpreted typed site; it does not claim original native x64 parity.
"""
import json,copy
from collections import Counter
from pathlib import Path
TYPE={'u8':'uint8_t','i8':'int8_t','i16':'int16_t','bool':'uint8_t'}
WIDTH={'u8':8,'i8':8,'i16':16,'bool':1}
RANGE={'i8':(-128,127),'i16':(-32768,32767)}
HELPER='11784111143636939006'
ROOT='5209923313332352725'
HEADER='#include <stdint.h>\n#include "trace.h"\n#define KEEP __attribute__((noinline,noclone,noipa))\nextern __attribute__((noreturn)) void rv64_panic_refuse(void);\nextern __attribute__((noreturn)) void typed_fault(uint8_t,const char*,const char*,int64_t);\nstatic __attribute__((unused)) void require(uint8_t p){if(!p)rv64_panic_refuse();}\nstatic __attribute__((unused)) int64_t checked(int64_t x,int64_t lo,int64_t hi,uint8_t kind,const char *site,const char *op){if(x<lo||x>hi)typed_fault(kind,site,op,x);return x;}\n'

def need(x,msg):
    if not x:raise ValueError(msg)
def fields(z,ks):
    need(type(z) is dict and set(z)==set(ks.split()),'bad fields');return z
def records(raw):
    need(raw.endswith(b'\n') and len(raw)<65536,'incomplete/oversize typed packet')
    def hook(x):
        d={}
        for k,v in x:need(k not in d,'duplicate field');d[k]=v
        return d
    return [json.loads(l,object_pairs_hook=hook,parse_constant=lambda _:need(False,'nonfinite')) for l in raw.splitlines()]
class Lower:
    def __init__(self,rows,helper):
        self.helper=helper;self.ps=['i8','i16'] if helper else [];self.result='i16' if helper else 'u8'
        self.fault_root=not helper and rows[0].get('variables')==11
        name,item,variables=('signedlib::mix',HELPER,18) if helper else ('listall::main',ROOT,11 if self.fault_root else 37)
        self.name=name
        need(rows[0]==dict(kind='source-only',name=name,item=item,variables=variables,terms=0,result=self.result,target_authorized=False),'unexpected source-only typed identity')
        n=len(self.ps)
        need(rows[1:1+n]==[dict(formal=t) for t in self.ps],'incorrect formal width')
        self.ty=self.ps+[fields(r,'local')['local'] for r in rows[1+n:1+n+variables]]
        allowed=set(TYPE)|{'nonnull','uword','u32','unit','raw_pointer'}
        need(len(self.ty)<=64 and all(t in allowed for t in self.ty),'unsupported scratch type')
        self.rows=rows[1+n+variables:-1];self.pos=0;self.stats=Counter();self.labels=0
        self.total=fields(rows[-1],'complete')['complete'];need(type(self.total) is int and 0<self.total<100,'unreasonable packet count')
        self.scopes=[]
    def at(self,i):
        need(type(i) is int and 0<=i<len(self.ty) and self.ty[i] in TYPE,'unadmitted scalar local')
        return self.ty[i]
    def val(self,z):
        if 'copy' in z:
            i=fields(z,'copy')['copy'];t=self.at(i)
            return t,f'(require((live>>{i})&1u),v{i})'
        q=fields(fields(z,'const')['const'],'type bits');t=q['type'];v=q['bits']
        need(t in WIDTH and type(v) is int and 0<=v<2**WIDTH[t],'out-of-width constant')
        if t.startswith('i') and v>=2**(WIDTH[t]-1):v-=2**WIDTH[t]
        return t,f'(({TYPE[t]})({v}))'
    def expr(self,r,path):
        op=r.get('op');site=self.name+'@'+'.'.join(map(str,path))
        if op=='operand':return self.val(fields(r,'op value')['value'])
        if op=='cast':
            fields(r,'op from to value');t,x=self.val(r['value']);u=r['to']
            need(t==r['from'] and (t,u) in {('i8','i16'),('i16','i8')},'unproved cast')
            lo,hi=RANGE[u]
            return u,f'(({TYPE[u]})checked((int64_t)({x}),{lo},{hi},1,"{site}","cast_{t}_to_{u}"))'
        fields(r,'op type lhs rhs');t,x=self.val(r['lhs']);u,y=self.val(r['rhs'])
        need(t==u==r['type'] and t in ('i8','i16'),'incompatible signed arithmetic or comparison operands')
        if op in ('lt','ne','eq'):
            symbol={'lt':'<','ne':'!=','eq':'=='}[op];return 'bool',f'(({x}) {symbol} ({y}))'
        need(t=='i16' and op in ('mul_strict','add_strict','sub_strict'),'unadmitted signed strict operation')
        symbol={'mul_strict':'*','add_strict':'+','sub_strict':'-'}[op]
        return t,f'((int16_t)checked((int64_t)({x}) {symbol} (int64_t)({y}),-32768,32767,2,"{site}","{op}_{t}"))'
    def set_(self,i,t,x):
        need(i>=len(self.ps) and self.at(i)==t,'bad assignment type or formal write')
        return f'v{i}={x};live|=UINT64_C(1)<<{i};'
    def consume(self,op):
        need(self.pos<len(self.rows) and self.rows[self.pos]=={'op':op},'unbalanced structured scope')
        self.pos+=1
    def seq(self,ending=(),prefix=()):
        out=[];ordinal=0
        while self.pos<len(self.rows):
            r=self.rows[self.pos];k=r.get('op')
            if k in ending:return out
            self.pos+=1;self.stats[k]+=1;ordinal+=1;path=prefix+(ordinal,)
            if k=='assign':
                fields(r,'op dst value');out.append(self.set_(r['dst'],*self.expr(r['value'],path)))
            elif k=='direct_call':
                fields(r,'op dst callee args generic_args');need(not self.helper and r['callee']==HELPER and r['generic_args']==[],'foreign or invalid direct call')
                args=[self.val(x) for x in r['args']];need([t for t,x in args]==['i8','i16'],'mixed call ABI')
                out.append(self.set_(r['dst'],'i16','original_mix('+','.join(x for t,x in args)+')'))
            elif k in ('block','loop'):
                fields(r,'op');label=self.labels;self.labels+=1;self.scopes.append((k,label))
                body=self.seq(('end_'+k,),path);self.consume('end_'+k);self.scopes.pop()
                if k=='block':out+=['{',*body,'}',f'block_{label}:;']
                else:out+=['for(;;){require(gas!=0);--gas;',f"TRACE('T',{label},0,0);",*body,'}']
            elif k=='cond':
                fields(r,'op test');t,x=self.val(r['test']);need(t=='bool','nonbool condition')
                a=self.seq(('else',),path);self.consume('else');b=self.seq(('end_cond',),path);self.consume('end_cond')
                out += [f'if({x}){{',*a,'}else{',*b,'}']
            elif k=='exit':
                fields(r,'op depth');d=r['depth']
                need(type(d) is int and d==1 and len(self.scopes)>=2 and self.scopes[-1][0]=='loop' and self.scopes[-2][0]=='block','unsupported structured Exit target')
                lbl=self.scopes[-1-d][1]
                out += [f"TRACE('X',{lbl},{d},0);",f'goto block_{lbl};']
            elif k=='return':
                fields(r,'op value');t,x=self.val(r['value']);need(t==self.result,'wrong return width')
                tr="TRACE('H',(uint64_t)(int64_t)v0,(uint64_t)(int64_t)v1,(uint64_t)(int64_t)r)" if self.helper else "TRACE('R',r,0,0)"
                out.append(f'{{{TYPE[t]} r={x};{tr};return r;}}')
            else:raise ValueError('unsupported typed statement '+str(k))
        need(not ending,'unterminated scope')
        return out
    def compile(self):
        body=self.seq()
        need(self.pos==len(self.rows) and sum(self.stats.values())==self.total and not self.scopes,'packet count/scope mismatch')
        expected={'assign':7,'cond':1,'return':1} if self.helper else None
        if self.helper:
            need(self.total==15 and self.stats['cond']==2 and self.stats['direct_call']==0 and self.stats['loop']==0 and self.stats['exit']==0,'helper geometry')
        elif self.fault_root:need(self.total==6 and self.stats['cond']==1 and self.stats['block']==0 and self.stats['loop']==0 and self.stats['exit']==0 and self.stats['direct_call']==1 and self.stats['return']==1,'fault root geometry')
        else:need(self.total==54 and self.stats['block']==2 and self.stats['loop']==2 and self.stats['exit']==2 and self.stats['direct_call']==5 and self.stats['return']==6,'root control geometry')
        args=', '.join(f'{TYPE[t]} v{i}' for i,t in enumerate(self.ps)) or 'void'
        decl=[f'{TYPE[t]} v{i} __attribute__((unused))=0;' for i,t in enumerate(self.ty) if i>=len(self.ps) and t in TYPE]
        live=f'uint64_t live={2**len(self.ps)-1}u;'
        name='original_mix' if self.helper else 'rattle_lowered_main'
        start=["TRACE('I',(uint64_t)(int64_t)v0,(uint64_t)(int64_t)v1,0);"] if self.helper else (([] if self.fault_root else ['uint32_t gas=10000u;'])+["TRACE('S',0,0,0);"])
        prefix=HEADER+('extern int16_t original_mix(int8_t,int16_t);\n' if not self.helper else '')
        return prefix+f'KEEP {TYPE[self.result]} {name}({args}){{\n'+'\n'.join([live,*decl,*start,*body,'rv64_panic_refuse();','}'])+'\n'
def negative(rows,helper):
    cases=[]
    def alter(op,path,val):
        q=copy.deepcopy(rows);z=next(r for r in q if r.get('op')==op)
        for k in path[:-1]:z=z[k]
        z[path[-1]]=val;cases.append(q)
    q=copy.deepcopy(rows);q[-1]['complete']+=1;cases.append(q)
    q=copy.deepcopy(rows);q[0]['target_authorized']=True;cases.append(q)
    if helper or rows[0]['variables']==37:
        q=copy.deepcopy(rows);z=next(r for r in q if r.get('op')=='assign' and r['value']['op']=='cast');z['value']['to']='u32';cases.append(q)
        q=copy.deepcopy(rows);z=next(r for r in q if r.get('op')=='assign' and r['value']['op']=='mul_strict');z['value']['rhs']['const']['bits']=65536;cases.append(q)
        q=copy.deepcopy(rows);z=next(r for r in q if r.get('op')=='assign' and r['value']['op']=='sub_strict');z['value']['type']='u16';cases.append(q)
    if not helper:
        alter('direct_call',['callee'],'0');alter('direct_call',['generic_args'],['bad'])
        q=copy.deepcopy(rows);z=next(r for r in q if r.get('op')=='direct_call');z['args'][0]={'const':{'type':'i8','bits':256}};cases.append(q)
        q=copy.deepcopy(rows);z=next(r for r in q if r.get('op')=='direct_call');z['args'][1]={'const':{'type':'i16','bits':65536}};cases.append(q)
        if rows[0]['variables']==37:
            for op,path,val in [('exit',['depth'],0),('exit',['depth'],9),('loop',['op'],'block'),('end_loop',['op'],'end_block'),('cond',['test','copy'],1)]:
                alter(op,path,val)
    for q in cases:
        try:Lower(q,helper).compile()
        except (KeyError,TypeError,IndexError,ValueError):continue
        raise ValueError('negative packet accepted')
    return len(cases)
