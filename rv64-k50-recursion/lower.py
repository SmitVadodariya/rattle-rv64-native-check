"""Closed authentic K50 non-tail recursive source and finite scalar root translator.
The recursive helper requires the exact decreasing-rank packet; each native frame
also checks rank decrease, invariant bias and the 256-frame bound at runtime.
The real compiled self-call, unwind order and target fault depth are observable.
"""
import json,copy
from collections import Counter
from pathlib import Path
TYPE={'u8':'uint8_t','u16':'uint16_t','bool':'uint8_t'}
WIDTH={'u8':8,'u16':16,'bool':1}
HELPER='10120499857636372731'
ROOT='5209923313332352725'
HEADER='#include <stdint.h>\n#include "trace.h"\n#define KEEP __attribute__((noinline,noclone,noipa))\nextern __attribute__((noreturn)) void rv64_panic_refuse(void);\nextern __attribute__((noreturn)) void typed_fault(uint8_t,const char*,const char*,int64_t);\nextern void frame_assert_empty(void);\nstatic __attribute__((unused)) void require(uint8_t p){if(!p)rv64_panic_refuse();}\nstatic __attribute__((unused)) int64_t checked(int64_t x,int64_t lim,uint8_t kind,const char *site,const char *op){if(x<0||x>lim)typed_fault(kind,site,op,x);return x;}\n'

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
    def __init__(self,rows):
        self.ps=[];self.result='u8';self.variables=rows[0].get('variables');self.fault_root=self.variables==11
        need(self.variables in (11,28),'root variables')
        need(rows[0]==dict(kind='source-only',name='listall::main',item=ROOT,variables=self.variables,terms=0,result=self.result,target_authorized=False),'unexpected source-only root identity')
        self.ty=[fields(r,'local')['local'] for r in rows[1:1+self.variables]]
        allowed=set(TYPE)|{'nonnull','uword','u32','unit','raw_pointer'}
        need(len(self.ty)<=64 and all(t in allowed for t in self.ty),'unsupported scratch type')
        self.rows=rows[1+self.variables:-1];self.pos=0;self.stats=Counter();self.labels=0
        self.total=fields(rows[-1],'complete')['complete'];need(type(self.total) is int and 0<self.total<100,'packet count')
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
        return t,f'(({TYPE[t]}){v}u)'
    def expr(self,r,path):
        op=r.get('op');site='listall::main@'+'.'.join(map(str,path))
        if op=='operand':return self.val(fields(r,'op value')['value'])
        if op=='cast':
            fields(r,'op from to value');t,x=self.val(r['value']);u=r['to']
            need(t==r['from'] and (t,u) in {('u8','u16'),('u16','u8')},'unproved cast')
            return u,f'(({TYPE[u]})checked((int64_t)({x}),{2**WIDTH[u]-1},1,"{site}","cast_{t}_to_{u}"))'
        fields(r,'op type lhs rhs');t,x=self.val(r['lhs']);u,y=self.val(r['rhs'])
        need(t==u==r['type']=='u16','incompatible arithmetic/comparison')
        if op in ('lt','ne','eq'):
            symbol={'lt':'<','ne':'!=','eq':'=='}[op];return 'bool',f'(({x}) {symbol} ({y}))'
        need(op in ('add_strict','sub_strict'),'unadmitted root arithmetic')
        symbol={'add_strict':'+','sub_strict':'-'}[op]
        return t,f'((uint16_t)checked((int64_t)({x}) {symbol} (int64_t)({y}),65535,2,"{site}","{op}_{t}"))'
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
                fields(r,'op dst callee args generic_args');need(r['callee']==HELPER and r['generic_args']==[],'foreign or invalid direct call')
                args=[self.val(x) for x in r['args']];need([t for t,x in args]==['u8','u16'],'mixed call ABI')
                out.append(self.set_(r['dst'],'u16','original_sum('+','.join(x for t,x in args)+')')+'frame_assert_empty();')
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
                tr="TRACE('R',r,0,0)"
                out.append(f'{{{TYPE[t]} r={x};{tr};return r;}}')
            else:raise ValueError('unsupported typed statement '+str(k))
        need(not ending,'unterminated scope')
        return out
    def compile(self):
        body=self.seq()
        need(self.pos==len(self.rows) and sum(self.stats.values())==self.total and not self.scopes,'packet count/scope mismatch')
        if self.fault_root:need(self.total==6 and self.stats['cond']==1 and self.stats['block']==0 and self.stats['loop']==0 and self.stats['exit']==0 and self.stats['direct_call']==1 and self.stats['return']==1,'fault root geometry')
        else:need(self.total==37 and self.stats['block']==1 and self.stats['loop']==1 and self.stats['exit']==1 and self.stats['direct_call']==5 and self.stats['return']==6,'root control geometry')
        decl=[f'{TYPE[t]} v{i} __attribute__((unused))=0;' for i,t in enumerate(self.ty) if t in TYPE]
        start=([] if self.fault_root else ['uint32_t gas=10000u;'])+["frame_assert_empty();TRACE('S',0,0,0);"]
        prefix=HEADER+'extern uint16_t original_sum(uint8_t,uint16_t);\n'
        return prefix+'KEEP uint8_t rattle_lowered_main(void){\n'+'\n'.join(['uint64_t live=0;',*decl,*start,*body,'rv64_panic_refuse();','}'])+'\n'

def helper(rows):
    # Exact original self-call packet. Reject every other recursive shape.
    expect={'kind':'source-only','name':'recfold::sum','item':HELPER,'variables':13,'terms':0,'result':'u16','target_authorized':False}
    need(rows[0]==expect and len(rows)==27 and rows[1:3]==[{'formal':'u8'},{'formal':'u16'}],'original recursive header')
    locals_='u16 bool u8 u16 u16 nonnull nonnull uword u32 unit raw_pointer nonnull nonnull'.split()
    need(rows[3:16]==[{'local':t} for t in locals_],'recursive frame local types')
    cp=lambda n:{'copy':n}
    con=lambda t,n:{'const':{'type':t,'bits':n}}
    calc=lambda op,t,a,b:{'op':op,'type':t,'lhs':a,'rhs':b}
    assign=lambda d,v:{'op':'assign','dst':d,'value':v}
    need(rows[16:]==[assign(3,calc('eq','u8',cp(0),con('u8',0))),{'op':'cond','test':cp(3)},
        assign(2,{'op':'operand','value':cp(1)}),{'op':'else'},
        assign(4,calc('sub_strict','u8',cp(0),con('u8',1))),
        {'op':'direct_call','dst':5,'callee':HELPER,'args':[cp(4),cp(1)],'generic_args':[]},
        assign(6,{'op':'cast','from':'u8','to':'u16','value':cp(0)}),
        assign(2,calc('add_strict','u16',cp(5),cp(6))),{'op':'end_cond'},{'op':'return','value':cp(2)},{'complete':8}],'unproved recursion: require exact base, positive rank decrement, invariant bias, non-tail checked add')
    return HEADER+r'''static uint8_t ranks[256];
static uint16_t biases[256];
static uint16_t depth;
void frame_assert_empty(void){require(depth==0);}
void frame_fault(void){
    extern void trace_row(char,uint64_t,uint64_t,uint64_t);
    trace_row('D',depth,depth?ranks[depth-1]:0,depth?biases[depth-1]:0);
}
static void frame_enter(uint8_t n,uint16_t bias){
   require(depth<256);
   if(depth){require((uint16_t)n+1==ranks[depth-1]&&bias==biases[depth-1]);}
   ranks[depth]=n;biases[depth]=bias;++depth;TRACE('I',n,bias,depth);
}
static void frame_leave(uint8_t n,uint16_t bias,uint16_t v){
   (void)v; /* primary image does not emit observer trace */
   require(depth>0&&ranks[depth-1]==n&&biases[depth-1]==bias);
   TRACE(depth>1?'h':'H',n,bias,v);--depth;
}
KEEP uint16_t original_sum(uint8_t n,uint16_t bias) {
   frame_enter(n,bias);
   uint16_t result;
   if(n==0)result=bias;
   else {
       uint8_t next=(uint8_t)checked((int64_t)n-1,255,2,"recfold::sum@2.1","sub_strict_u8");
       uint16_t partial=original_sum(next,bias);
       uint16_t wide=(uint16_t)n;
       result=(uint16_t)checked((int64_t)partial+wide,65535,2,"recfold::sum@2.4","add_strict_u16");
   }
   frame_leave(n,bias,result);
   return result;
}
'''
def negative(rows,is_helper):
    variants=[]
    def mutate(index,path,v):
        q=copy.deepcopy(rows);d=q[index]
        for k in path[:-1]:d=d[k]
        d[path[-1]]=v;variants.append(q)
    mutate(-1,['complete'],99);mutate(0,['target_authorized'],True)
    if is_helper:
        for i,path,v in [(16,['value','rhs','const','bits'],1),(20,['value','rhs','const','bits'],0),(20,['value','rhs','const','bits'],2),(21,['args',0,'copy'],0),(21,['args',1,'copy'],4),(21,['callee'],ROOT),(21,['generic_args'],['bad']),(23,['value','op'],'sub_strict'),(25,['value','copy'],5)]:
            mutate(i,path,v)
    else:
        idx=next(i for i,r in enumerate(rows) if r.get('op')=='direct_call')
        mutate(idx,['callee'],ROOT);mutate(idx,['generic_args'],['bad'])
        mutate(idx,['args',0],{'const':{'type':'u8','bits':256}})
        mutate(idx,['args',1],{'const':{'type':'u16','bits':65536}})
        if rows[0]['variables']==28:
            for op,path,v in [('exit',['depth'],0),('exit',['depth'],2),('loop',['op'],'block'),('end_loop',['op'],'end_block'),('cond',['test','copy'],1)]:
                i=next(i for i,r in enumerate(rows) if r.get('op')==op);mutate(i,path,v)
    for q in variants:
        try:helper(q) if is_helper else Lower(q).compile()
        except (KeyError,IndexError,TypeError,ValueError):continue
        raise ValueError('malformed recursive packet accepted')
    return len(variants)
