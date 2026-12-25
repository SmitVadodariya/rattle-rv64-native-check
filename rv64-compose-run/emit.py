"""Fail-closed lowering of all three original composition functions without leaf harness."""
import json,copy,re
from materialize import KS,need
META={
'difference':('4998358363369238338','u64',2,'nonnull u64 bool opaque_term nonnull nonnull uword u32 unit raw_pointer nonnull nonnull',['named']),
'compose':('5244417818835369247','u64',3,'u64 u64 nonnull nonnull uword u32 unit raw_pointer nonnull nonnull',[]),
'main':('13032410504882176524','u8',0,'u8 unit u8 bool u64 nonnull nonnull uword u32 unit raw_pointer nonnull nonnull',[])}
def rows(raw):
    need(raw.endswith(b'\n') and len(raw)<16384,'incomplete packet')
    def hook(items):
        d={}
        for k,v in items:need(k not in d,'duplicate key');d[k]=v
        return d
    return [json.loads(l,object_pairs_hook=hook,parse_constant=lambda _:need(False,'non-finite JSON')) for l in raw.splitlines()]
def op_(r,i):return r.get('op')==i
def constant(r,t):
    c=r.get('const',{});need(set(r)=={'const'} and set(c)=={'type','bits'} and c['type']==t,'wrong constant type')
    n=c['bits'];need(type(n) is str and re.fullmatch(r'0|[1-9][0-9]{0,19}',n),'constant encoding')
    n=int(n);need(0<=n<2**int(t[1:]),'constant width');return n
def take(f,packet):
    i,t,n,ls,terms=META[f];ls=ls.split()
    h,*r=packet
    expect={'wire':'rattle.typed-mir','version':5,'target':'rv64-linux-lp64d','pointer_bits':64,'byte_order':'little','kind':'function','name':'composition::'+f,'item_id':i,'result':t,'locals':len(ls),'parameters':n,'inert_terms':terms}
    need(h==expect,'wrong typed identity/header')
    need(r[:n]==[{'parameter':'u64','mode':'copy_scalar'}]*n and r[n:n+len(ls)]==[{'local':x} for x in ls],'wrong signature')
    return r[n+len(ls):]
def cp(n):return {'copy':n}
def con(t,n):return {'const':{'type':t,'bits':str(n)}}
def call(dst,callee,*args):return dict(op='direct_call',dst=dst,callee=callee,args=list(args),generic_args=[])
def assign(dst,value):return dict(op='assign',dst=dst,value=value)
def calc(op,l,r):return dict(op=op,type='u64',lhs=l,rhs=r)
def single(op):return {'op':op}
def ret(i):return dict(op='return',value=cp(i))
PREFIX='#include <stdint.h>\n#include "trace.h"\n#define KEEP __attribute__((noinline,noclone,noipa))\n'
def lower(p,w,src):
    f,c,m=[take(k,p[k]) for k in ('difference','compose','main')]
    # Difference: this precise guard must dominate the strict subtraction on the same u64 operands.
    need(len(f)==10,'difference body length')
    loc=constant(f[3]['args'][2],'u64')
    want=[assign(2,dict(op='static_pointer',item_id='2780334591737298930')),
          assign(4,calc('lt',cp(0),cp(1))),dict(op='cond',test=cp(4)),
          call(5,'4175302284485605729',con('u8',1),cp(2),con('u64',loc)),
          single('unreachable'),single('else'),single('end_cond'),
          assign(3,calc('sub_strict',cp(0),cp(1))),ret(3),{'complete':7}]
    need(f==want,'unsigned checked difference does not match audited typed control/dataflow')
    line,col=divmod(loc,2**32);need(line<len(src.splitlines()) and col<len(src.splitlines()[line]) and src.splitlines()[line][col:].strip()==b'a - b','wrong original callsite')
    need(len(w)==32 and all(type(x) is int and 0<=x<2**64 for x in w),'File words')
    diff=PREFIX+'extern __attribute__((noreturn)) void rattle_failed_operator_at(uint8_t,const uint64_t*,uint64_t);\nstatic const uint64_t file[32]={'+','.join(f'UINT64_C({x})' for x in w)+'};\nKEEP uint64_t original_difference(uint64_t a,uint64_t b){TRACE(\'D\',a,b,0);if(a<b)rattle_failed_operator_at(1,file,UINT64_C('+str(loc)+'));return a-b;}\n'
    # Compose: independently enforce two actual calls and dataflow from first return into second call, not a new arithmetic formula.
    i=META['difference'][0]
    need(c==[call(4,i,cp(0),cp(1)),call(3,i,cp(4),cp(2)),ret(3),{'complete':3}],'not the genuine nested user call closure')
    compose=PREFIX+'extern uint64_t original_difference(uint64_t,uint64_t);\nKEEP uint64_t original_compose(uint64_t a,uint64_t b,uint64_t c){TRACE(\'C\',a,b,c);uint64_t intermediate=original_difference(a,b);return original_difference(intermediate,c);}\n'
    # Root: exact original start/call/conditional result/leave wrappers; derive constants from MIR.
    need(len(m)==13 and len(m[2]['args'])==3,'root body/arity')
    args=[constant(v,'u64') for v in m[2]['args']]
    compare=constant(m[3]['value']['rhs'],'u64')
    yes=constant(m[5]['value']['value'],'u8');no=constant(m[7]['value']['value'],'u8')
    need(m==[call(1,'18098866507862808553',con('unit',0)),single('block'),
             call(4,META['compose'][0],*(con('u64',v) for v in args)),assign(3,calc('eq',cp(4),con('u64',compare))),
             dict(op='cond',test=cp(3)),assign(2,dict(op='operand',value=con('u8',yes))),
             single('else'),assign(2,dict(op='operand',value=con('u8',no))),single('end_cond'),single('end_block'),
             call(0,'7110896757933255108',cp(2)),ret(0),{'complete':9}],'unapproved source root/ABI closure')
    header='extern uint64_t original_compose(uint64_t,uint64_t,uint64_t);\nextern void rv64_stream_start(void);\nextern uint32_t rv64_stream_leave(uint32_t);\nextern uint64_t rv64_stream_state(void);\nextern __attribute__((noreturn)) void rv64_panic_refuse(void);\n'
    root=PREFIX+header+'KEEP uint8_t rattle_lowered_main(void){rv64_stream_start();if(rv64_stream_state()!=(1ULL<<48))rv64_panic_refuse();TRACE(\'S\',0,0,0);uint64_t v=original_compose('+','.join(f'UINT64_C({v})' for v in args)+');uint8_t code=(v==UINT64_C('+str(compare)+'))?'+str(yes)+':'+str(no)+';uint8_t result=(uint8_t)rv64_stream_leave(code);if(rv64_stream_state()!=0)rv64_panic_refuse();TRACE(\'L\',result,0,0);return result;}\n'
    # Bind literal operands to the original source text as an additional gate.
    text=src.decode()
    s=re.search(r'if compose\((\w+), (\w+), (\w+)\) == (\d+) \{ (\d+) \} else \{ (\d+) \}',text)
    need(s is not None and tuple(int(x,0) for x in s.groups())==tuple(args+[compare,yes,no]),'source/root literal mismatch')
    return {'difference':diff,'compose':compose,'main':root}
def negative(p,w,s):
    # Each malformed packet is a mutation of the actual compiler receipt and must be refused.
    mutations=[]
    def alter(f,i,path,val):
        q=copy.deepcopy(p);r=q[f][i]
        for key in path[:-1]:r=r[key]
        r[path[-1]]=val;mutations.append(q)
    n=1+2+12; m=1+3+10; r=1+13
    alter('difference',n+1,['value','op'],'gt')
    alter('difference',n+3,['args',0,'const','bits'],'0')
    alter('difference',n+7,['value','rhs','copy'],0)
    alter('compose',m,['callee'],'0')
    alter('compose',m+1,['args',0,'copy'],0)
    alter('compose',m+1,['args',1,'copy'],1)
    alter('compose',m+1,['generic_args'],['bad'])
    alter('main',r+2,['args',2,'const','bits'],'18446744073709551616')
    alter('main',r+10,['callee'],'0')
    alter('main',r+11,['value','copy'],2)
    alter('main',r+12,['complete'],8)
    for q in mutations:
        try:lower(q,w,s)
        except (ValueError,KeyError,TypeError,IndexError):continue
        raise AssertionError('malformed packet accepted')
    return len(mutations)
