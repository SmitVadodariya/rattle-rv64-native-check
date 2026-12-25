"""Closed authentic mixed-width four-function nested branch lowering."""
import copy,json,re
from materialize import need
SCRATCH='nonnull nonnull uword u32 unit raw_pointer nonnull nonnull'
META={
 'checked_add':('11327420020420891207','u64',['u64','u32'],'nonnull u64 u64 u64 bool opaque_term '+SCRATCH,['named','type','type']),
 'checked_sub':('15591383748586777580','u64',['u64','u32'],'nonnull u64 u64 bool opaque_term '+SCRATCH,['named','type','type']),
 'route':('3010621038650086727','u64',['u64','u32','u8'],'u64 bool bool '+SCRATCH,['type','type']),
 'main':('16586577053058956529','u8',[],'u8 unit u8 bool u64 '+SCRATCH,[])}
def rows(raw):
    need(raw.endswith(b'\n') and len(raw)<16384,'incomplete packet')
    def hook(items):
        d={}
        for k,v in items:need(k not in d,'duplicate key');d[k]=v
        return d
    return [json.loads(l,object_pairs_hook=hook,parse_constant=lambda _:need(False,'non-finite JSON')) for l in raw.splitlines()]
def constant(r,t):
    c=r.get('const',{});need(set(r)=={'const'} and set(c)=={'type','bits'} and c['type']==t,'wrong constant type')
    n=c['bits'];need(type(n) is str and re.fullmatch(r'0|[1-9][0-9]{0,19}',n),'constant encoding')
    n=int(n);need(0<=n<2**int(t[1:]),'constant width');return n
def take(f,packet):
    i,t,ps,ls,terms=META[f];ls=ls.split();n=len(ps);h,*r=packet
    need(h=={'wire':'rattle.typed-mir','version':5,'target':'rv64-linux-lp64d','pointer_bits':64,'byte_order':'little','kind':'function','name':'route_fixture::'+f,'item_id':i,'result':t,'locals':len(ls),'parameters':n,'inert_terms':terms},'wrong typed identity/header')
    need(r[:n]==[{'parameter':x,'mode':'copy_scalar'} for x in ps] and r[n:n+len(ls)]==[{'local':x} for x in ls],'wrong signature')
    return r[n+len(ls):]
def cp(n):return {'copy':n}
def con(t,n):return {'const':{'type':t,'bits':str(n)}}
def call(dst,callee,*args):return dict(op='direct_call',dst=dst,callee=callee,args=list(args),generic_args=[])
def assign(dst,value):return dict(op='assign',dst=dst,value=value)
def calc(op,l,r,t='u64'):return dict(op=op,type=t,lhs=l,rhs=r)
def one(op):return {'op':op}
def unary(op,i):return {'op':op,'value':cp(i)}
def ret(i):return dict(op='return',value=cp(i))
PREFIX='#include <stdint.h>\n#include "trace.h"\n#define KEEP __attribute__((noinline,noclone,noipa))\n'
def lower(p,w,src):
    a,b,r,m=[take(k,p[k]) for k in META]
    need(len(w)==32 and all(type(x) is int and 0<=x<2**64 for x in w),'File words')
    start=[assign(2,dict(op='static_pointer',item_id='2958200485610179365')),assign(4,unary('zero_extend_u32_u64',1))]
    end=[one('unreachable'),one('else'),one('end_cond')]
    need(len(a)==12 and len(b)==11,'arithmetic body sizes')
    ap=constant(a[5]['args'][2],'u64');bp=constant(b[4]['args'][2],'u64')
    need(a==start+[assign(5,unary('bit_not_u64',4)),assign(6,calc('gt',cp(0),cp(5))),dict(op='cond',test=cp(6)),call(7,'4175302284485605729',con('u8',0),cp(2),con('u64',ap))]+end+[assign(3,calc('add_strict',cp(0),cp(4))),ret(3),{'complete':9}],'checked add guard/source ABI')
    need(b==start+[assign(5,calc('lt',cp(0),cp(4))),dict(op='cond',test=cp(5)),call(6,'4175302284485605729',con('u8',1),cp(2),con('u64',bp))]+end+[assign(3,calc('sub_strict',cp(0),cp(4))),ret(3),{'complete':8}],'checked sub guard/source ABI')
    code={}
    header='extern __attribute__((noreturn)) void rattle_failed_operator_at(uint8_t,const uint64_t*,uint64_t);\nstatic const uint64_t file[32]={'+','.join(f'UINT64_C({x})' for x in w)+'};\n'
    for f,sym,cond,pos,kind,reason in [('checked_add','+','a>~wide',ap,'A',0),('checked_sub','-','a<wide',bp,'B',1)]:
        line,col=divmod(pos,2**32)
        need(line<len(src.splitlines()) and col<len(src.splitlines()[line]) and src.splitlines()[line][col:].strip()==('a '+sym+' (b as u64)').encode(),'panic site not original source')
        code[f]=PREFIX+header+'KEEP uint64_t original_'+f+'(uint64_t a,uint32_t b){TRACE(\''+kind+'\',a,b,0);uint64_t wide=(uint64_t)b;if('+cond+')rattle_failed_operator_at('+str(reason)+',file,UINT64_C('+str(pos)+'));return a'+sym+'wide;}\n'
    need(r==[assign(4,calc('eq',cp(2),con('u8',0),'u8')),dict(op='cond',test=cp(4)),call(3,META['checked_add'][0],cp(0),cp(1)),one('else'),assign(5,calc('eq',cp(2),con('u8',1),'u8')),dict(op='cond',test=cp(5)),call(3,META['checked_sub'][0],cp(0),cp(1)),one('else'),assign(3,unary('zero_extend_u32_u64',1)),one('end_cond'),one('end_cond'),ret(3),{'complete':8}],'mixed-width nested branch control/dataflow')
    code['route']=PREFIX+'extern uint64_t original_checked_add(uint64_t,uint32_t);\nextern uint64_t original_checked_sub(uint64_t,uint32_t);\nKEEP uint64_t original_route(uint64_t a,uint32_t b,uint8_t tag){TRACE(\'R\',a,b,tag);uint64_t v;if(tag==0){v=original_checked_add(a,b);}else{if(tag==1){v=original_checked_sub(a,b);}else{v=(uint64_t)b;}}return v;}\n'
    need(len(m)==13 and len(m[2]['args'])==3,'root body/arity')
    tags=('u64','u32','u8');args=[constant(v,t) for v,t in zip(m[2]['args'],tags,strict=True)]
    compare=constant(m[3]['value']['rhs'],'u64');yes=constant(m[5]['value']['value'],'u8');no=constant(m[7]['value']['value'],'u8')
    need(m==[call(1,'18098866507862808553',con('unit',0)),one('block'),
             call(4,META['route'][0],*(con(t,v) for t,v in zip(tags,args,strict=True))),assign(3,calc('eq',cp(4),con('u64',compare))),
             dict(op='cond',test=cp(3)),assign(2,dict(op='operand',value=con('u8',yes))),one('else'),assign(2,dict(op='operand',value=con('u8',no))),one('end_cond'),one('end_block'),call(0,'7110896757933255108',cp(2)),ret(0),{'complete':9}],'root ABI closure')
    header='extern uint64_t original_route(uint64_t,uint32_t,uint8_t);\nextern void rv64_stream_start(void);\nextern uint32_t rv64_stream_leave(uint32_t);\nextern uint64_t rv64_stream_state(void);\nextern __attribute__((noreturn)) void rv64_panic_refuse(void);\n'
    argtext=','.join(f'UINT{t[1:]}_C({v})' for t,v in zip(tags,args,strict=True))
    code['main']=PREFIX+header+'KEEP uint8_t rattle_lowered_main(void){rv64_stream_start();if(rv64_stream_state()!=(1ULL<<48))rv64_panic_refuse();TRACE(\'S\',0,0,0);uint64_t v=original_route('+argtext+');uint8_t code=(v==UINT64_C('+str(compare)+'))?'+str(yes)+':'+str(no)+';uint8_t result=(uint8_t)rv64_stream_leave(code);if(rv64_stream_state()!=0)rv64_panic_refuse();TRACE(\'L\',result,0,0);return result;}\n'
    g=re.search(r'if route\((\w+), (\w+), (\w+)\) == (\w+) \{ (\d+) \} else \{ (\d+) \}',src.decode())
    need(g is not None and tuple(int(x,0) for x in g.groups())==tuple(args+[compare,yes,no]),'original source literal mismatch')
    return code
def negative(p,w,s):
    cases=[]
    def mutate(f,j,path,v):
        n=1+len(META[f][2])+len(META[f][3].split());q=copy.deepcopy(p);r=q[f][n+j]
        for k in path[:-1]:r=r[k]
        r[path[-1]]=v;cases.append(q)
    mutate('checked_add',1,['value','op'],'wrong_cast')
    mutate('checked_add',2,['value','value','copy'],0)
    mutate('checked_add',3,['value','op'],'lt')
    mutate('checked_add',5,['args',0,'const','bits'],'1')
    mutate('checked_sub',1,['value','value','copy'],0)
    mutate('checked_sub',2,['value','op'],'gt')
    mutate('checked_sub',4,['args',0,'const','bits'],'0')
    mutate('route',0,['value','type'],'u32')
    mutate('route',2,['callee'],META['checked_sub'][0])
    mutate('route',4,['value','rhs','const','bits'],'2')
    mutate('route',6,['args',0,'copy'],1)
    mutate('route',8,['value','op'],'bad_cast')
    mutate('main',2,['args',1,'const','bits'],'4294967296')
    mutate('main',2,['args',2,'const','bits'],'256')
    mutate('main',10,['callee'],'0')
    mutate('main',12,['complete'],8)
    for q in cases:
        try:lower(q,w,s)
        except (ValueError,KeyError,TypeError,IndexError):continue
        raise ValueError('accepted malformed typed branch packet')
    return len(cases)
