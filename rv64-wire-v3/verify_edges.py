#!/usr/bin/env python3
"""Compare accepted compiler call edges against ELF and independently compiled objects."""
import json
import re
import subprocess
import sys
from pathlib import Path

def cmd(*cmd):return subprocess.check_output(cmd,text=True)
def need(v,m):
    if not v:raise RuntimeError(m)

def main(stage):
    p=Path(stage)
    graph=json.loads((p/'admission.json').read_text())['closures']
    evidence={}
    for case,c in graph.items():
        path=p/(case+'.elf')
        d=cmd('riscv64-linux-gnu-objdump','-d',str(path))
        (p/f'{case}.disasm').write_text(d)
        segments={n:body for n,body in re.findall(r'(?m)^[0-9a-f]+ <([^>]+)>:\n([\s\S]*?)(?=^[0-9a-f]+ <|\Z)',d)}
        need('ecall' in segments['_start'],'missing Linux RV64 exit')
        actual={}
        for f in c['functions']:
            caller=f['item_id']
            expected=[x['callee'] for x in f['calls']]
            obj=p/f'{case}-{caller}.o'
            out=cmd('riscv64-linux-gnu-objdump','-r',str(obj))
            (p/f'{case}-{caller}.relocations').write_text(out)
            oo=re.findall(r'R_RISCV_CALL(?:_PLT)?\s+rattle_fn_([0-9]+)\b',out)
            it=re.findall(r'\b(?:jal|call)\b[^\n]*<rattle_fn_([0-9]+)>',segments[f'rattle_fn_{caller}'])
            wrapper=[caller] if caller==c['root'] else []
            need(oo==expected+wrapper and it==expected,(case,f['symbol'],oo,it,expected))
            actual[caller]={'object_call_edges':oo[:len(expected)],'linked_call_edges':it}
        need(re.findall(r'\b(?:jal|call)\b[^\n]*<rattle_fn_([0-9]+)>',segments['rattle_lowered_main'])==[c['root']],'bad ELF->compiler root edge')
        if case.startswith('frugal'):
            arg=84 if case.endswith('original') else 80
            root=segments[f'rattle_fn_{c["root"]}']
            need(re.search(r'\bli\s+a0,'+str(arg)+r'\b',root),'source argument not emitted into psABI a0')
        evidence[case]=actual
    probe=cmd('riscv64-linux-gnu-objdump','-d',str(p/'abi-probe.elf'))
    (p/'abi-probe.disasm').write_text(probe)
    need(re.search(r'\bjal\b.*<test_unsigned_a0>',probe) and
         re.search(r'\bjal\b.*<test_authentic_half>',probe) and
         re.search(r'\bjal\b.*<rattle_fn_2995422880066207725>',probe),'independent ABI probe was not linked')
    (p/'linked-edges.json').write_text(json.dumps(evidence,indent=2,sort_keys=True)+'\n')
    print((p/'linked-edges.json').read_text(),end='')
if __name__=='__main__':main(*sys.argv[1:])
