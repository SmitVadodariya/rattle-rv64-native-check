"""Reuse the immutable Stage-5 capsule and authenticated width-panic typed reader."""
from pathlib import Path
import sys
r=Path(__file__).resolve().parent
# Existing checked preparation expects the reader beside the supplied tail.
# Keep one exact reader copy in private TEMP, not a second source version.
import tempfile,shutil,subprocess
with tempfile.TemporaryDirectory() as temp:
    d=Path(temp)
    reader=(r.parent/'rv64-width-panic/export-width.rt').read_text()
    old='        Rvalue::Cast(s,t,v)=>'
    assert reader.count(old)==1
    # Original compiler emits precisely TruncatingCast(U32,U64,...) for
    # widening a Rust u32. Admit that one unsigned scalar pair, fail on every other truncating cast.
    new=r'''        Rvalue::TruncatingCast(Ty::Int(IntTy::U32),Ty::Int(IntTy::U64),v)=>{
            let v=operand(v)?;
            Ok(format!("{{\"op\":\"zero_extend_u32_u64\",\"value\":{v}}}"))
        },
'''
    (d/'export-width.rt').write_text(reader.replace(old,new+old))
    shutil.copyfile(r/'producer-tail.sh',d/'producer-tail.sh')
    subprocess.run([sys.executable,str(r.parent/'rv64-width-panic/prepare.py'),sys.argv[1],sys.argv[2],str(d/'producer-tail.sh')],check=True)
for name in ('addok', 'addfail', 'subok', 'subfail', 'tag2', 'tag255'):shutil.copyfile(r/("route-"+name+".rt"),Path(sys.argv[2])/("route-"+name+".rt"))
