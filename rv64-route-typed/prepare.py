"""Reuse the immutable Stage-5 capsule and authenticated width-panic typed reader."""
from pathlib import Path
import sys
r=Path(__file__).resolve().parent
# Existing checked preparation expects the reader beside the supplied tail.
# Keep one exact reader copy in private TEMP, not a second source version.
import tempfile,shutil,subprocess
with tempfile.TemporaryDirectory() as temp:
    d=Path(temp)
    shutil.copyfile(r.parent/'rv64-width-panic/export-width.rt', d/'export-width.rt')
    shutil.copyfile(r/'producer-tail.sh',d/'producer-tail.sh')
    subprocess.run([sys.executable,str(r.parent/'rv64-width-panic/prepare.py'),sys.argv[1],sys.argv[2],str(d/'producer-tail.sh')],check=True)
for name in ('addok', 'addfail', 'subok', 'subfail', 'tag2', 'tag255'):shutil.copyfile(r/("route-"+name+".rt"),Path(sys.argv[2])/("route-"+name+".rt"))
