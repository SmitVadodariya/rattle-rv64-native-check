"""Independent process controls; unsupported paths must SIGTRAP, not segfault."""
import os,resource,signal,subprocess,sys
from pathlib import Path
cases = ("short","long","null","text-overflow","suffix-overflow","bounds","wide-tail",
         "wide-start","wide-length","invalid-ascii","nonplain","depth","negative","null-frame")
def run(output,*prefix):
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    result=[]
    for case in cases:
        p=subprocess.run([*prefix,case],env={"PATH":"/usr/bin:/bin","LC_ALL":"C"},
                         stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
        if p.returncode!=-signal.SIGTRAP or p.stdout:
            raise RuntimeError(f"{case}: expected SIGTRAP and empty stdout, got {p.returncode}: {p.stderr!r}")
        result.append(case+": SIGTRAP, empty stdout\n")
    Path(output).write_text("".join(result))
if __name__=="__main__":run(*sys.argv[1:])
