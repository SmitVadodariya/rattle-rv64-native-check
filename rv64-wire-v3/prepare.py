#!/usr/bin/env python3
"""Build on the public pinned Stage5 capsule, without x86 fixture execution."""
import hashlib,sys
from pathlib import Path
root,out,tail=map(Path,sys.argv[1:])
out.mkdir(exist_ok=True)
static="9956ed0e130650c6f55972c27ff627444f58354b"
p=(root/"universal/tools/stage-five-iterator.sh").read_bytes()
assert hashlib.sha256(p).hexdigest()=="806de28af82e635cdd5fbea56b5dd8b27b5f75e28f5a4d7d325e115c10757ad6"
script=p.decode()
pre=script.split("phase=sealed-core-input\n")[0]
assert len(pre)<len(script) and "phase=reader-link" in pre
def once(s,old,new):
    assert s.count(old)==1,old
    return s.replace(old,new)
pre=once(pre,'$(git rev-parse HEAD) == "$GITHUB_SHA"',f'$(git rev-parse HEAD) == "{static}"')
pre=once(pre,"receipt=$RUNNER_TEMP/stage5-040-iterator","receipt=$RUNNER_TEMP/rv64-typed-v3-producer")
pre=once(pre,'"$repo/universal/tools/stage-five-iterator-reader.rt"','"$RV64_P3/export-call-closure.rt"')
begin=pre.index("exact_file(r/'native040.zip'")
end=pre.index("with zipfile.ZipFile(r/'stage5-accepted.zip')",begin)
pre=pre[:begin]+pre[end:]
pre=once(pre,"Verified exact 040 native witness, image and twenty Stage 5 object transports.",
              "Verified accepted Stage 5 image and twenty exact object transports.")
# Source artifact manifests name their origin, not this consuming workflow.
# Limit those expected provenance values to the two restore invocations; the
# runner job identity and access token remain scoped to this isolated repo.
pre=once(pre,"STAGE5_BODY_RUN=50602251255", "GITHUB_REPOSITORY=SmitVadodariya/rattle STAGE5_BODY_RUN=50602251255")
pre=once(pre,"GITHUB_RUN_ID=50602554108 GITHUB_SHA=27e7a629afb59a87d4d81f37aef1a29c591b58d6",
             "GITHUB_REPOSITORY=SmitVadodariya/rattle GITHUB_RUN_ID=50602554108 GITHUB_SHA=27e7a629afb59a87d4d81f37aef1a29c591b58d6")
(out/"export-call-closure.rt").write_bytes((tail.parent/"export-call-closure.rt").read_bytes())
(out/"compile.sh").write_text(pre+tail.read_text())
