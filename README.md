# Rattle native RV64 verification

This independent test repository gives the [RISE RISC-V runner app](https://github.com/apps/rise-risc-v-runners-personal) no reason to access the original Rattle repository. Do not add credentials, private artifacts, or unrelated workflows here. The workflow requests no repository-token permissions and runs only through manual dispatch on this repo's main branch.

## What is tested

The artifact being reproduced is the **scalar040 two-leaf arithmetic harness**, not the complete 040 program or compiler. The exact original public [emulated RV64 build](https://github.com/SmitVadodariya/rattle/actions/runs/50607236222) used QEMU on x86-64 and produced Actions artifact 17357509430. The public source commit is `724eb3c341a5543b5c328a8f082f7e86fd40b0e3`.

| Evidence | Expected result |
| --- | --- |
| Original RV64 ELF | 556,408 bytes; SHA-256 `89580e5f29533fe0407b0d947919012d375210a30b9ae806a628d14adede3c12` |
| Reference output (checked independently and against native x86-64) | 65,585 lines; SHA-256 `9c0502312a633b6ea83298b8ae6c758a53929b46e190875bc587f10abbdae1da` |
| Physical execution | Linux riscv64 with expected T-Head silicon identity, no QEMU wrapper, exit 0, zero mismatches and no stderr |
| Overflow control | The original smoke test prints `2` |

## Run and interpret

In [Actions](https://github.com/SmitVadodariya/rattle-rv64-native-check/actions/workflows/rattle-native-evidence.yml), select **Run workflow**. Leave **native** unchecked to check only that the first job reproduces the original binary bit-for-bit. Check **native** to run that exact binary directly on the RISE physical RV64 runner after the binary gate succeeds. The workflow will not substitute a different binary on a hash mismatch, and the native job will not pass if hardware identity cannot be checked. It transfers generated public-fixture evidence within the GitHub run, not credentials or private data.

Only a successful native job and its matching logs and receipts count as hardware evidence. A pass validates this witness on that hardware. It does not establish complete non-x86 Rattle support or discharge the formal compiler proof obligation.
