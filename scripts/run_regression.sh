#!/usr/bin/env bash
# run_regression.sh -- full Falcon-512 XSim regression (Vivado only).
#   bash scripts/run_regression.sh            quick: unit tests + KAT entry 0 of sign/keygen + all 100 verify
#   bash scripts/run_regression.sh full       all 100 KAT entries for sign and keygen as well (hours)
# Summary -> build/xsim/regression_summary.txt
cd "$(dirname "$0")/.."
MODE=${1:-quick}
if [ "$MODE" = full ]; then KL=99; else KL=0; fi
S=build/xsim/regression_summary.txt
mkdir -p build/xsim; : > $S.tmp
run() {   # name tb filelist [generics...]
  local name=$1 tb=$2 fl=$3; shift 3
  bash scripts/xsim.sh $tb $fl $name "ALL PASS" ${1:+--} "$@" > /dev/null 2>&1
  local r=$(grep -hE "_RESULT" build/xsim/$name.sim.log 2>/dev/null | tail -1)
  if grep -q "ALL PASS" build/xsim/$name.sim.log 2>/dev/null; then echo "PASS  $name  $r"; else echo "FAIL  $name  $r"; fi | tee -a $S.tmp
}
python scripts/gen_decomp_cases.py > /dev/null
run reg_verify_kat   tb_verify_kat_all   sim/filelists/verify_kat.f      FIRST=0 LAST=99
run reg_decomp       tb_sig_decompress   sim/filelists/decomp.f
run reg_fpr_alu      tb_fpr_alu          sim/filelists/fpr_alu.f
run reg_prng         tb_prng_chacha      sim/filelists/prng.f
run reg_samplerz     tb_samplerz         sim/filelists/samplerz.f
run reg_fpoly_trace  tb_fpoly_trace      sim/filelists/fpoly_trace.f
run reg_kg_trace     tb_kg_solver_trace  sim/filelists/kg_solver_trace.f
run reg_sign_kat     tb_sign_kat         sim/filelists/sign_kat.f        FIRST=0 LAST=$KL
run reg_keygen_kat   tb_keygen_kat       sim/filelists/keygen_kat.f      FIRST=0 LAST=$KL
mv $S.tmp $S
echo "fails: $(grep -c ^FAIL $S)"
