#!/usr/bin/env bash
# run_synth.sh -- OOC synthesis of verify / sign / keygen on the CW305 part (Vivado).
#   bash scripts/synth/run_synth.sh [verify|sign|keygen|all] [period_ns] [synth|impl]
# Runs one Vivado at a time (host RAM). Summary -> build/vivado/synth_summary.txt
cd "$(dirname "$0")/../.."
WHAT=${1:-all}; P=${2:-10.0}; MODE=${3:-synth}   # MODE=impl adds OOC place+route
VIV="C:\\AMDDesignTools\\2026.1\\Vivado\\bin\\vivado.bat"
mkdir -p build/vivado
one() {   # tag top filelist
  local tag=$1 top=$2 fl=$3
  cat > build/vivado/$tag.bat <<EOF
@echo off
cd /d "$(pwd -W)"
call $VIV -mode batch -nojournal -log build/vivado/$tag.log -source scripts/synth/synth_ooc.tcl -tclargs $top $fl $P xc7a100tftg256-2 $tag $MODE >nul 2>&1
EOF
  cmd /c "$(cygpath -w build/vivado/$tag.bat)"
  grep -hE "SYNTH_SUMMARY|IMPL_SUMMARY" build/vivado/$tag.log || { echo "$tag: SYNTH FAILED"; grep -m5 "^ERROR" build/vivado/$tag.log; }
}
for t in verify sign keygen; do
  [ "$WHAT" = all ] || [ "$WHAT" = $t ] || continue
  case $t in
    verify) one syn_verify falcon_verify_nist_top sim/filelists/verify_kat.f ;;
    sign)   one syn_sign   falcon_sign_nist       sim/filelists/sign_kat.f ;;
    keygen) one syn_keygen falcon_keygen_nist     sim/filelists/keygen_kat.f ;;
  esac
done | tee -a build/vivado/synth_summary.txt
