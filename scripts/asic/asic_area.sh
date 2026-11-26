#!/usr/bin/env bash
# asic_area.sh -- quick Yosys area/cell estimate of one top on SCL180 fs120 (ss corner).
# RAMs with >= 64 words are kept as $mem_v2 cells (macros, not counted; listed in mems.txt);
# smaller ones are mapped to flops. Usage: bash scripts/asic/asic_area.sh <top> [tag]
# Output: build/asic/<tag>/{stat.txt,mems.txt,yosys.log}
set -uo pipefail
cd "$(dirname "$0")/../.."
TOP=$1; TAG=${2:-$1}
OUT=build/asic/$TAG; mkdir -p $OUT
export PATH=/c/msys64/ucrt64/bin:$PATH TMP=$(pwd -W)/build TEMP=$(pwd -W)/build
# SCL180 PDK is NOT part of this repository: point SCL_LIB at your tsl18fs120_scl_ss.lib
LIB=${SCL_LIB:-D:/eda/scl180/scl180/scl180/stdcell/fs120/6M1L/liberty/lib_flow_ss/tsl18fs120_scl_ss.lib}
FILES=$( (cat sim/filelists/sign_kat.f sim/filelists/keygen_kat.f sim/filelists/verify_kat.f | grep -v '^sim/' | sort -u; echo src/falcon512_top.v) | tr '\n' ' ')
yosys -p "read_verilog -sv -DSYNTHESIS -Isrc/common $FILES; hierarchy -top $TOP; proc; flatten; opt -full;
  memory_dff; memory_collect; tee -o $OUT/mems.txt select -list t:\$mem_v2;
  setattr -set ram_big 1 t:\$mem_v2 r:SIZE>=64 %i r:WR_PORTS>0 %i; memory_map -attr !ram_big; opt; wreduce; peepopt; opt_clean; alumacc; share; opt; fsm; opt -fast;
  techmap; opt -fast; dfflibmap -liberty $LIB; abc -liberty $LIB -D 10000; opt_clean;
  tee -o $OUT/stat.txt stat -liberty $LIB" > $OUT/yosys.log 2>&1
grep -E "Chip area|Number of cells" $OUT/stat.txt | tail -2
