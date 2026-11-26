#!/usr/bin/env bash
# Generic Vivado XSim runner (Vivado-only flow).
# usage: scripts/xsim.sh <tb_top> <filelist.f> <logname> [pass_marker] [-- NAME=VALUE ...]
#   NAME=VALUE pairs become xelab -generic_top "NAME=VALUE".
# Runs from the project root; logs go to build/xsim/<logname>.{xvlog,xelab,sim}.log
# Exits non-zero if compilation fails or the sim log lacks the pass marker.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
TOP=$1; FL=$2; LOG=$3; MARK=${4:-ALL PASS}
shift 4 2>/dev/null || shift $#
[ "${1:-}" = "--" ] && shift
VIV='C:\AMDDesignTools\2026.1\Vivado\bin'
GEN=""
for a in "$@"; do GEN="$GEN -generic_top \"$a\""; done
mkdir -p build/xsim
BAT=build/xsim/$LOG.bat
rm -f build/xsim/$LOG.xvlog.log build/xsim/$LOG.xelab.log build/xsim/$LOG.sim.log
cat > $BAT <<EOF
@echo off
cd /d "$(pwd -W)"
call $VIV\\xvlog.bat -sv ${XVLOG_OPTS:-} -i src/common -i mem -f $FL --log build/xsim/$LOG.xvlog.log >nul 2>&1
if errorlevel 1 exit /b 1
call $VIV\\xelab.bat $TOP -s snap_$LOG --log build/xsim/$LOG.xelab.log $GEN >nul 2>&1
if errorlevel 1 exit /b 1
call $VIV\\xsim.bat snap_$LOG -runall --log build/xsim/$LOG.sim.log >nul 2>&1
EOF
cmd /c "$(cygpath -w $BAT)"
if [ ! -f build/xsim/$LOG.xvlog.log ] || grep -q "^ERROR" build/xsim/$LOG.xvlog.log; then
  grep "^ERROR" build/xsim/$LOG.xvlog.log 2>/dev/null | head; echo "[$LOG] XVLOG FAILED"; exit 1; fi
if [ ! -f build/xsim/$LOG.xelab.log ] || grep -q "^ERROR" build/xsim/$LOG.xelab.log || ! grep -q "Built simulation snapshot" build/xsim/$LOG.xelab.log; then
  grep "^ERROR" build/xsim/$LOG.xelab.log 2>/dev/null | head; echo "[$LOG] XELAB FAILED"; exit 1; fi
grep -v "^INFO\|^#\|^Time resolution\|^run -all\|^source\|^exit\|^\$finish\|^run: Time" build/xsim/$LOG.sim.log | tail -40
if grep -q "$MARK" build/xsim/$LOG.sim.log; then echo "[$LOG] PASS"; exit 0; else echo "[$LOG] FAIL"; exit 1; fi
