#!/usr/bin/env bash
# Build the reference-model tools (golden-vector generators) against the
# unmodified NIST Round-3 Falcon reference implementation.
# Reference sources: D:/eda/falcon_ref/falcon-round3 (falcon-sign.info/falcon-round3.zip)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd -W)"
REF=${FALCON_REF:-D:/eda/falcon_ref/falcon-round3}
IMPL="$REF/Reference_Implementation/falcon512/falcon512int"
OUT=${FALCON_REF_BUILD:-D:/eda/falcon_ref/build}
export PATH=/c/msys64/ucrt64/bin:$PATH
mkdir -p "$OUT"
SRCS="$IMPL/codec.c $IMPL/common.c $IMPL/fft.c $IMPL/fpr.c $IMPL/keygen.c $IMPL/rng.c $IMPL/shake.c $IMPL/sign.c $IMPL/vrfy.c"
CF="-std=gnu99 -O2 -I$IMPL -I$REF/KAT/generator -I$HERE"
for t in kat_dump fpr_vectors "$@"; do
  extra=""
  case $t in kat_dump) extra="$IMPL/nist.c $REF/KAT/generator/katrng.c";; sign_model|keygen_model|keygen_prog) extra="$REF/KAT/generator/katrng.c";; esac
  srcs="$SRCS"
  case $t in keygen_model|keygen_prog|bezout_vectors) srcs=$(echo $SRCS | sed "s|$IMPL/keygen.c||");; esac
  gcc $CF $srcs $extra "$HERE/$t.c" -o "$OUT/$t.exe" -lm
  echo "built $OUT/$t.exe"
done
