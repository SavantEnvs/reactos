#!/usr/bin/env bash
# mayhem/build.sh — ReactOS host tools + host libraries (cmlib, inflib) for fuzzing.
#
# ReactOS itself only builds as PE with the RosBE cross toolchain; a plain (non-cross)
# top-level CMake configure builds the *host tools* natively (cabman, mkhive, xml2sdb,
# fatten, spec2def, widl, txt2nls, obj2bin, pefixup, kbdtool) and the host variants of the
# registry-hive (cmlibhost) and INF (inflibhost) libraries. That is what we fuzz, plus
# FreeLoader's freeldr.ini parser compiled for the host against a small shim.
#
#   mayhem/build/       sanitized (+SanCov) host build: tools are file-input targets,
#                       libs are linked into the libFuzzer harnesses
#   mayhem/build-test/  same tools with the project's normal flags (oracle for test.sh)
#   mayhem/bin/         every fuzz target and each harness's -standalone reproducer
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export CC CXX

cd "$SRC"
M="$SRC/mayhem"
BIN="$M/bin"
mkdir -p "$BIN"

TOOLS="cabman mkhive xml2sdb fatten spec2def widl txt2nls obj2bin pefixup kbdtool"

# 1) Sanitized + coverage-instrumented host build (CMake takes $CC/$CXX).
#    -fsanitize=fuzzer-no-link is unconditional so the tools/libs carry SanCov even
#    when SANITIZER_FLAGS is explicitly empty. DEBUG_FLAGS is listed last so -gdwarf-3 wins.
# UBSan 'null' and 'alignment' are relaxed (everything else, and ASan, stay halting):
#   null      - Wine-style LIST_FOR_EACH_ENTRY / CONTAINING_RECORD compute &NULL->member on every
#               input (wpp.c:553, mkhive registry.c:462); a real NULL dereference still SEGVs.
#   alignment - the hive/SDB writers access packed on-disk structures (sdbwrite.c:351).
UBSAN_RELAX="-fno-sanitize=null,alignment"
[ -n "$SANITIZER_FLAGS" ] || UBSAN_RELAX=""
FFLAGS="$SANITIZER_FLAGS $UBSAN_RELAX -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
cmake -S "$SRC" -B "$M/build" -G Ninja -DARCH=amd64 -DCMAKE_BUILD_TYPE=Debug \
      -DCMAKE_C_FLAGS="$FFLAGS" -DCMAKE_CXX_FLAGS="$FFLAGS" \
      -DCMAKE_C_FLAGS_DEBUG="$DEBUG_FLAGS" -DCMAKE_CXX_FLAGS_DEBUG="$DEBUG_FLAGS" \
      -DCMAKE_EXE_LINKER_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS"
ninja -C "$M/build" -j"$MAYHEM_JOBS" $TOOLS cmlibhost inflibhost unicode

# lsan_off: linked into every fuzz target and reproducer.
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$M/lsan_off.cc" -o "$M/build/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -x c -c "$STANDALONE_FUZZ_MAIN" -o "$M/build/standalone_main.o"

# The tools are linked by CMake; relink each with lsan_off.o into bin/.
for t in $TOOLS; do
  ninja -C "$M/build" -t commands "$t" | tail -n1 > "$M/build/link-$t.sh"
  sed -i "s# -o $t # $M/build/lsan_off.o -o $BIN/$t #" "$M/build/link-$t.sh"
  grep -q "lsan_off.o" "$M/build/link-$t.sh"
  (cd "$M/build" && bash "./link-$t.sh")
done

HOSTDEF="-DMKHIVE_HOST -DTARGET_amd64 -D__REACTOS__ -fshort-wchar"
HOSTINC="-I$SRC/sdk/tools/mkhive -I$SRC/sdk/lib/rtl -I$SRC/sdk/include/host -I$SRC/sdk/lib/cmlib -I$SRC/sdk/lib/inflib"
LIBS="$M/build/sdk/lib/cmlib/libcmlibhost.a $M/build/sdk/lib/inflib/libinflibhost.a $M/build/sdk/tools/unicode/libunicode.a"

# mkhive's host RTL shims (RtlInitUnicodeString, RtlAssert, KeBugCheckEx, ...) back cmlibhost.
$CC $FFLAGS -std=gnu99 $HOSTDEF $HOSTINC -c "$SRC/sdk/tools/mkhive/rtl.c" -o "$M/build/mkhive_rtl.o"

for h in fuzz_cmlib_hive fuzz_inflib; do
  $CC $FFLAGS -std=gnu99 $HOSTDEF $HOSTINC -c "$M/harnesses/$h.c" -o "$M/build/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$M/build/$h.o" "$M/build/mkhive_rtl.o" \
       $LIBS "$M/build/lsan_off.o" -o "$BIN/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$M/build/standalone_main.o" "$M/build/$h.o" "$M/build/mkhive_rtl.o" \
       $LIBS "$M/build/lsan_off.o" -o "$BIN/$h-standalone"
done

# FreeLoader's freeldr.ini parser, compiled for the host against a small shim
# (harnesses/freeldr_shim: malloc-backed FrLdrTempAlloc, no-op TRACE/ERR).
FLINI="-I$M/harnesses/freeldr_shim -I$SRC/sdk/include/host"
for f in parse inifile; do
  $CC $FFLAGS -std=gnu99 $FLINI -c "$SRC/boot/freeldr/freeldr/lib/inifile/$f.c" -o "$M/build/freeldr_ini_$f.o"
done
$CC $FFLAGS -std=gnu99 $FLINI -c "$M/harnesses/fuzz_freeldr_ini.c" -o "$M/build/fuzz_freeldr_ini.o"
FLOBJS="$M/build/fuzz_freeldr_ini.o $M/build/freeldr_ini_parse.o $M/build/freeldr_ini_inifile.o $M/build/lsan_off.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE $FLOBJS -o "$BIN/fuzz_freeldr_ini"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$M/build/standalone_main.o" $FLOBJS -o "$BIN/fuzz_freeldr_ini-standalone"

# hhpcomp's .hhp project reader (hhp_reader.cpp + utils.cpp), linked into a libFuzzer harness.
HHP="$SRC/sdk/tools/hhpcomp"
for f in hhp_reader utils; do
  $CXX $FFLAGS -I"$HHP" -c "$HHP/$f.cpp" -o "$M/build/hhp_$f.o"
done
$CXX $FFLAGS -I"$HHP" -c "$M/harnesses/fuzz_hhp_reader.cpp" -o "$M/build/fuzz_hhp_reader.o"
HHPOBJS="$M/build/fuzz_hhp_reader.o $M/build/hhp_hhp_reader.o $M/build/hhp_utils.o $M/build/lsan_off.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE $HHPOBJS -o "$BIN/fuzz_hhp_reader"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$M/build/standalone_main.o" $HHPOBJS -o "$BIN/fuzz_hhp_reader-standalone"

# 2) Oracle build: same tools, the project's normal flags, no sanitizers.
cmake -S "$SRC" -B "$M/build-test" -G Ninja -DARCH=amd64 \
      -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
ninja -C "$M/build-test" -j"$MAYHEM_JOBS" cabman mkhive xml2sdb spec2def txt2nls pefixup

echo "build.sh: done"; ls -l "$BIN"
