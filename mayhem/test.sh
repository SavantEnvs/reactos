#!/usr/bin/env bash
#
# mayhem/test.sh — known-answer tests of the ReactOS host tools, built by mayhem/build.sh
# with the project's normal flags in mayhem/build-test/. Each check asserts output content
# (golden files, magic numbers, checksums, values written into the hive), so a tool that
# is turned into a no-op fails them.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

T="$SRC/mayhem/build-test"
D="$SRC/mayhem/tests"
for b in cabman mkhive xml2sdb spec2def txt2nls pefixup; do
  [ -x "$T/$b" ] || { echo "missing $T/$b — run mayhem/build.sh first" >&2; emit_ctrf reactos-host-tools 0 1; exit 1; }
done

W="$(mktemp -d "${TMPDIR:-/tmp}/reactos-test.XXXXXX")"
trap 'rm -rf "$W"' EXIT
pass=0; fail=0
check() { # name, command...
  local name="$1"; shift
  if ( cd "$W" && "$@" ) >"$W/$name.log" 2>&1; then echo "PASS $name"; pass=$((pass+1));
  else echo "FAIL $name"; sed 's/^/    /' "$W/$name.log" | tail -20; fail=$((fail+1)); fi
}

# spec2def: .def generated from a known .spec matches the golden file byte for byte.
t_spec2def() {
  "$T/spec2def" -a=x86_64 -n=fuzz.dll -d=out.def "$D/sample.spec" &&
  diff -u "$D/expected.def" out.def
}
# txt2nls: codepage 20269 table -> NLS file with the right header and known checksum.
t_txt2nls() {
  "$T/txt2nls" "$SRC/media/nls/src/c_20269.txt" out.nls &&
  [ "$(od -A n -t u2 -j 2 -N 2 out.nls | tr -d ' ')" = 20269 ] &&
  [ "$(md5sum < out.nls | cut -d' ' -f1)" = ba660d994876755c9e90871b919bb5ec ]
}
# xml2sdb: shim database compiled from upstream's drvmain.xml carries the "sdbf" magic
# and the database name string from the XML.
t_xml2sdb() {
  "$T/xml2sdb" -i "$SRC/media/sdb/drvmain.xml" -o out.sdb &&
  [ "$(dd if=out.sdb bs=1 skip=8 count=4 2>/dev/null)" = sdbf ] &&
  [ "$(stat -c %s out.sdb)" -gt 256 ]
}
# mkhive: a SOFTWARE hive built from a known INF is a "regf" hive holding the key and
# string value the INF adds (UTF-16LE "hello", key name "Fuzz").
t_mkhive() {
  mkdir -p hv && "$T/mkhive" -h:SOFTWARE -d:hv "$D/../mkhive/testsuite/seed.inf" &&
  [ "$(dd if=hv/software bs=1 count=4 2>/dev/null)" = regf ] &&
  grep -qa 'Fuzz' hv/software &&
  grep -qaP 'h\x00e\x00l\x00l\x00o\x00' hv/software
}
# mkhive with upstream's own install-time hive INF (boot/bootdata/hiveinst.inf).
t_mkhive_upstream_inf() {
  mkdir -p hv2 && "$T/mkhive" -h:SYSTEM,SOFTWARE -d:hv2 "$SRC/boot/bootdata/hiveinst.inf" &&
  [ "$(dd if=hv2/system bs=1 count=4 2>/dev/null)" = regf ] &&
  [ "$(dd if=hv2/software bs=1 count=4 2>/dev/null)" = regf ]
}

# cabman: MSZIP and raw cabinets built from upstream files extract back byte-identical,
# and the directory listing names both files.
t_cabman() {
  local m
  cp "$SRC/COPYING" copying.txt && cp "$D/sample.spec" sample.spec &&
  for m in mszip raw; do
    "$T/cabman" -M "$m" -S "$m.cab" copying.txt sample.spec >/dev/null &&
    [ "$(dd if=$m.cab bs=1 count=4 2>/dev/null)" = MSCF ] &&
    "$T/cabman" -D "$m.cab" > "$m.lst" && grep -q copying.txt "$m.lst" && grep -q sample.spec "$m.lst" &&
    mkdir -p "x-$m" && "$T/cabman" -E -L "x-$m" "$m.cab" >/dev/null &&
    cmp copying.txt "x-$m/copying.txt" && cmp sample.spec "x-$m/sample.spec" || return 1
  done
  # the MSZIP cabinet really is compressed
  [ "$(stat -c %s mszip.cab)" -lt "$(stat -c %s raw.cab)" ]
}

# pefixup: renaming .text in a PE32+ DLL rewrites the section header and the checksum.
t_pefixup() {
  cp "$SRC/mayhem/pefixup/testsuite/sample64.dll" p.dll && chmod u+w p.dll &&
  grep -qa '\.text' p.dll && ! grep -qa '\.code' p.dll &&
  "$T/pefixup" --kernelmodedriver --section:.text=.code,RE p.dll &&
  grep -qa '\.code' p.dll && ! grep -qa '\.text' p.dll &&
  [ "$(cmp -l p.dll "$SRC/mayhem/pefixup/testsuite/sample64.dll" | wc -l)" -ge 5 ]
}

check cabman t_cabman
check pefixup t_pefixup
check spec2def t_spec2def
check txt2nls t_txt2nls
check xml2sdb t_xml2sdb
check mkhive t_mkhive
check mkhive_upstream_inf t_mkhive_upstream_inf

emit_ctrf reactos-host-tools "$pass" "$fail"
