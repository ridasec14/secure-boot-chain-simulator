#!/usr/bin/env bash
# Demonstration of the pure-assembly verifier on a normal boot and on every suspicious boot image.
#   ./demo.sh            summary table
#   ./demo.sh -v         full report of every scenario
cd "$(dirname "$0")"
PY=python3; [ -x .venv/bin/python ] && PY=.venv/bin/python
[ -x native/build/sbc_verify ] || $PY native/build.py || { echo "build failed (needs gcc)"; exit 2; }
rm -rf testcases && $PY main.py --cli --make-testcases testcases > /dev/null || exit 2
V=""; [ "$1" = "-v" ] && V="-v"
pass=0; total=0
printf '%-20s %-9s %-9s %s\n' SCENARIO EXPECTED GOT RESULT
for d in testcases/*/; do
  name=$(basename "$d")
  read exp_code exp_stage < "$d/expected.txt"
  out=$(native/build/sbc_verify "$d/boot.img" "$d/trust.bin" $V); code=$?
  got=$(echo "$out" | sed -n 's/^RESULT: HALTED at stage s\([0-9]*\).*/s\1/p'); [ -z "$got" ] && got="-"
  [ "$exp_stage" = "None" ] && exp_stage="-"
  if [ "$code" = "$exp_code" ] && [ "$got" = "$exp_stage" ]; then r=OK; pass=$((pass+1)); else r=MISMATCH; fi
  total=$((total+1))
  printf '%-20s %-9s %-9s %s\n' "$name" "halt $exp_stage" "exit $code $got" "$r"
  [ -n "$V" ] && echo "$out" && echo
done
echo "$pass of $total scenarios behaved as expected"
[ "$pass" = "$total" ]
