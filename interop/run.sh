#!/usr/bin/env bash
# Interop harness: sends text, a file and a directory between every pair of implementations
# (python, go = wormhole-william, rs = this repo), over a shared LAN (direct transit) and across
# isolated networks (relay only), against a private mailbox + transit relay in docker.
#
#   interop/run.sh                  # all implementations in $INTEROP_IMPLS (default: py go rs)
#   INTEROP_IMPLS="py go" interop/run.sh
#   INTEROP_FILTER=rs interop/run.sh   # only scenarios whose name contains "rs"
#   INTEROP_KEEP=1 interop/run.sh      # leave containers up for debugging
#
# Exit code is the number of failed scenarios (0 = all passed). Logs land in interop/out/.
set -uo pipefail
cd "$(dirname "$0")"

IMPLS=${INTEROP_IMPLS:-"py go rs"}
FILTER=${INTEROP_FILTER:-}
OUT=out; rm -rf "$OUT"; mkdir -p "$OUT"
COMPOSE=(docker compose -f compose.yaml)
[[ " $IMPLS " == *" rs "* ]] && COMPOSE+=(--profile rs)
MAILBOX=ws://mailbox:4000/v1
TRANSIT=tcp:relay:4001
TIMEOUT=${INTEROP_TIMEOUT:-90}

cleanup() { [[ -n "${INTEROP_KEEP:-}" ]] || "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1; }
trap cleanup EXIT

echo "==> building and starting containers ($IMPLS)"
"${COMPOSE[@]}" up -d --build --wait >"$OUT/compose-up.log" 2>&1 || { cat "$OUT/compose-up.log"; exit 100; }
sleep 2 # twistd binds after the container is "running"

# ---- per-implementation command adapters ------------------------------------------------
# send_cmd IMPL CODE KIND PAYLOAD    → a shell command string run inside that impl's container
# recv_cmd IMPL CODE OUTDIR          → likewise; accepts the offer without prompting
send_cmd() {
  local impl=$1 code=$2 kind=$3 payload=$4 what
  if [[ $kind == text ]]; then what="--text '$payload'"; else what="$payload"; fi
  case $impl in
    py) echo "wormhole --relay-url $MAILBOX --transit-helper $TRANSIT send --hide-progress --code $code $what" ;;
    go) echo "wormhole-william --relay-url $MAILBOX send --hide-progress --code $code $what" ;;
    rs) echo "wormhole-rs --relay-url $MAILBOX --transit-helper $TRANSIT send --hide-progress --code $code $what" ;;
  esac
}
recv_cmd() {
  local impl=$1 code=$2 out=$3
  case $impl in
    py) echo "mkdir -p $out && cd $out && wormhole --relay-url $MAILBOX --transit-helper $TRANSIT receive --hide-progress --accept-file $code" ;;
    go) echo "mkdir -p $out && cd $out && echo y | wormhole-william --relay-url $MAILBOX receive --hide-progress $code" ;;
    rs) echo "mkdir -p $out && cd $out && wormhole-rs --relay-url $MAILBOX --transit-helper $TRANSIT receive --hide-progress --accept-file $code" ;;
  esac
}
container() { # impl layout role → service name
  local impl=$1 layout=$2 role=$3
  local side; [[ $role == send ]] && side=a || side=b
  echo "${impl}_${layout}_${side}"
}
in_c() { local svc=$1; shift; "${COMPOSE[@]}" exec -T "$svc" timeout "$TIMEOUT" sh -c "$*"; }

# ---- fixtures ---------------------------------------------------------------------------
# Created once per container; same seed everywhere so checksums can be compared.
make_fixtures() {
  local svc=$1
  in_c "$svc" '
    set -e; mkdir -p /fixtures && cd /fixtures
    [ -f big.bin ] || head -c 5242880 /dev/urandom > big.bin
    [ -d tree ] || { mkdir -p tree/sub/deeper "tree/with space";
      echo hello > tree/a.txt; head -c 300000 /dev/urandom > tree/sub/b.bin;
      echo deep > tree/sub/deeper/c.txt; echo spaced > "tree/with space/d.txt"; }'
  # the payloads must be identical across containers: copy from the first one we made
}

PASS=0; FAIL=0; RESULTS=()
record() { # name status detail
  if [[ $2 == ok ]]; then PASS=$((PASS+1)); printf '  \033[32mPASS\033[0m %s %s\n' "$1" "$3"
  else FAIL=$((FAIL+1)); printf '  \033[31mFAIL\033[0m %s %s\n' "$1" "$3"; fi
  RESULTS+=("$2 $1 $3")
}

# ---- one scenario ------------------------------------------------------------------------
run_scenario() { # sender receiver layout kind
  local s=$1 r=$2 layout=$3 kind=$4
  local name="$s->$r/$layout/$kind"
  [[ -n $FILTER && $name != *"$FILTER"* ]] && return
  local ssvc rsvc code out log
  ssvc=$(container "$s" "$layout" send); rsvc=$(container "$r" "$layout" recv)
  code="$((RANDOM % 900 + 100))-interop-$kind"
  out=/recv/$RANDOM$RANDOM
  log="$OUT/${name//[\/>]/_}"
  local payload expect_text=""
  case $kind in
    text) payload="hello from $s via $layout ✓"; expect_text=$payload ;;
    file) payload=/fixtures/big.bin ;;
    dir) payload=/fixtures/tree ;;
  esac
  in_c "$ssvc" "$(send_cmd "$s" "$code" "$kind" "$payload")" >"$log.send" 2>&1 & local spid=$!
  sleep 1
  in_c "$rsvc" "$(recv_cmd "$r" "$code" "$out")" >"$log.recv" 2>&1; local rrc=$?
  wait $spid; local src=$?
  if [[ $src -ne 0 || $rrc -ne 0 ]]; then record "$name" fail "(send=$src recv=$rrc, see $log.*)"; return; fi
  local why=""
  case $kind in
    text) grep -qF "$expect_text" "$log.recv" || why="(text mismatch)";;
    file)
      local a b; a=$(in_c "$ssvc" "sha256sum /fixtures/big.bin | cut -d' ' -f1")
      b=$(in_c "$rsvc" "sha256sum $out/big.bin | cut -d' ' -f1")
      [[ -n $a && $a == "$b" ]] || why="(sha mismatch $a vs $b)";;
    dir)
      local a b; a=$(in_c "$ssvc" "cd /fixtures/tree && find . -type f -print0 | sort -z | xargs -0 sha256sum")
      b=$(in_c "$rsvc" "cd $out/tree && find . -type f -print0 | sort -z | xargs -0 sha256sum")
      [[ -n $a && $a == "$b" ]] || why="(tree mismatch)";;
  esac
  [[ -z $why ]] && why=$(path_problem "$s" "$r" "$layout" "$kind" "$log")
  if [[ -z $why ]]; then record "$name" ok ""; else record "$name" fail "$why"; fi
}

# Python and wormhole-rs print the transit path ("Sending (->relay:...)" vs "(<-10.1.2.3:port)").
# Assert the relay layout really used the relay and the direct layout really did not.
path_problem() { # sender receiver layout kind log → prints a reason, or nothing if fine
  [[ $4 == text ]] && return   # text never uses transit
  local f; for f in "$5.send:$1" "$5.recv:$2"; do
    local file=${f%%:*} impl=${f##*:}
    [[ $impl == go ]] && continue   # wormhole-william does not print the path
    if [[ $3 == relay ]] && ! grep -q -- '->relay:' "$file"; then echo "(expected relay path in $file)"; return; fi
    if [[ $3 == direct ]] && grep -q -- '->relay:' "$file"; then echo "(expected direct, got relay in $file)"; return; fi
  done
}

run_wrong_code() { # sender receiver
  local s=$1 r=$2 name="$1->$2/direct/wrong-code"
  [[ -n $FILTER && $name != *"$FILTER"* ]] && return
  local n=$((RANDOM % 900 + 100)) log="$OUT/${name//[\/>]/_}"
  in_c "$(container "$s" direct send)" "$(send_cmd "$s" "$n-right-code" text secret)" >"$log.send" 2>&1 & local spid=$!
  sleep 1
  in_c "$(container "$r" direct recv)" "$(recv_cmd "$r" "$n-wrong-code" /recv/wrong)" >"$log.recv" 2>&1; local rrc=$?
  wait $spid; local src=$?
  if [[ $src -ne 0 && $rrc -ne 0 ]] && ! grep -q secret "$log.recv"; then record "$name" ok ""
  else record "$name" fail "(send=$src recv=$rrc; both must fail and nothing leak)"; fi
}

# ---- matrix ------------------------------------------------------------------------------
echo "==> preparing fixtures"
FIRST=""
for impl in $IMPLS; do for layout in direct_a direct_b relay_a relay_b; do
  svc="${impl}_${layout}"; make_fixtures "$svc" || { echo "fixture setup failed in $svc"; exit 101; }
  # make byte-identical fixtures everywhere by streaming from the first container
  if [[ -z $FIRST ]]; then FIRST=$svc; else
    "${COMPOSE[@]}" exec -T "$FIRST" tar -C / -cf - fixtures | "${COMPOSE[@]}" exec -T "$svc" tar -C / -xf -
  fi
done; done

echo "==> running scenarios"
for s in $IMPLS; do for r in $IMPLS; do
  for layout in direct relay; do for kind in text file dir; do
    run_scenario "$s" "$r" "$layout" "$kind"
  done; done
  run_wrong_code "$s" "$r"
done; done

echo
echo "==> $PASS passed, $FAIL failed"
printf '%s\n' "${RESULTS[@]}" > "$OUT/summary.txt"
exit "$FAIL"
