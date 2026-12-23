#!/usr/bin/env bash
# Measures the connection from this device to another of the same network, on
# whatever real networks they are on, and appends the result to a report:
# whether it is direct or relayed, how long the first packet and the next
# ones take, how many get lost and, with an iperf3 server on the other
# device, the speed each way and the wait of small packets meanwhile.
#
# Usage: scripts/field-test.sh --label "home fibre to 4G" [options] PEER
#
#   PEER            name or id of the other device, as `acequia peers` shows it
#   --label TEXT    what networks both ends are on; goes into the report
#   --iperf HOST    also measure speed against `iperf3 -s` on the other device
#                   (its name in the network, for example db.corp.example)
#   --watch SECS    then ping once a second for SECS and note every
#                   interruption: change networks meanwhile
#   --output FILE   report to append to (default: field-test.md)
#   --count N       pings of each measurement (default: 50)
#
# The report holds the label, dates and numbers: no address, device or
# network name. docs/ops/field-test.md says what to try and what is expected.
set -euo pipefail

usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; }
die() { echo "field-test: $*" >&2; exit 2; }

label='' iperf='' watch=0 output=field-test.md count=50 peer=''
while [ $# -gt 0 ]; do
  case $1 in
    --label|--iperf|--watch|--output|--count)
      [ $# -ge 2 ] || die "$1 needs a value"
      case $1 in
        --label) label=$2 ;; --iperf) iperf=$2 ;; --watch) watch=$2 ;;
        --output) output=$2 ;; --count) count=$2 ;;
      esac
      shift 2 ;;
    -h|--help) usage; exit 0 ;;
    -*) die "unknown option $1" ;;
    *) [ -z "$peer" ] || die "one peer at a time"; peer=$1; shift ;;
  esac
done
[ -n "$peer" ] || { usage >&2; exit 2; }
[ -n "$label" ] || die "--label is required: a number without its networks says nothing"
[[ $count =~ ^[1-9][0-9]*$ && $watch =~ ^[0-9]+$ ]] || die "--count and --watch take numbers"
command -v acequia >/dev/null || die "acequia is not installed"
[ -z "$iperf" ] || command -v iperf3 >/dev/null || die "--iperf needs iperf3"
acequia status >/dev/null || die "the client service does not answer"

work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"' EXIT

# One echo: "<milliseconds> <path>", or nothing when it is not answered.
once() {
  { acequia ping "$peer" 2>/dev/null || true; } |
    sed -nE 's/.*answered in ([0-9.]+) ms, ([a-z]+).*/\1 \2/p'
}

# Pings $1 times into file $2, one line each ("lost" when unanswered).
pings() {
  local answer
  for _ in $(seq "$1"); do
    answer=$(once)
    echo "${answer:-lost}" >> "$2"
    sleep 0.1
  done
}

# Median, 95th percentile and losses of a file of pings.
summary() {
  grep -v lost "$1" | sort -n | awk -v all="$(wc -l < "$1")" '
    { ms[NR] = $1; path[$2]++ }
    END {
      if (!NR) { printf "no answer (%d pings)", all; exit }
      for (p in path) paths = paths (paths ? ", " : "") path[p] " " p
      printf "median %.1f ms, 95%% %.1f ms, lost %d of %d (%s)", \
        ms[int((NR + 1) / 2)], ms[int(NR * 0.95) ? int(NR * 0.95) : 1], all - NR, all, paths
    }'
}

note() { echo "- $*" | tee -a "$output"; }

{ echo; echo "## $label"; echo; } >> "$output"
note "$(date -u +'%Y-%m-%d %H:%M') UTC, $(acequia --version)"
first=$(once)
if [ -n "$first" ]; then first="${first% *} ms, ${first#* }"; fi
note "first packet: ${first:-no answer}"
pings "$count" "$work/start"
note "right after: $(summary "$work/start")"
sleep 30
pings "$count" "$work/settled"
note "30 s later: $(summary "$work/settled")"

if [ -n "$iperf" ]; then
  for way in up down; do
    flags=(-c "$iperf" -t 15 -f m --connect-timeout 5000)
    [ "$way" = up ] || flags+=(-R)
    iperf3 "${flags[@]}" > "$work/iperf" 2>&1 &
    running=$!
    sleep 3
    : > "$work/load"
    while kill -0 "$running" 2>/dev/null; do pings 1 "$work/load"; done
    if wait "$running"; then
      speed=$(awk '/receiver/ { print $(NF-2), $(NF-1) }' "$work/iperf" | tail -1)
      note "$way: $speed; meanwhile $(summary "$work/load")"
    else
      note "$way: iperf3 failed: $(grep -m1 -o 'error - .*' "$work/iperf" | sed "s/$iperf/the other device/g")"
    fi
  done
fi

if [ "$watch" -gt 0 ]; then
  echo "Watching for $watch s: change networks now."
  end=$((SECONDS + watch)) down=0 longest=0 cuts=0 last=''
  while [ "$SECONDS" -lt "$end" ]; do
    answer=$(once)
    if [ -z "$answer" ]; then
      [ "$down" -gt 0 ] || { down=$SECONDS; cuts=$((cuts + 1)); }
    else
      if [ "$down" -gt 0 ]; then
        took=$((SECONDS - down)) down=0
        [ "$took" -le "$longest" ] || longest=$took
        note "interrupted for about $took s, back ${answer#* }"
      elif [ -n "$last" ] && [ "$last" != "${answer#* }" ]; then
        note "path changed from $last to ${answer#* } without an interruption"
      fi
      last=${answer#* }
      sleep 1
    fi
  done
  [ "$down" -eq 0 ] || note "still interrupted at the end"
  note "watched $watch s: $cuts interruptions, the longest about $longest s"
fi
echo "Added to $output"
