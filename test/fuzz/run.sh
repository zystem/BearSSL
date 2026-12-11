#!/bin/sh
# Run both fuzzing targets in parallel for a given time and report.
#   sh test/fuzz/run.sh [seconds] [workers-per-target] [workdir]
# Defaults: 86400 seconds (24 hours), 12 workers per target, build-fuzz-run.
# Needs build-fuzz made by test/fuzz/build.sh (the first argument of
# build.sh can name another place: set BUILD=that). The corpus grows in
# WORKDIR/client and WORKDIR/server (seeded from build/seeds, made by test/fuzz/mkseeds.py; SEEDS names another place); a crash,
# an out-of-memory or a timeout leaves a file in WORKDIR/artifacts-*.
# Exit status 0 if every job of both targets ran to its end and there is no
# artifact; a run that did not start is a failure.
SECS=${1:-86400}
WORKERS=${2:-12}
WORK=${3:-build-fuzz-run}
BUILD=${BUILD:-build-fuzz}
export ASAN_OPTIONS=detect_leaks=1
SEEDS=${SEEDS:-build/seeds}
[ -d "$SEEDS/client" ] || python3 -I test/fuzz/mkseeds.py "$SEEDS" || exit 2
# an empty seed directory (a seed generator that failed half way) would
# start the fuzzers from nothing and still pass
for t in client server; do
	[ -n "$(ls "$SEEDS/$t" 2>/dev/null)" ] || { echo "no seeds in $SEEDS/$t"; exit 2; }
done
# the fuzzers run in their log directories: the paths must be absolute
abs() { case "$1" in /*) echo "$1" ;; *) echo "$PWD/$1" ;; esac; }
W=$(abs "$WORK")
B=$(abs "$BUILD")
for t in client server; do
	mkdir -p "$W/$t" "$W/artifacts-$t" "$W/log-$t"
	rm -f "$W/log-$t"/fuzz-*.log
	cp -n "$SEEDS/$t"/* "$W/$t/" 2>/dev/null
	( cd "$W/log-$t" && "$B/fuzz_$t" "$W/$t" \
		-jobs=$WORKERS -workers=$WORKERS -max_total_time=$SECS \
		-timeout=10 -rss_limit_mb=2048 \
		-artifact_prefix="$W/artifacts-$t/" \
		> run.log 2>&1 ) &
	eval "pid_$t=$!"
done
bad=0
for t in client server; do
	eval "wait \$pid_$t" || { echo "$t: the fuzzer failed (see $W/log-$t)"; bad=1; }
	n=$(ls "$W/artifacts-$t" 2>/dev/null | wc -l)
	done_jobs=$(grep -l '^Done [1-9][0-9]* runs' "$W/log-$t"/fuzz-*.log 2>/dev/null | wc -l)
	echo "$t: $n artifact(s); $done_jobs of $WORKERS jobs finished; corpus $(ls "$W/$t" | wc -l) files; $(grep -h 'DONE' "$W/log-$t"/fuzz-*.log 2>/dev/null | tail -1 | cut -c1-100)"
	[ "$n" -gt 0 ] && bad=1
	[ "$done_jobs" -eq "$WORKERS" ] || bad=1
done
exit $bad
