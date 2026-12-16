#!/bin/sh
# ClusterFuzzLite demands a shell script; the work is done by Python.
set -eu
cd "${SRC:?SRC is not set}/bearssl" || exit 1
exec python3 -I test/fuzz/cflite_build.py "${OUT:?OUT is not set}"
