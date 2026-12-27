#!/usr/bin/env bash
# Conformance: every port must reproduce the Python reference vectors byte-exact.
set -u
V="$(cd "$(dirname "$0")" && pwd)/conformance/vectors.tsv"
cd "$(dirname "$0")"
fail=0
run() { local name=$1; shift; if command -v "$1" >/dev/null 2>&1; then "$@" || fail=1; else echo "$name: SKIPPED (toolchain not installed)"; fi; }

run node node node/conformance.js "$V"
if command -v go >/dev/null 2>&1; then ( cd go && go run . "$V" ) || fail=1; else echo "go: SKIPPED"; fi
run php  php  php/conformance.php "$V"
run ruby ruby ruby/conformance.rb "$V"
if command -v javac >/dev/null 2>&1; then ( cd java && javac Conformance.java && java Conformance "$V" && rm -f Conformance.class ) || fail=1; else echo "java: SKIPPED"; fi
# systems-language ports (embedded SHA-256/HMAC, no external deps)
if command -v gcc >/dev/null 2>&1; then ( cd c && gcc -O2 -o conformance conformance.c && ./conformance "$V" && rm -f conformance ) || fail=1; else echo "c: SKIPPED"; fi
if command -v g++ >/dev/null 2>&1; then ( cd cpp && g++ -O2 -std=c++17 -o conformance conformance.cpp && ./conformance "$V" && rm -f conformance ) || fail=1; else echo "cpp: SKIPPED"; fi
if command -v rustc >/dev/null 2>&1; then ( cd rust && rustc -O -o conformance conformance.rs 2>/dev/null && ./conformance "$V" && rm -f conformance ) || fail=1; else echo "rust: SKIPPED"; fi

echo
[ $fail -eq 0 ] && echo "ALL PORTS CONFORMANT" || { echo "PORT FAILURE"; exit 1; }
