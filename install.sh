#!/bin/sh
# Partition Planner (Drift) - build on install, the house technique.
# Installing compiles the C executor from source with make; if the
# build fails, the install fails loudly and nothing is stamped.
set -e
cd "$(dirname "$0")"
command -v gcc >/dev/null 2>&1 || { echo "install: gcc is required" >&2; exit 1; }
make
mkdir -p bin
cp exec/runner bin/runner
cp VERSION .installed-version
echo "Partition Planner $(cat VERSION) installed: bin/runner built from source."
