#!/bin/bash -eu
# ClusterFuzzLite build script for CyberViser Hancock (Python / Atheris).
# Runs inside the image built from .clusterfuzzlite/Dockerfile.
# $SRC - repository root (the Dockerfile copies the repo to $SRC/)
# $OUT - directory where ClusterFuzzLite looks for built fuzz targets

cd "$SRC"

# Install project and fuzzing dependencies
pip3 install --progress-bar off -r "$SRC/requirements.txt"
pip3 install --progress-bar off atheris pyyaml

# Put the packages the harnesses import next to the built targets so they are
# importable at fuzz time via PYTHONPATH=$this_dir, which the wrapper created by
# compile_python_fuzzer sets. pyproject.toml only discovers packages under
# clients/python, so installing the project does not expose these modules.
mkdir -p "$OUT"
cp -r "$SRC/fuzzing_agent" "$OUT/"
cp "$SRC/hancock_constants.py" "$OUT/"

# Build each harness with the OSS-Fuzz helper. compile_python_fuzzer copies the
# .py file to $OUT and writes an executable wrapper that sets LD_PRELOAD for the
# Atheris/libFuzzer runtime, so ClusterFuzzLite recognizes it as a fuzz target.
shopt -s nullglob
fuzz_scripts=("$SRC/fuzz_targets"/fuzz_*.py)

if [[ ${#fuzz_scripts[@]} -eq 0 ]]; then
    echo "ERROR: No fuzz_*.py targets found in $SRC/fuzz_targets/" >&2
    exit 1
fi

for fuzzer in "${fuzz_scripts[@]}"; do
    compile_python_fuzzer "$fuzzer"
done

echo "Fuzz targets written to ${OUT}:"
ls -la "${OUT}"
