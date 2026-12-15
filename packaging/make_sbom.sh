#!/usr/bin/env bash
# The SBOM of the app just built, checked: packaging/make_sbom.sh OUTPUT [NAME...]
#
# Run from the root of the repository after pyinstaller, with the Python that built the app first
# on PATH. cyclonedx-py, installed from .github/requirements/sbom.txt in an environment of its own,
# lists that Python's environment; packaging/sbom.py keeps what the app holds (see it) and checks
# the result against the CycloneDX schema and for the components every app has, plus NAME...
# PACK: the pack bundled in the app, if any. SBOM_TOOL: where to install cyclonedx-py.
set -euo pipefail

output=$1
shift
base=${RUNNER_TEMP:-${TMPDIR:-/tmp}}
if command -v cygpath > /dev/null; then
  base=$(cygpath -u "$base")  # Git Bash on Windows
fi
tool=${SBOM_TOOL:-$base/sbom-tool}
python -m venv "$tool"
bin="$tool/bin"
if [ -d "$tool/Scripts" ]; then
  bin="$tool/Scripts"
fi
"$bin/python" -m pip install --quiet --require-hashes -r .github/requirements/sbom.txt
built_with=$(python -c 'import sys; print(sys.executable)')
"$bin/python" -m cyclonedx_py environment --pyproject pyproject.toml --sv 1.6 \
  -o build/environment.cdx.json "$built_with"
python packaging/sbom.py make build/environment.cdx.json build/vigie/bundle-sources.json \
  ${PACK:+--pack "$PACK"} -o "$output"
"$bin/python" packaging/sbom.py check "$output" --schema \
  --expect evtx jinja2 markupsafe pyyaml pyinstaller python "$@"
