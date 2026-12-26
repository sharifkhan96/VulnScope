#!/usr/bin/env bash
# Scan the demo corpus and build the interactive report.
set -e
cd "$(dirname "$0")"
python3 -m vulnscope scan corpus/vulnerable \
    --title "VulnScope — demo corpus" \
    --html report.html --json findings.json --min-severity info
echo
echo "Open report.html in a browser."
