#!/bin/sh
set -eu
root=${2:-$CLAUDE_PLUGIN_ROOT}
if [ -x "$root/blood/scuba-filter-hook" ]; then
    if [ "${1:-}" = --text ]; then exec "$root/blood/scuba-filter-hook" --text; fi
    exec "$root/blood/scuba-filter-hook"
fi
if [ "${1:-}" = --text ]; then exec python3 -I -S "$root/scuba_filter.py"; fi
exec python3 -E -s -S -B "$root/hook.py"
