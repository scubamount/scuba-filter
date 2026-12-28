#!/bin/sh
# Build once per plugin version. Never expose a partial build to another session.
set -eu
cd "$CLAUDE_PLUGIN_ROOT/blood" || exit 0
[ ! -x ./scuba-filter-hook ] || exit 0
command -v blood >/dev/null && command -v clang >/dev/null || exit 0
case $(blood --version 2>/dev/null) in
    'blood 0.0.23 '*) ;;
    *) exit 0 ;;
esac
tmp=$(mktemp -d .build.XXXXXXXX) || exit 0
trap 'rm -rf "$tmp"' EXIT
if blood build -o "./$tmp/hook" </dev/null >&2 &&
   [ "$(printf '%s' 'DB_PASSWORD=sunflower' | "./$tmp/hook" --text 2>/dev/null)" = 'DB_PASSWORD=[Scuba Filter: secret removed]' ]; then
    mv -f "./$tmp/hook" ./scuba-filter-hook
else
    echo 'Scuba Filter: native build failed, using Python.' >&2
fi
