#!/bin/sh
# Shell prefix: exact matches in $CONSTARE_GATE_DIR/passes run unchanged; all
# other commands print the hold marker. Records are best-effort (absent in a sandbox).

[ -n "${CONSTARE_GATE_DIR:-}" ] && [ -n "${CONSTARE_GATE_NONCE:-}" ] || exit 1
[ "$#" -eq 1 ] || exit 2

dir="$CONSTARE_GATE_DIR"
nonce="$CONSTARE_GATE_NONCE"
cmd="$1"

write_record() {
  tmp="$(command -p mktemp "$dir/records/.tmp.XXXXXXXX" 2>/dev/null)" || return 1
  base="${tmp##*/}"
  rec="$dir/records/${base#.tmp.}"
  if printf '%s\n%s' "$1" "$cmd" > "$tmp" 2>/dev/null && command -p mv -f "$tmp" "$rec" 2>/dev/null; then
    return 0
  fi
  command -p rm -f "$tmp" 2>/dev/null
  rec=""
  return 1
}

write_status() {
  [ -n "$rec" ] || return 0
  stmp="$(command -p mktemp "$dir/records/.tmp.XXXXXXXX" 2>/dev/null)" || return 0
  if printf '%s\n' "$1" > "$stmp" 2>/dev/null && command -p mv -f "$stmp" "$rec.status" 2>/dev/null; then
    return 0
  fi
  command -p rm -f "$stmp" 2>/dev/null
}

for f in "$dir"/passes/*; do
  [ -f "$f" ] && [ ! -L "$f" ] || continue
  if printf '%s' "$cmd" | command -p cmp -s - "$f"; then
    rec=""
    write_record ran || true
    unset CONSTARE_GATE_DIR CONSTARE_GATE_NONCE ENV BASH_ENV CDPATH
    command -p sh -c -- "$cmd"
    status=$?
    write_status "$status"
    exit "$status"
  fi
done

rec=""
write_record held || true
printf 'constare-gate:held:%s\n' "$nonce"
exit 0
