#!/bin/sh
# Shell wrapper (`bash` on PATH): exact matches in <gate>/passes run unchanged;
# all other commands print the hold marker. Records are best-effort.

[ "$#" -eq 2 ] && [ "$1" = "-c" ] || exit 2

gate_dir="$(CDPATH= cd -- "$(dirname -- "$0")/.." 2>/dev/null && pwd)" || exit 1
[ -f "$gate_dir/nonce" ] || exit 1
nonce="$(command -p cat "$gate_dir/nonce" 2>/dev/null)" || exit 1
[ -n "$nonce" ] || exit 1
cmd="$2"

# Gemini CLI prepends `shopt -u <options>; ` when invoking bash -c.
stripped="$cmd"
case "$stripped" in
  "shopt -u "*"; "*)
    stripped="${stripped#*; }"
    ;;
esac

write_record() {
  tmp="$(command -p mktemp "$gate_dir/records/.tmp.XXXXXXXX" 2>/dev/null)" || return 1
  base="${tmp##*/}"
  rec="$gate_dir/records/${base#.tmp.}"
  if printf '%s\n%s' "$1" "$stripped" > "$tmp" 2>/dev/null && command -p mv -f "$tmp" "$rec" 2>/dev/null; then
    return 0
  fi
  command -p rm -f "$tmp" 2>/dev/null
  rec=""
  return 1
}

write_status() {
  [ -n "$rec" ] || return 0
  stmp="$(command -p mktemp "$gate_dir/records/.tmp.XXXXXXXX" 2>/dev/null)" || return 0
  if printf '%s\n' "$1" > "$stmp" 2>/dev/null && command -p mv -f "$stmp" "$rec.status" 2>/dev/null; then
    return 0
  fi
  command -p rm -f "$stmp" 2>/dev/null
}

for f in "$gate_dir"/passes/*; do
  [ -f "$f" ] && [ ! -L "$f" ] || continue
  if printf '%s' "$stripped" | command -p cmp -s - "$f" || printf '%s' "$cmd" | command -p cmp -s - "$f"; then
    rec=""
    write_record ran || true
    # Strip gate/bin from PATH before invoking the trusted real bash.
    [ -f "$gate_dir/real_bash" ] || exit 1
    real_bash="$(command -p cat "$gate_dir/real_bash" 2>/dev/null)" || exit 1
    [ -n "$real_bash" ] && [ -x "$real_bash" ] || exit 1
    bin_dir="$(dirname -- "$0")"
    new_path=""
    old_ifs="$IFS"
    IFS=:
    for p in $PATH; do
      [ "$p" = "$bin_dir" ] && continue
      new_path="${new_path:+$new_path:}$p"
    done
    IFS="$old_ifs"
    PATH="$new_path"
    export PATH
    "$real_bash" -c -- "$cmd"
    status=$?
    write_status "$status"
    exit "$status"
  fi
done

rec=""
write_record held || true
printf 'constare-gate:held:%s\n' "$nonce"
exit 0
