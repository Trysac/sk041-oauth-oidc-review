#!/bin/sh
# Lite POSIX scanner for SK041-R03, SK041-R05, and SK041-R06.

if [ "$#" -lt 1 ]; then
  echo "usage: scan-lite.sh <path>" >&2
  exit 2
fi

target="$1"
if [ ! -e "$target" ]; then
  echo "error: cannot access $target" >&2
  exit 2
fi

found=0

scan_one() {
  file="$1"
  if [ ! -r "$file" ]; then
    echo "error: unreadable file $file" >&2
    exit 2
  fi
  awk '
    tolower($0) ~ /alg["''']?[[:space:]]*[:=][[:space:]]*["''']?none/ || tolower($0) ~ /verify_signature["''']?[[:space:]]*[:=][[:space:]]*false/ || $0 ~ /ParseUnverified/ {
      printf "%s:%d: SK041-R03 JWT signature verification disabled or alg: none accepted\n", FILENAME, FNR
    }
    tolower($0) ~ /redirect_uri.*\*/ || tolower($0) ~ /redirecturi.*\*/ || ($0 ~ /redirect_uri/ && ($0 ~ /startsWith/ || $0 ~ /HasPrefix/)) {
      printf "%s:%d: SK041-R05 redirect_uri uses wildcard (*) or prefix comparison\n", FILENAME, FNR
    }
    ($0 ~ /localStorage/ || $0 ~ /sessionStorage/ || $0 ~ /console\.log/) && ($0 ~ /access_token/ || $0 ~ /id_token/ || $0 ~ /refresh_token/) {
      printf "%s:%d: SK041-R06 token stored in web storage or written to logs\n", FILENAME, FNR
    }
  ' "$file"
}

if [ -d "$target" ]; then
  list=$(find "$target" -type f | sort)
  for item in $list; do
    out=$(scan_one "$item") || exit 2
    if [ -n "$out" ]; then
      printf "%s\n" "$out"
      found=1
    fi
  done
else
  out=$(scan_one "$target") || exit 2
  if [ -n "$out" ]; then
    printf "%s\n" "$out"
    found=1
  fi
fi

if [ "$found" -eq 1 ]; then
  exit 1
fi
exit 0
