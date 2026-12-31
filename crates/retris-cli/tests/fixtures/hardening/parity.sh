#!/bin/sh
if [ -n "${RETRIS_HARDENING_LEAK_CHECK:-}" ]; then
  echo "env leaked" >&2
  exit 9
fi
case "$*" in
  "security --no-pager --json=short")
    printf '[{"unit":"z.service","exposure":"9.0","predicate":"UNSAFE"},{"unit":"a.service","exposure":"1.0","predicate":"OK"}]\n'
    exit 0
    ;;
  "security --no-pager -- sshd.service")
    printf 'Overall exposure level for sshd.service: 2.5 OK\n'
    exit 0
    ;;
  *)
    echo "bad argv: $*" >&2
    exit 8
    ;;
esac
