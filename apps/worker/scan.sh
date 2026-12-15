#!/bin/sh
set -eu

TARGET="${1:-/scan}"
STANDARD="${WP_AUDIT_PHPCS_STANDARD:-/opt/phpcs/phpcs.xml}"

if [ ! -e "$TARGET" ]; then
  echo "Target path does not exist: $TARGET" >&2
  exit 2
fi

set +e
phpcs --standard="$STANDARD" --extensions=php --report=json -- "$TARGET"
STATUS=$?
set -e

# phpcs exits 0 (clean), 1 (findings), or 2 (fixable findings); >=3 indicates a tool error.
if [ "$STATUS" -ge 3 ]; then
  exit "$STATUS"
fi
