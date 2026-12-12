#!/usr/bin/env bash
# Refuses a cross build whose AWS-LC was compiled without the flag Cross.toml
# sets. The compiler in cross's musl images gets the builtin memcmp wrong, and
# a build that lost the flag still links and runs, so nothing else would say.
# The cc crate prints the CFLAGS it read while the build script of aws-lc-sys
# runs, and it puts them on every compiler call. cargo keeps that output next
# to the build, which is where this looks for the flag.
set -euo pipefail
shopt -s nullglob

target="${1:?usage: check-memcmp-flag.sh <target>}"
build="target/${target}/release/build"

# cargo up to 1.99 keeps the output in aws-lc-sys-<hash>/output, cargo 1.100
# and later in aws-lc-sys/<hash>/run/stdout.
outputs=("$build"/aws-lc-sys-*/output "$build"/aws-lc-sys/*/run/stdout)
if [ "${#outputs[@]}" -eq 0 ]; then
  echo "::error::no build output of aws-lc-sys under ${build}"
  exit 1
fi

for output in "${outputs[@]}"; do
  if ! grep -q -- '-fno-builtin-memcmp' "$output"; then
    echo "::error::AWS-LC was built without -fno-builtin-memcmp: ${output}"
    exit 1
  fi
done
