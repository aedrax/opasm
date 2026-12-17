#!/usr/bin/env bash
# Checks that a finished opasm can assemble, execute, and give up on input that
# Keystone never finishes.
#
#   smoke-test.sh <command that starts opasm>
set -euo pipefail

output=$(printf 'mov rax, 5\nadd rax, 2\n]\n? $rax\n' | "$@")
echo "$output"
grep -q '^Decimal *7' <<< "$output"
grep -q 'Keystone got stuck' <<< "$output"
