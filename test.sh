#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
make -C hash
make -C cipher
root="$(pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
printf 'Hello, Crypto++!\n' > test.txt
echo '=== SHA-256 ==='
echo '$ ./hash/hash test.txt'
actual="$("$root/hash/hash" test.txt)"
printf '%s\n' "$actual"
echo '$ sha256sum test.txt'
sha256sum test.txt
expected="$(sha256sum test.txt | cut -d ' ' -f1)"
test "$actual" = "$expected"
echo 'SHA-256: OK'
echo
echo '=== AES-256-CBC ==='
echo '$ ./cipher/cipher -e test.txt encrypted.bin DemoPass123'
"$root/cipher/cipher" -e test.txt encrypted.bin DemoPass123
echo '$ ./cipher/cipher -d encrypted.bin decrypted.txt DemoPass123'
"$root/cipher/cipher" -d encrypted.bin decrypted.txt DemoPass123
echo '$ cmp test.txt decrypted.txt && echo Files are identical'
cmp test.txt decrypted.txt && echo 'Files are identical'
sha256sum test.txt decrypted.txt
echo
echo '=== Additional checks ==='
printf '\x00\xff\x01\x80\n' > binary.dat
"$root/cipher/cipher" -e binary.dat binary.enc DemoPass123
"$root/cipher/cipher" -d binary.enc binary.dec DemoPass123
cmp binary.dat binary.dec
: > empty.dat
"$root/cipher/cipher" -e empty.dat empty.enc DemoPass123
"$root/cipher/cipher" -d empty.enc empty.dec DemoPass123
cmp empty.dat empty.dec
"$root/cipher/cipher" -e test.txt encrypted2.bin DemoPass123
if cmp -s encrypted.bin encrypted2.bin; then
    echo 'ERROR: identical ciphertext'; exit 1
fi
if "$root/cipher/cipher" -d encrypted.bin bad.txt wrong; then
    echo 'ERROR: wrong password accepted'; exit 1
fi
test ! -e bad.txt
cp encrypted.bin damaged.bin
printf '\x00' | dd of=damaged.bin bs=1 seek=0 conv=notrunc status=none
if "$root/cipher/cipher" -d damaged.bin bad.txt DemoPass123; then
    echo 'ERROR: damaged file accepted'; exit 1
fi
test ! -e bad.txt
echo 'All tests passed'
