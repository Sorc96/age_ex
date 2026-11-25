#!/bin/sh
# Makes the SOPS test files with the sops CLI. Run it from this directory.
# The keys are test keys only. They protect no real data.
set -eu
[ -f key1.txt ] || age-keygen -o key1.txt 2>/dev/null
[ -f key2.txt ] || age-keygen -o key2.txt 2>/dev/null
[ -f other.txt ] || age-keygen -o other.txt 2>/dev/null
R1=$(age-keygen -y key1.txt)
R2=$(age-keygen -y key2.txt)

printf 'import Config\n\nconfig :demo, secret: "s3cret", port: 4001\n' > config.exs
: > empty.txt
head -c 200000 /dev/urandom > large.bin

enc() { sops --config /dev/null encrypt --input-type binary --output-type json --age "$R1,$R2" "$1" > "$2"; }
enc config.exs config.exs.sops
enc empty.txt empty.sops
enc large.bin large.sops
sha256sum large.bin | cut -d' ' -f1 > large.sha256
rm large.bin

# A normal SOPS tree file, which the binary-format reader must refuse.
printf 'secret: value\n' > tree.yaml
sops --config /dev/null encrypt --age "$R1" tree.yaml > tree.sops.yaml
rm tree.yaml

# Check each file against sops itself.
for f in config.exs.sops empty.sops large.sops; do
  SOPS_AGE_KEY_FILE=key1.txt sops decrypt --input-type json --output-type binary "$f" | sha256sum
done
