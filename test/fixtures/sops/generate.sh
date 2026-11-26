#!/bin/sh
# Makes the SOPS test files with the sops CLI. Run it from this directory.
# It makes all files again, so commit only the files you need to change.
# The keys are test keys only. They protect no real data.
set -eu
[ -f key1.txt ] || age-keygen -o key1.txt 2>/dev/null
[ -f key2.txt ] || age-keygen -o key2.txt 2>/dev/null
[ -f other.txt ] || age-keygen -o other.txt 2>/dev/null
R1=$(age-keygen -y key1.txt)
R2=$(age-keygen -y key2.txt)
# A post-quantum key. It needs age 1.3 or later.
[ -f pq.txt ] || age-keygen -pq -o pq.txt 2>/dev/null
RPQ=$(age-keygen -y pq.txt)

printf 'import Config\n\nconfig :demo, secret: "s3cret", port: 4001\n' > config.exs
: > empty.txt
head -c 200000 /dev/urandom > large.bin

enc() { sops --config /dev/null encrypt --input-type binary --output-type json --age "$R1,$R2" "$1" > "$2"; }
enc config.exs config.exs.sops
enc empty.txt empty.sops
enc large.bin large.sops
# Config files that fail. The errors must not show the secret.
printf 'import Config\n\nconfig :demo, secret: "s3cret" ,,\n' > syntax_error.exs
printf 'import Config\n\nconfig :demo, port: String.to_integer("s3cret")\n' > raise_error.exs
enc syntax_error.exs syntax_error.exs.sops
enc raise_error.exs raise_error.exs.sops
rm syntax_error.exs raise_error.exs
sops --config /dev/null encrypt --input-type binary --output-type json --age "$RPQ" config.exs > config.exs.pq.sops
sha256sum large.bin | cut -d' ' -f1 > large.sha256
rm large.bin

# A normal SOPS tree file, which the binary-format reader must refuse.
printf 'secret: value\n' > tree.yaml
sops --config /dev/null encrypt --age "$R1" tree.yaml > tree.sops.yaml
rm tree.yaml

# A JSON file with one "data" value that is not a string. It looks like the
# binary format, but the binary-format reader must refuse it.
printf '{"data": 5}\n' > number_data.json
sops --config /dev/null encrypt --age "$R1" number_data.json > number_data.sops.json
rm number_data.json

# Check each file against sops itself.
for f in config.exs.sops empty.sops large.sops; do
  SOPS_AGE_KEY_FILE=key1.txt sops decrypt --input-type json --output-type binary "$f" | sha256sum
done

# SOPS JSON tree files. The keys are not in sorted order on purpose: the MAC
# depends on the order of the values.
cat > tree.json <<'JSON'
{
  "name": "demo",
  "db": {"password": "s3cret", "port": 5432, "ratio": 0.25, "ssl": true, "empty": "", "none": null},
  "list": ["a", 2, ["b"], {"k": "v"}, false],
  "big": 1e21,
  "unicode": "žluťoučký kůň",
  "public_unencrypted": {"port": 4000, "small": 1e-7, "on": false, "list": [1.5, "x"]}
}
JSON
sops --config /dev/null encrypt --age "$R1" tree.json > tree.sops.json

# Only the values under "db" and "password" keys are encrypted, and the MAC
# covers only the encrypted values.
printf 'creation_rules:\n  - encrypted_regex: "^(db|password)$"\n    mac_only_encrypted: true\n' > regex.sops.yaml
sops --config regex.sops.yaml encrypt --age "$R1" --filename-override tree.json tree.json > regex.sops.json
rm regex.sops.yaml

# SOPS dotenv files. "\n" in a value is a newline.
cat > secrets.env <<'ENV'
# Database
DB_PASSWORD=s3cret
EMPTY=
MULTI="line 1\nline 2"
PORT_unencrypted=4000
UNICODE=žluťoučký kůň
ENV
sops --config /dev/null encrypt --age "$R1" secrets.env > secrets.sops.env
rm secrets.env

# The same file with each comment rule. A matching comment applies to the
# comments and the one value after it.
cat > comments.env <<'ENV'
# sops:public
HOST=example.com
PORT=4000
# sops:public
# This comment is after a matching comment.
DEBUG=false
# sops:secret
# This comment is after a matching comment.
TOKEN=t0ken
ENV
printf 'creation_rules:\n  - unencrypted_comment_regex: "sops:public"\n    mac_only_encrypted: true\n' > comments.sops.yaml
sops --config comments.sops.yaml encrypt --age "$R1" comments.env > unencrypted_comment.sops.env
printf 'creation_rules:\n  - encrypted_comment_regex: "sops:secret"\n' > comments.sops.yaml
sops --config comments.sops.yaml encrypt --age "$R1" comments.env > encrypted_comment.sops.env
rm comments.env comments.sops.yaml

for f in secrets.sops.env unencrypted_comment.sops.env encrypted_comment.sops.env; do
  SOPS_AGE_KEY_FILE=key1.txt sops decrypt --input-type dotenv "$f" > /dev/null && echo "$f ok"
done

# SOPS INI files. The keys before the first header go to the DEFAULT section.
cat > secrets.ini <<'INI'
; The name of the app
name = demo

; Database
[db]
password = s3cret
port: 5432
url = `postgres://host/db;sslmode=require`
padded = "  spaced  "
empty =
multi = """line 1
line 2"""
public_unencrypted = 4000

[unicode]
text = žluťoučký kůň
INI
sops --config /dev/null encrypt --age "$R1" secrets.ini > secrets.sops.ini
rm secrets.ini

# SOPS keeps the comment above a key after that key in its tree, so a comment
# rule applies the comment to the next key. A comment above a section header
# applies to the first key of the section.
cat > comments.ini <<'INI'
[server]
; sops:public
; A second line of the same comment.
host = example.com
port = 4000
; sops:secret
token = t0ken
key = k3y

; sops:public
[public]
url = https://example.com
INI
printf 'creation_rules:\n  - unencrypted_comment_regex: "sops:public"\n    mac_only_encrypted: true\n' > comments.sops.yaml
sops --config comments.sops.yaml encrypt --age "$R1" comments.ini > unencrypted_comment.sops.ini
printf 'creation_rules:\n  - encrypted_comment_regex: "sops:secret"\n' > comments.sops.yaml
sops --config comments.sops.yaml encrypt --age "$R1" comments.ini > encrypted_comment.sops.ini
rm comments.ini comments.sops.yaml

for f in secrets.sops.ini unencrypted_comment.sops.ini encrypted_comment.sops.ini; do
  SOPS_AGE_KEY_FILE=key1.txt sops decrypt --input-type ini "$f" > /dev/null && echo "$f ok"
done

SOPS_AGE_KEY_FILE=pq.txt sops decrypt --input-type json --output-type binary config.exs.pq.sops | sha256sum

for f in tree.sops.json regex.sops.json; do
  SOPS_AGE_KEY_FILE=key1.txt sops decrypt "$f" > /dev/null && echo "$f ok"
done
