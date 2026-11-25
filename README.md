# AgeEx

The [age v1](https://age-encryption.org/v1) file format with X25519 keys, in
pure Elixir. It uses only OTP `:crypto` (OTP 25 or later) and has no
dependencies. Files work with the `age` and `rage` tools in both directions,
binary or ASCII-armored.

Not supported: passphrases (scrypt), SSH keys, post-quantum keys, plugins.
All data stays in memory.

## Installation

```elixir
def deps do
  [{:age_ex, git: "git@gitlab.vmin.cz:vm/age_ex.git", tag: "v0.1.0"}]
end
```

On a laptop, `mix deps.get` uses your SSH key. A CI job has no SSH key for
GitLab, so let git use the job token for this one job. Put this in the job, or
in the top-level `variables:` of the project's `.gitlab-ci.yml`:

```yaml
variables:
  GIT_CONFIG_COUNT: "1"
  GIT_CONFIG_KEY_0: "url.https://gitlab-ci-token:${CI_JOB_TOKEN}@gitlab.vmin.cz/.insteadOf"
  GIT_CONFIG_VALUE_0: "git@gitlab.vmin.cz:"
```

Do not use `git config --global` for this. The runner uses the shell
executor, so a global setting stays for every later job.

The job token can read `vm/age_ex` only if the project allows it. In
`vm/age_ex`, go to Settings > CI/CD > Job token permissions, and add the
`vm` group.

## Usage

```elixir
%{identity: identity, recipient: recipient} = AgeEx.generate_identity()

{:ok, file} = AgeEx.encrypt("secret", [recipient, "age1..."], armor: true)
{:ok, "secret"} = AgeEx.decrypt(file, identity)

# A key file from age-keygen, with its comment lines
{:ok, identities} = AgeEx.parse_identities(File.read!("key.txt"))
{:ok, plaintext} = AgeEx.decrypt(File.read!("data.age"), identities)
```

Errors are `{:error, reason}`. The decrypt reasons are `:armor_failure`,
`:header_failure`, `:no_match`, `:hmac_failure` and `:payload_failure`.
`decrypt/2` returns no plaintext unless the whole file authenticates.

## SOPS binary-format files

`AgeEx.Sops.decrypt/2` decrypts a file that `sops encrypt --input-type binary`
makes, with age keys. It checks the SOPS MAC. It does not support SOPS tree
files (YAML, JSON with many values) or key groups. Use the `sops` CLI to make
and edit the files.

`AgeEx.Sops.ConfigProvider` loads such a file as Elixir config at release boot.
The plaintext stays in memory:

```elixir
releases: [
  my_app: [
    config_providers: [
      {AgeEx.Sops.ConfigProvider,
       path: {:system, "RELEASE_ROOT", "/deploy/my.server/extra_config.exs"},
       identity_file: "/etc/my_app/age.key"}
    ]
  ]
]
```

## Tests

```sh
mix test
```

- `test/cctv_test.exs` runs the [C2SP age test vectors](https://github.com/C2SP/CCTV/tree/main/age)
  in `test/fixtures/cctv`. It uses 104 of the 147 vectors. The other 43 are for
  passphrase or post-quantum keys only.
- `test/sops_test.exs` uses files from the `sops` CLI and test keys in
  `test/fixtures/sops`. `generate.sh` there makes them again. It also checks
  tampered files and the config provider.
- `test/age_ex_test.exs` checks round trips, and interop with the `age` CLI in
  both directions. The CLI tests run only when `age` and `age-keygen` are on
  the `PATH`.

To update the vectors, copy `age/testdata` from the CCTV repository into
`test/fixtures/cctv`. Then change the commit in `test/cctv_test.exs`.
