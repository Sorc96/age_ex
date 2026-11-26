# The CLI tests run only when the age tools are on the PATH. The post-quantum
# CLI tests also need age 1.3 or later.
age_version =
  with path when is_binary(path) <- System.find_executable("age"),
       true <- is_binary(System.find_executable("age-keygen")),
       {output, 0} <- System.cmd(path, ["--version"]),
       [major, minor] <- Regex.run(~r/(\d+)\.(\d+)/, output, capture: :all_but_first) do
    {String.to_integer(major), String.to_integer(minor)}
  else
    _ -> nil
  end

exclude =
  cond do
    age_version == nil -> [:age_cli, :age_cli_pq]
    age_version < {1, 3} -> [:age_cli_pq]
    true -> []
  end

# The YubiKey plugin tests also need age-plugin-yubikey, but no YubiKey.
exclude =
  if age_version != nil and is_binary(System.find_executable("age-plugin-yubikey")),
    do: exclude,
    else: [:age_plugin_yubikey | exclude]

ExUnit.start(exclude: exclude)
