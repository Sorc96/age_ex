defmodule AgeEx.Sops.ConfigProvider do
  @moduledoc """
  A release config provider for an Elixir config file that SOPS encrypts in the
  binary format. It works like `Config.Reader`, but it decrypts the file in
  memory first. The plaintext never goes to disk.

      releases: [
        my_app: [
          config_providers: [
            {AgeEx.Sops.ConfigProvider,
             path: {:system, "RELEASE_ROOT", "/deploy/my.server/extra_config.exs"},
             identity_file: "/etc/my_app/age.key"}
          ]
        ]
      ]

  ## Options

    * `:path` - the encrypted config file. Required. It accepts a path or
      `{:system, "VAR", "/suffix"}`.
    * `:identity_file` - an age key file, as `age-keygen` writes it. It accepts
      a path or `{:system, "VAR", "/suffix"}`.
    * `:identity_env` - the name of an environment variable that holds the
      text of an age key file, for example `"SOPS_AGE_KEY"`. The variable stays
      set after the boot, and OS processes that the app starts get it too.

  Give one of `:identity_file` and `:identity_env`. Other options go to
  `Config.Reader.eval!/3`, for example `:env` and `:target`.

  The boot stops with an error if the file does not decrypt. The error never
  contains the plaintext or the key.
  """

  @behaviour Config.Provider

  @impl true
  def init(opts) when is_list(opts) do
    {path, opts} = Keyword.pop!(opts, :path)
    {identity_file, opts} = Keyword.pop(opts, :identity_file)
    {identity_env, opts} = Keyword.pop(opts, :identity_env)
    Config.Provider.validate_config_path!(path)

    identity =
      case {identity_file, identity_env} do
        {nil, var} when is_binary(var) and var != "" ->
          {:env, var}

        {file, nil} when file != nil ->
          Config.Provider.validate_config_path!(file)
          {:file, file}

        _ ->
          raise ArgumentError,
                "give one of :identity_file and :identity_env, " <>
                  "got: #{inspect(identity_file: identity_file, identity_env: identity_env)}"
      end

    %{path: path, identity: identity, reader_opts: opts}
  end

  @impl true
  def load(config, %{path: path, identity: identity, reader_opts: reader_opts}) do
    path = Config.Provider.resolve_config_path!(path)

    with {:ok, identities} <- read_identities(identity),
         {:ok, document} <- read(path),
         {:ok, contents} <- AgeEx.Sops.decrypt(document, identities) do
      Config.Reader.merge(config, Config.Reader.eval!(path, contents, reader_opts))
    else
      {:error, reason} ->
        raise "#{inspect(__MODULE__)} could not load #{path}: #{inspect(reason)}"
    end
  end

  defp read_identities({:file, file}) do
    file = Config.Provider.resolve_config_path!(file)

    case File.read(file) do
      {:ok, text} -> AgeEx.parse_identities(text)
      {:error, reason} -> {:error, {:identity_file, file, reason}}
    end
  end

  defp read_identities({:env, var}) do
    case System.get_env(var) do
      text when text not in [nil, ""] -> AgeEx.parse_identities(text)
      _ -> {:error, {:identity_env, var, :not_set}}
    end
  end

  defp read(path) do
    case File.read(path) do
      {:ok, document} -> {:ok, document}
      {:error, reason} -> {:error, {:file, reason}}
    end
  end
end
