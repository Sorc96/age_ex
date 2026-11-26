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

    * `:path` - the encrypted config file. Required.
    * `:identity_file` - an age key file, as `age-keygen` writes it. Required.

  Both accept a path or `{:system, "VAR", "/suffix"}`. Other options go to
  `Config.Reader.eval!/3`, for example `:env` and `:target`.

  The boot stops with an error if the file does not decrypt. The error never
  contains the plaintext or the key.
  """

  @behaviour Config.Provider

  @impl true
  def init(opts) when is_list(opts) do
    {path, opts} = Keyword.pop!(opts, :path)
    {identity_file, opts} = Keyword.pop!(opts, :identity_file)
    Config.Provider.validate_config_path!(path)
    Config.Provider.validate_config_path!(identity_file)
    %{path: path, identity_file: identity_file, reader_opts: opts}
  end

  @impl true
  def load(config, %{path: path, identity_file: identity_file, reader_opts: reader_opts}) do
    path = Config.Provider.resolve_config_path!(path)
    identity_file = Config.Provider.resolve_config_path!(identity_file)

    with {:ok, identities} <- read_identities(identity_file),
         {:ok, document} <- read(path),
         {:ok, contents} <- AgeEx.Sops.decrypt(document, identities) do
      Config.Reader.merge(config, Config.Reader.eval!(path, contents, reader_opts))
    else
      {:error, reason} ->
        raise "#{inspect(__MODULE__)} could not load #{path}: #{inspect(reason)}"
    end
  end

  defp read_identities(identity_file) do
    case File.read(identity_file) do
      {:ok, text} -> AgeEx.parse_identities(text)
      {:error, reason} -> {:error, {:identity_file, identity_file, reason}}
    end
  end

  defp read(path) do
    case File.read(path) do
      {:ok, document} -> {:ok, document}
      {:error, reason} -> {:error, {:file, reason}}
    end
  end
end
