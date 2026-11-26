defmodule AgeEx do
  @moduledoc """
  The [age v1](https://age-encryption.org/v1) file format with X25519 keys, in pure Elixir.

  It uses only OTP `:crypto`. Files work with the `age` and `rage` tools in both
  directions, binary or ASCII-armored.

  Two key types work: X25519 (`age1...`) and the hybrid post-quantum
  ML-KEM-768 + X25519 type (`age1pq1...`). The post-quantum type needs OpenSSL
  3.5 or later in OTP. Without it, the operations that need ML-KEM return
  `{:error, :unsupported}`.

  Not supported: passphrases (scrypt), SSH keys, plugins. All data stays in
  memory.

  ## Example

      %{identity: identity, recipient: recipient} = AgeEx.generate_identity()
      {:ok, ciphertext} = AgeEx.encrypt("secret", recipient)
      {:ok, "secret"} = AgeEx.decrypt(ciphertext, identity)
  """

  alias AgeEx.{Armor, Bech32, Header, MLKEM768X25519, Payload, X25519}

  @typedoc "A private key: `AGE-SECRET-KEY-1...` or `AGE-SECRET-KEY-PQ-1...`."
  @type identity :: String.t()

  @typedoc "A public key: `age1...` or `age1pq1...`."
  @type recipient :: String.t()

  @typedoc """
  Why an operation failed. The decrypt reasons match the classes of the
  [C2SP age test vectors](https://github.com/C2SP/CCTV/tree/main/age).
  """
  @type error ::
          :invalid_identity
          | :invalid_recipient
          | :no_recipients
          | :incompatible_recipients
          | :unsupported
          | :armor_failure
          | :header_failure
          | :no_match
          | :hmac_failure
          | :payload_failure

  # {type module, identity HRP, recipient HRP, recipient key size}. Both
  # identity keys are 32 bytes.
  @types [
    {X25519, "AGE-SECRET-KEY-", "age", 32},
    {MLKEM768X25519, "AGE-SECRET-KEY-PQ-", "age1pq", 1216}
  ]

  @doc """
  Generates a new key pair.

  ## Options

    * `:post_quantum` - when `true`, makes a hybrid ML-KEM-768 + X25519 key, as
      `age-keygen -pq` does. Defaults to `false`.
  """
  @spec generate_identity(keyword()) :: %{identity: identity(), recipient: recipient()}
  def generate_identity(opts \\ []) do
    type = if Keyword.get(opts, :post_quantum, false), do: MLKEM768X25519, else: X25519
    key = {type, :crypto.strong_rand_bytes(32)}
    %{identity: encode_identity(key), recipient: encode_recipient(public_key(key))}
  end

  @doc "Returns the recipient (public key) of an identity."
  @spec recipient(identity()) :: {:ok, recipient()} | {:error, :invalid_identity}
  def recipient(identity) do
    with {:ok, key} <- parse_identity(identity) do
      {:ok, encode_recipient(public_key(key))}
    end
  end

  @doc """
  Reads the identities from the text of a key file, as `age-keygen` writes it.

  Empty lines and lines that start with `#` are skipped. Every other line must
  be an identity: X25519 (`age-keygen`) or post-quantum (`age-keygen -pq`).
  """
  @spec parse_identities(String.t()) :: {:ok, [identity()]} | {:error, :invalid_identity}
  def parse_identities(text) when is_binary(text) do
    lines =
      text
      |> String.split("\n")
      |> Enum.map(&String.trim/1)
      |> Enum.reject(&(&1 == "" or String.starts_with?(&1, "#")))

    with {:ok, [_ | _]} <- traverse(lines, &parse_identity/1) do
      {:ok, lines}
    else
      _ -> {:error, :invalid_identity}
    end
  end

  @doc """
  Encrypts `plaintext` to one recipient or a list of them.

  Post-quantum and X25519 recipients cannot be mixed, because the file would
  then have no protection against quantum computers. The `age` CLI refuses
  this too.

  ## Options

    * `:armor` - when `true`, returns ASCII-armored text. Defaults to `false`.
  """
  @spec encrypt(iodata(), recipient() | [recipient()], keyword()) ::
          {:ok, binary()} | {:error, error()}
  def encrypt(plaintext, recipients, opts \\ []) do
    file_key = :crypto.strong_rand_bytes(16)

    with {:ok, [_ | _] = keys} <- traverse(List.wrap(recipients), &parse_recipient/1),
         :ok <- check_compatible(keys),
         {:ok, stanzas} <- traverse(keys, fn {type, key} -> type.wrap(file_key, key) end) do
      ciphertext =
        Header.encode(stanzas, file_key) <>
          Payload.encrypt(file_key, IO.iodata_to_binary(plaintext))

      {:ok, if(Keyword.get(opts, :armor, false), do: Armor.encode(ciphertext), else: ciphertext)}
    else
      {:ok, []} -> {:error, :no_recipients}
      error -> error
    end
  end

  @doc """
  Decrypts an age file with one identity or a list of them.

  Accepts binary and ASCII-armored files. Nothing is returned unless the whole
  file decrypts and authenticates.
  """
  @spec decrypt(binary(), identity() | [identity()]) :: {:ok, binary()} | {:error, error()}
  def decrypt(ciphertext, identities) when is_binary(ciphertext) do
    with {:ok, [_ | _] = keys} <- traverse(List.wrap(identities), &parse_identity/1),
         {:ok, ciphertext} <- dearmor(ciphertext),
         {:ok, header, payload} <- Header.parse(ciphertext),
         {:ok, file_key} <- unwrap(header.stanzas, keys),
         :ok <- Header.verify_mac(header, file_key) do
      Payload.decrypt(file_key, payload)
    else
      {:ok, []} -> {:error, :invalid_identity}
      error -> error
    end
  end

  # A FunctionClauseError would show the identities in its arguments.
  def decrypt(_ciphertext, _identities),
    do: raise(ArgumentError, "the ciphertext must be a binary")

  defp dearmor(ciphertext) do
    if Armor.armored?(ciphertext), do: Armor.decode(ciphertext), else: {:ok, ciphertext}
  end

  defp check_compatible(keys) do
    case keys |> Enum.map(&elem(&1, 0)) |> Enum.uniq() do
      [_type] -> :ok
      _ -> {:error, :incompatible_recipients}
    end
  end

  # An scrypt stanza must be the only stanza in the header. If no identity
  # matches and one identity needs ML-KEM that OTP does not have, the result
  # is :unsupported, so that the user sees the real cause.
  defp unwrap(stanzas, keys) do
    if length(stanzas) > 1 and Enum.any?(stanzas, &(&1.type == "scrypt")) do
      {:error, :header_failure}
    else
      Enum.reduce_while(keys, {:error, :no_match}, fn {type, key}, acc ->
        case type.unwrap(stanzas, key) do
          :no_match -> {:cont, acc}
          {:error, :unsupported} = error -> {:cont, error}
          result -> {:halt, result}
        end
      end)
    end
  end

  defp public_key({type, key}), do: {type, type.public_key(key)}

  for {type, identity_hrp, recipient_hrp, size} <- @types do
    defp parse_identity_key(unquote(identity_hrp), <<_::binary-32>> = key),
      do: {:ok, {unquote(type), key}}

    defp parse_recipient_key(unquote(recipient_hrp), <<_::binary-size(unquote(size))>> = key),
      do: {:ok, {unquote(type), key}}

    defp encode_identity({unquote(type), key}),
      do: unquote(String.downcase(identity_hrp)) |> Bech32.encode(key) |> String.upcase()

    defp encode_recipient({unquote(type), key}), do: Bech32.encode(unquote(recipient_hrp), key)
  end

  defp parse_identity_key(_hrp, _key), do: {:error, :invalid_identity}
  defp parse_recipient_key(_hrp, _key), do: {:error, :invalid_recipient}

  defp parse_identity(string) when is_binary(string) do
    case Bech32.decode(string) do
      {:ok, hrp, key} -> parse_identity_key(hrp, key)
      :error -> {:error, :invalid_identity}
    end
  end

  defp parse_identity(_other), do: {:error, :invalid_identity}

  defp parse_recipient(string) when is_binary(string) do
    case Bech32.decode(string) do
      {:ok, hrp, key} -> parse_recipient_key(hrp, key)
      :error -> {:error, :invalid_recipient}
    end
  end

  defp parse_recipient(_other), do: {:error, :invalid_recipient}

  defp traverse(list, fun) do
    list
    |> Enum.reduce_while({:ok, []}, fn item, {:ok, acc} ->
      case fun.(item) do
        {:ok, value} -> {:cont, {:ok, [value | acc]}}
        error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, values} -> {:ok, Enum.reverse(values)}
      error -> error
    end
  end
end
