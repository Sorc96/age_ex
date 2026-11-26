defmodule AgeEx do
  @moduledoc """
  The [age v1](https://age-encryption.org/v1) file format with X25519 keys, in pure Elixir.

  It uses only OTP `:crypto`. Files work with the `age` and `rage` tools in both
  directions, binary or ASCII-armored.

  Not supported: passphrases (scrypt), SSH keys, post-quantum keys, plugins. All
  data stays in memory.

  ## Example

      %{identity: identity, recipient: recipient} = AgeEx.generate_identity()
      {:ok, ciphertext} = AgeEx.encrypt("secret", recipient)
      {:ok, "secret"} = AgeEx.decrypt(ciphertext, identity)
  """

  alias AgeEx.{Armor, Bech32, Header, Payload}

  @typedoc "A private key: `AGE-SECRET-KEY-1...`."
  @type identity :: String.t()

  @typedoc "A public key: `age1...`."
  @type recipient :: String.t()

  @typedoc """
  Why an operation failed. The decrypt reasons match the classes of the
  [C2SP age test vectors](https://github.com/C2SP/CCTV/tree/main/age).
  """
  @type error ::
          :invalid_identity
          | :invalid_recipient
          | :no_recipients
          | :armor_failure
          | :header_failure
          | :no_match
          | :hmac_failure
          | :payload_failure

  @x25519_label "age-encryption.org/v1/X25519"

  @doc "Generates a new X25519 key pair."
  @spec generate_identity() :: %{identity: identity(), recipient: recipient()}
  def generate_identity do
    {public, secret} = :crypto.generate_key(:ecdh, :x25519)
    %{identity: encode_identity(secret), recipient: encode_recipient(public)}
  end

  @doc "Returns the recipient (public key) of an identity."
  @spec recipient(identity()) :: {:ok, recipient()} | {:error, :invalid_identity}
  def recipient(identity) do
    with {:ok, secret} <- parse_identity(identity) do
      {:ok, encode_recipient(public_key(secret))}
    end
  end

  @doc """
  Reads the identities from the text of a key file, as `age-keygen` writes it.

  Empty lines and lines that start with `#` are skipped. Every other line must
  be an X25519 identity.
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

  ## Options

    * `:armor` - when `true`, returns ASCII-armored text. Defaults to `false`.
  """
  @spec encrypt(iodata(), recipient() | [recipient()], keyword()) ::
          {:ok, binary()} | {:error, error()}
  def encrypt(plaintext, recipients, opts \\ []) do
    file_key = :crypto.strong_rand_bytes(16)

    with {:ok, [_ | _] = keys} <- traverse(List.wrap(recipients), &parse_recipient/1),
         {:ok, stanzas} <- traverse(keys, &wrap(file_key, &1)) do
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
    with {:ok, [_ | _] = secrets} <- traverse(List.wrap(identities), &parse_identity/1),
         {:ok, ciphertext} <- dearmor(ciphertext),
         {:ok, header, payload} <- Header.parse(ciphertext),
         {:ok, file_key} <- unwrap(header.stanzas, secrets),
         :ok <- Header.verify_mac(header, file_key) do
      Payload.decrypt(file_key, payload)
    else
      {:ok, []} -> {:error, :invalid_identity}
      error -> error
    end
  end

  @doc false
  # HKDF-SHA-256 (RFC 5869) for a 32-byte output, which needs one block only.
  @spec hkdf(binary(), binary(), binary()) :: binary()
  def hkdf(ikm, salt, info) do
    prk = :crypto.mac(:hmac, :sha256, salt, ikm)
    :crypto.mac(:hmac, :sha256, prk, [info, 1])
  end

  defp dearmor(ciphertext) do
    if Armor.armored?(ciphertext), do: Armor.decode(ciphertext), else: {:ok, ciphertext}
  end

  # An scrypt stanza must be the only stanza in the header.
  defp unwrap(stanzas, secrets) do
    if length(stanzas) > 1 and Enum.any?(stanzas, &(&1.type == "scrypt")) do
      {:error, :header_failure}
    else
      Enum.reduce_while(secrets, {:error, :no_match}, fn secret, no_match ->
        case unwrap_any(stanzas, secret) do
          :no_match -> {:cont, no_match}
          result -> {:halt, result}
        end
      end)
    end
  end

  # Stanzas of other types are skipped. A malformed X25519 stanza stops the decrypt.
  defp unwrap_any(stanzas, secret) do
    public = public_key(secret)

    Enum.reduce_while(stanzas, :no_match, fn
      %{type: "X25519"} = stanza, :no_match ->
        case unwrap_x25519(stanza, secret, public) do
          :no_match -> {:cont, :no_match}
          result -> {:halt, result}
        end

      _other, :no_match ->
        {:cont, :no_match}
    end)
  end

  defp unwrap_x25519(
         %{args: [share], body: <<wrapped::binary-size(16), tag::binary-size(16)>>},
         secret,
         public
       ) do
    with {:ok, <<_::binary-size(32)>> = share} <- Header.decode_b64(share),
         {:ok, shared} <- x25519(secret, share) do
      key = hkdf(shared, share <> public, @x25519_label)

      case :crypto.crypto_one_time_aead(
             :chacha20_poly1305,
             key,
             <<0::96>>,
             wrapped,
             <<>>,
             tag,
             false
           ) do
        :error -> :no_match
        file_key -> {:ok, file_key}
      end
    else
      _ -> {:error, :header_failure}
    end
  end

  defp unwrap_x25519(_stanza, _secret, _public), do: {:error, :header_failure}

  defp wrap(file_key, public) do
    {share, ephemeral} = :crypto.generate_key(:ecdh, :x25519)

    case x25519(ephemeral, public) do
      {:ok, shared} ->
        key = hkdf(shared, share <> public, @x25519_label)

        {wrapped, tag} =
          :crypto.crypto_one_time_aead(:chacha20_poly1305, key, <<0::96>>, file_key, <<>>, true)

        {:ok, %{type: "X25519", args: [Header.encode_b64(share)], body: wrapped <> tag}}

      :error ->
        {:error, :invalid_recipient}
    end
  end

  # A low-order point gives an all-zero shared secret. age rejects it, and
  # OpenSSL can raise for it before we see the result.
  defp x25519(secret, public) do
    case :crypto.compute_key(:ecdh, public, secret, :x25519) do
      <<0::256>> -> :error
      shared -> {:ok, shared}
    end
  rescue
    _ in [ArgumentError, ErlangError] -> :error
  end

  defp public_key(secret) do
    {public, _secret} = :crypto.generate_key(:ecdh, :x25519, secret)
    public
  end

  defp parse_identity(string) when is_binary(string) do
    case Bech32.decode(string) do
      {:ok, "AGE-SECRET-KEY-", <<_::binary-size(32)>> = secret} -> {:ok, secret}
      _ -> {:error, :invalid_identity}
    end
  end

  defp parse_identity(_other), do: {:error, :invalid_identity}

  defp parse_recipient(string) when is_binary(string) do
    case Bech32.decode(string) do
      {:ok, "age", <<_::binary-size(32)>> = public} -> {:ok, public}
      _ -> {:error, :invalid_recipient}
    end
  end

  defp parse_recipient(_other), do: {:error, :invalid_recipient}

  defp encode_identity(secret), do: "age-secret-key-" |> Bech32.encode(secret) |> String.upcase()
  defp encode_recipient(public), do: Bech32.encode("age", public)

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
