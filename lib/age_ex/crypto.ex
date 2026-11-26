defmodule AgeEx.Crypto do
  @moduledoc false
  # Primitives that more than one part of age uses.

  @doc "HKDF-SHA256 (RFC 5869) for a 32-byte output."
  @spec hkdf(binary(), binary(), iodata()) :: binary()
  def hkdf(ikm, salt, info), do: hkdf_expand(hkdf_extract(salt, ikm), info, 32)

  @spec hkdf_extract(binary(), iodata()) :: binary()
  def hkdf_extract(salt, ikm), do: :crypto.mac(:hmac, :sha256, salt, ikm)

  # One HMAC block gives at most 32 bytes, which is all that age needs.
  @spec hkdf_expand(binary(), iodata(), 1..32) :: binary()
  def hkdf_expand(prk, info, length) when length in 1..32 do
    binary_part(:crypto.mac(:hmac, :sha256, prk, [info, 1]), 0, length)
  end

  @doc "ChaCha20-Poly1305 with no additional data. The result ends with the 16-byte tag."
  @spec seal(binary(), binary(), binary()) :: binary()
  def seal(key, nonce, plaintext) do
    {ciphertext, tag} =
      :crypto.crypto_one_time_aead(:chacha20_poly1305, key, nonce, plaintext, <<>>, true)

    ciphertext <> tag
  end

  @doc "Opens the result of `seal/3`."
  @spec open(binary(), binary(), binary()) :: {:ok, binary()} | :error
  def open(key, nonce, sealed) when byte_size(sealed) >= 16 do
    size = byte_size(sealed) - 16
    <<ciphertext::binary-size(^size), tag::binary>> = sealed

    case :crypto.crypto_one_time_aead(
           :chacha20_poly1305,
           key,
           nonce,
           ciphertext,
           <<>>,
           tag,
           false
         ) do
      :error -> :error
      plaintext -> {:ok, plaintext}
    end
  end

  def open(_key, _nonce, _sealed), do: :error

  @doc """
  Wraps the file key as the X25519 and piv-p256 types do: HKDF-SHA256 of the
  shared secret gives the key, and ChaCha20-Poly1305 seals with a zero nonce.
  The salt is the ephemeral share, then the recipient.
  """
  @spec seal_file_key(binary(), binary(), String.t(), binary()) :: binary()
  def seal_file_key(shared, salt, label, file_key),
    do: seal(hkdf(shared, salt, label), <<0::96>>, file_key)

  @doc "Opens the result of `seal_file_key/4`."
  @spec open_file_key(binary(), binary(), String.t(), binary()) :: {:ok, binary()} | :error
  def open_file_key(shared, salt, label, body),
    do: open(hkdf(shared, salt, label), <<0::96>>, body)

  @doc "The X25519 public key of a 32-byte secret."
  @spec x25519_public(binary()) :: binary()
  def x25519_public(secret) do
    {public, _secret} = :crypto.generate_key(:ecdh, :x25519, secret)
    public
  end

  @doc """
  The X25519 shared secret. A low-order point gives an all-zero secret. age
  rejects it, and OpenSSL can raise for it before we see the result.
  """
  @spec x25519(binary(), binary()) :: {:ok, binary()} | :error
  def x25519(secret, public) do
    case :crypto.compute_key(:ecdh, public, secret, :x25519) do
      <<0::256>> -> :error
      shared -> {:ok, shared}
    end
  rescue
    _ in [ArgumentError, ErlangError] -> :error
  end
end
