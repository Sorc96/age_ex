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
