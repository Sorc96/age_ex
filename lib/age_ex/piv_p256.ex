defmodule AgeEx.PIVP256 do
  @moduledoc false
  # The piv-p256 recipient type of age-plugin-yubikey: P-256 ECDH, HKDF-SHA256
  # and ChaCha20-Poly1305. The key is the 33-byte compressed SEC-1 point on the
  # recipient side. Only encryption works: the private key stays in the
  # YubiKey, and decryption needs age-plugin-yubikey.

  alias AgeEx.{Crypto, Header}

  @label "piv-p256"

  @spec wrap(binary(), binary()) :: {:ok, Header.stanza()} | {:error, :invalid_recipient}
  def wrap(file_key, public) do
    {<<4, x::binary-32, y::binary-32>>, ephemeral} = :crypto.generate_key(:ecdh, :secp256r1)
    share = compress(x, y)

    case ecdh(ephemeral, public) do
      {:ok, shared} ->
        key = Crypto.hkdf(shared, share <> public, @label)
        body = Crypto.seal(key, <<0::96>>, file_key)
        tag = binary_part(:crypto.hash(:sha256, public), 0, 4)

        {:ok,
         %{type: @label, args: [Header.encode_b64(tag), Header.encode_b64(share)], body: body}}

      :error ->
        {:error, :invalid_recipient}
    end
  end

  defp compress(x, y), do: <<2 + rem(:binary.last(y), 2), x::binary>>

  # OpenSSL refuses a point that is not on the curve.
  defp ecdh(secret, public) do
    {:ok, :crypto.compute_key(:ecdh, public, secret, :secp256r1)}
  rescue
    _ in [ArgumentError, ErlangError] -> :error
  end
end
