defmodule AgeEx.X25519 do
  @moduledoc false
  # The age X25519 recipient type. The key is the 32-byte secret on the
  # identity side and the 32-byte public key on the recipient side.

  alias AgeEx.{Crypto, Header}

  @label "age-encryption.org/v1/X25519"

  @spec public_key(binary()) :: binary()
  def public_key(secret), do: Crypto.x25519_public(secret)

  @spec wrap(binary(), binary()) :: {:ok, Header.stanza()} | {:error, :invalid_recipient}
  def wrap(file_key, public) do
    {share, ephemeral} = :crypto.generate_key(:ecdh, :x25519)

    case Crypto.x25519(ephemeral, public) do
      {:ok, shared} ->
        key = Crypto.hkdf(shared, share <> public, @label)

        {wrapped, tag} =
          :crypto.crypto_one_time_aead(:chacha20_poly1305, key, <<0::96>>, file_key, <<>>, true)

        {:ok, %{type: "X25519", args: [Header.encode_b64(share)], body: wrapped <> tag}}

      :error ->
        {:error, :invalid_recipient}
    end
  end

  # Stanzas of other types are skipped. A malformed X25519 stanza stops the decrypt.
  @spec unwrap([Header.stanza()], binary()) ::
          {:ok, binary()} | :no_match | {:error, :header_failure}
  def unwrap(stanzas, secret) do
    public = public_key(secret)

    Enum.reduce_while(stanzas, :no_match, fn
      %{type: "X25519"} = stanza, :no_match ->
        case unwrap_one(stanza, secret, public) do
          :no_match -> {:cont, :no_match}
          result -> {:halt, result}
        end

      _other, :no_match ->
        {:cont, :no_match}
    end)
  end

  defp unwrap_one(
         %{args: [share], body: <<wrapped::binary-size(16), tag::binary-size(16)>>},
         secret,
         public
       ) do
    with {:ok, <<_::binary-size(32)>> = share} <- Header.decode_b64(share),
         {:ok, shared} <- Crypto.x25519(secret, share) do
      key = Crypto.hkdf(shared, share <> public, @label)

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

  defp unwrap_one(_stanza, _secret, _public), do: {:error, :header_failure}
end
