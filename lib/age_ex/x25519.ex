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
        body = Crypto.seal_file_key(shared, share <> public, @label, file_key)
        {:ok, %{type: "X25519", args: [Header.encode_b64(share)], body: body}}

      :error ->
        {:error, :invalid_recipient}
    end
  end

  # Stanzas of other types are skipped. A malformed X25519 stanza stops the decrypt.
  @spec unwrap([Header.stanza()], binary()) ::
          {:ok, binary()} | :no_match | {:error, :header_failure}
  def unwrap(stanzas, secret) do
    public = public_key(secret)

    Enum.find_value(stanzas, :no_match, fn
      %{type: "X25519"} = stanza -> unwrap_one(stanza, secret, public)
      _other -> nil
    end)
  end

  # Gives nil when the stanza is not for this key.
  defp unwrap_one(%{args: [share], body: <<_::binary-32>> = body}, secret, public) do
    with {:ok, <<_::binary-32>> = share} <- Header.decode_b64(share),
         {:ok, shared} <- Crypto.x25519(secret, share) do
      case Crypto.open_file_key(shared, share <> public, @label, body) do
        {:ok, file_key} -> {:ok, file_key}
        :error -> nil
      end
    else
      _ -> {:error, :header_failure}
    end
  end

  defp unwrap_one(_stanza, _secret, _public), do: {:error, :header_failure}
end
