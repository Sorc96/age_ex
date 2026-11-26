defmodule AgeEx.MLKEM768X25519 do
  @moduledoc false
  # The age mlkem768x25519 recipient type: HPKE (RFC 9180) base mode with the
  # MLKEM768-X25519 hybrid KEM (X-Wing), HKDF-SHA256 and ChaCha20-Poly1305.
  # The key is the 32-byte seed on the identity side, and the 1184-byte ML-KEM
  # key and the 32-byte X25519 key on the recipient side.
  #
  # ML-KEM needs OTP 28.1 or later, linked to OpenSSL 3.5 or later.

  alias AgeEx.{Crypto, Header, MLKEM}

  @type_name "mlkem768x25519"
  @info "age-encryption.org/mlkem768x25519"
  # The X-Wing label "\.//^\".
  @label <<0x5C, 0x2E, 0x2F, 0x2F, 0x5E, 0x5C>>
  # KEM MLKEM768-X25519, KDF HKDF-SHA256, AEAD ChaCha20Poly1305.
  @suite_id <<"HPKE", 0x647A::16, 0x0001::16, 0x0003::16>>

  @spec public_key(binary()) :: binary()
  def public_key(seed) do
    {ek, _dk, _secret, public} = expand(seed)
    ek <> public
  end

  @spec wrap(binary(), binary()) ::
          {:ok, Header.stanza()} | {:error, :invalid_recipient | :unsupported}
  def wrap(file_key, <<ek::binary-1184, public::binary-32>>) do
    with :ok <- check_support(),
         {:ok, {ss_pq, ct_pq}} <- encapsulate(ek),
         {share, ephemeral} = :crypto.generate_key(:ecdh, :x25519),
         {:ok, ss_t} <- Crypto.x25519(ephemeral, public) do
      {key, nonce} = key_schedule(combine(ss_pq, ss_t, share, public))

      {wrapped, tag} =
        :crypto.crypto_one_time_aead(:chacha20_poly1305, key, nonce, file_key, <<>>, true)

      {:ok, %{type: @type_name, args: [Header.encode_b64(ct_pq <> share)], body: wrapped <> tag}}
    else
      {:error, :unsupported} = error -> error
      :error -> {:error, :invalid_recipient}
    end
  end

  # Stanzas of other types are skipped. A malformed stanza of this type stops
  # the decrypt. The keys come from the seed only when a stanza needs them.
  @spec unwrap([Header.stanza()], binary()) ::
          {:ok, binary()} | :no_match | {:error, :header_failure | :unsupported}
  def unwrap(stanzas, seed) do
    case for(%{type: @type_name} = stanza <- stanzas, do: stanza) do
      [] ->
        :no_match

      ours ->
        with :ok <- check_support() do
          keys = expand(seed)

          Enum.reduce_while(ours, :no_match, fn stanza, :no_match ->
            case unwrap_one(stanza, keys) do
              :no_match -> {:cont, :no_match}
              result -> {:halt, result}
            end
          end)
        end
    end
  end

  # The body must be 32 bytes before it is decrypted, against partitioning
  # oracle attacks.
  defp unwrap_one(%{args: [enc], body: <<wrapped::binary-16, tag::binary-16>>}, keys) do
    {_ek, dk, secret, public} = keys

    with {:ok, <<ct_pq::binary-1088, share::binary-32>>} <- Header.decode_b64(enc),
         {:ok, ss_t} <- Crypto.x25519(secret, share) do
      ss_pq = :crypto.decapsulate_key(:mlkem768, dk, ct_pq)
      {key, nonce} = key_schedule(combine(ss_pq, ss_t, share, public))

      case :crypto.crypto_one_time_aead(:chacha20_poly1305, key, nonce, wrapped, <<>>, tag, false) do
        :error -> :no_match
        file_key -> {:ok, file_key}
      end
    else
      _ -> {:error, :header_failure}
    end
  end

  defp unwrap_one(_stanza, _keys), do: {:error, :header_failure}

  # The seed expands with SHAKE256 to the ML-KEM seed (d, z) and the X25519 secret.
  defp expand(seed) do
    <<d::binary-32, z::binary-32, secret::binary-32>> = :crypto.hash_xof(:shake256, seed, 96 * 8)
    {ek, dk} = MLKEM.key_gen(d, z)
    {ek, dk, secret, Crypto.x25519_public(secret)}
  end

  # OpenSSL refuses an encapsulation key that is not valid.
  defp encapsulate(ek) do
    {:ok, :crypto.encapsulate_key(:mlkem768, ek)}
  rescue
    _ in [ArgumentError, ErlangError] -> :error
  end

  defp combine(ss_pq, ss_t, share, public) do
    :crypto.hash(:sha3_256, [ss_pq, ss_t, share, public, @label])
  end

  # The RFC 9180 key schedule in base mode, with an empty PSK. The sequence
  # number is 0, so the nonce is the base nonce.
  defp key_schedule(shared_secret) do
    psk_id_hash = labeled_extract("", "psk_id_hash", "")
    info_hash = labeled_extract("", "info_hash", @info)
    context = [0, psk_id_hash, info_hash]
    secret = labeled_extract(shared_secret, "secret", "")

    {labeled_expand(secret, "key", context, 32),
     labeled_expand(secret, "base_nonce", context, 12)}
  end

  defp labeled_extract(salt, label, ikm) do
    Crypto.hkdf_extract(salt, ["HPKE-v1", @suite_id, label, ikm])
  end

  defp labeled_expand(prk, label, info, length) do
    Crypto.hkdf_expand(prk, [<<length::16>>, "HPKE-v1", @suite_id, label, info], length)
  end

  defp check_support do
    if :mlkem768 in :crypto.supports(:kems), do: :ok, else: {:error, :unsupported}
  end
end
