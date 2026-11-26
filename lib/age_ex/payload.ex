defmodule AgeEx.Payload do
  @moduledoc false
  # The age payload: a 16-byte nonce, then ChaCha20-Poly1305 STREAM in 64 KiB
  # chunks. The chunk nonce is an 11-byte counter and a last-chunk flag. The
  # last chunk can be empty only when it is the only chunk.

  @chunk_size 64 * 1024
  @tag_size 16
  @sealed_chunk_size @chunk_size + @tag_size

  @spec encrypt(binary(), binary()) :: binary()
  def encrypt(file_key, plaintext) do
    nonce = :crypto.strong_rand_bytes(16)
    key = AgeEx.Crypto.hkdf(file_key, nonce, "payload")
    IO.iodata_to_binary([nonce | seal_chunks(key, plaintext, 0)])
  end

  # The C2SP test vectors count a missing or short nonce as a header failure.
  @spec decrypt(binary(), binary()) ::
          {:ok, binary()} | {:error, :header_failure | :payload_failure}
  def decrypt(file_key, <<nonce::binary-size(16), chunks::binary>>) do
    key = AgeEx.Crypto.hkdf(file_key, nonce, "payload")
    open_chunks(key, chunks, 0, [])
  end

  def decrypt(_file_key, _payload), do: {:error, :header_failure}

  defp seal_chunks(key, <<chunk::binary-size(@chunk_size), rest::binary>>, i) when rest != <<>>,
    do: [seal(key, chunk, i, false) | seal_chunks(key, rest, i + 1)]

  defp seal_chunks(key, last, i), do: [seal(key, last, i, true)]

  defp seal(key, chunk, i, last?) do
    {ciphertext, tag} =
      :crypto.crypto_one_time_aead(:chacha20_poly1305, key, nonce(i, last?), chunk, <<>>, true)

    [ciphertext, tag]
  end

  defp open_chunks(key, <<chunk::binary-size(@sealed_chunk_size), rest::binary>>, i, acc)
       when rest != <<>> do
    with {:ok, plain} <- open(key, chunk, i, false),
         do: open_chunks(key, rest, i + 1, [acc, plain])
  end

  defp open_chunks(key, last, i, acc) do
    case open(key, last, i, true) do
      {:ok, <<>>} when i > 0 -> {:error, :payload_failure}
      {:ok, plain} -> {:ok, IO.iodata_to_binary([acc, plain])}
      error -> error
    end
  end

  defp open(key, chunk, i, last?) when byte_size(chunk) >= @tag_size do
    size = byte_size(chunk) - @tag_size
    <<ciphertext::binary-size(^size), tag::binary>> = chunk

    case :crypto.crypto_one_time_aead(
           :chacha20_poly1305,
           key,
           nonce(i, last?),
           ciphertext,
           <<>>,
           tag,
           false
         ) do
      :error -> {:error, :payload_failure}
      plain -> {:ok, plain}
    end
  end

  defp open(_key, _chunk, _i, _last?), do: {:error, :payload_failure}

  defp nonce(i, last?), do: <<i::88, if(last?, do: 1, else: 0)::8>>
end
