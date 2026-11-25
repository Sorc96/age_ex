defmodule AgeEx.Sops do
  @moduledoc """
  Decrypts SOPS files in the binary format with age identities.

  The binary format is what `sops encrypt --input-type binary` writes: a JSON
  document with one encrypted `data` value and the `sops` metadata. The steps:

    1. Decrypt one of the `sops.age` entries to get the 32-byte data key.
    2. Decrypt `data` with AES-256-GCM. The additional data is `"data:"`.
    3. Decrypt `sops.mac` with `sops.lastmodified` as the additional data, and
       compare it with the SHA-512 of the plaintext.

  Not supported: SOPS tree files (YAML, JSON, dotenv, INI with many values) and
  key groups (Shamir). Other key types in the file (PGP, KMS) are ignored.
  """

  @type error ::
          :invalid_identity
          | :invalid_file
          | :unsupported
          | :no_match
          | :decrypt_failure
          | :mac_mismatch

  @doc "Decrypts the contents of a SOPS binary-format file."
  @spec decrypt(binary(), AgeEx.identity() | [AgeEx.identity()]) ::
          {:ok, binary()} | {:error, error()}
  def decrypt(file, identities) when is_binary(file) do
    with {:ok, doc} <- parse(file),
         {:ok, key} <- data_key(doc.age, identities),
         {:ok, value} <- parse_value(doc.data),
         {:ok, plaintext} <- open(value, key, "data:"),
         :ok <- verify_mac(doc, key, plaintext) do
      {:ok, plaintext}
    end
  end

  defp parse(file) do
    case JSON.decode(file) do
      {:ok,
       %{"data" => data, "sops" => %{"mac" => mac, "lastmodified" => lastmodified} = sops} = doc}
      when map_size(doc) == 2 and is_binary(data) and is_binary(mac) and is_binary(lastmodified) ->
        if Map.has_key?(sops, "key_groups") do
          {:error, :unsupported}
        else
          age = for %{"enc" => enc} when is_binary(enc) <- List.wrap(sops["age"]), do: enc
          {:ok, %{data: data, mac: mac, lastmodified: lastmodified, age: age}}
        end

      _ ->
        {:error, :invalid_file}
    end
  end

  defp data_key(entries, identities) do
    Enum.reduce_while(entries, {:error, :no_match}, fn enc, no_match ->
      case AgeEx.decrypt(enc, identities) do
        {:ok, <<_::binary-size(32)>> = key} -> {:halt, {:ok, key}}
        {:error, :invalid_identity} = error -> {:halt, error}
        _ -> {:cont, no_match}
      end
    end)
  end

  defp verify_mac(%{mac: mac, lastmodified: lastmodified}, key, plaintext) do
    expected = :sha512 |> :crypto.hash(plaintext) |> Base.encode16()

    with {:ok, value} <- parse_value(mac),
         {:ok, file_mac} when byte_size(file_mac) == byte_size(expected) <-
           open(value, key, lastmodified),
         true <- :crypto.hash_equals(file_mac, expected) do
      :ok
    else
      _ -> {:error, :mac_mismatch}
    end
  end

  # SOPS stores an empty value as "" without encryption. Other values look like
  # "ENC[AES256_GCM,data:<base64>,iv:<base64>,tag:<base64>,type:<type>]".
  defp parse_value(""), do: {:ok, :empty}

  defp parse_value("ENC[AES256_GCM," <> rest) do
    with true <- String.ends_with?(rest, "]"),
         fields = binary_part(rest, 0, byte_size(rest) - 1),
         ["data:" <> data, "iv:" <> iv, "tag:" <> tag, "type:" <> type] <-
           String.split(fields, ","),
         true <- type in ["str", "bytes"],
         {:ok, ciphertext} <- Base.decode64(data),
         {:ok, iv} when iv != "" <- Base.decode64(iv),
         {:ok, <<_::binary-size(16)>> = tag} <- Base.decode64(tag) do
      {:ok, {ciphertext, iv, tag}}
    else
      _ -> {:error, :invalid_file}
    end
  end

  defp parse_value(_value), do: {:error, :invalid_file}

  defp open(:empty, _key, _aad), do: {:ok, ""}

  defp open({ciphertext, iv, tag}, key, aad) do
    case :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, ciphertext, aad, tag, false) do
      :error -> {:error, :decrypt_failure}
      plaintext -> {:ok, plaintext}
    end
  end
end
