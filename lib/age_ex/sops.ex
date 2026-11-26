defmodule AgeEx.Sops do
  @moduledoc """
  Decrypts SOPS files in the JSON and binary formats with age identities.

  A SOPS JSON file is a JSON document with the encrypted values and the `sops`
  metadata. The binary format is what `sops encrypt --input-type binary`
  writes: a JSON file with only one value, `data`. The steps:

    1. Decrypt one of the `sops.age` entries to get the 32-byte data key.
    2. Walk the values in file order. Decrypt each encrypted value with
       AES-256-GCM. The additional data is the path of keys to the value, for
       example `"db:password:"`. The items of a list share the path of the list.
    3. Decrypt `sops.mac` with `sops.lastmodified` as the additional data, and
       compare it with the SHA-512 of the values from step 2.

  The `unencrypted_suffix`, `encrypted_suffix`, `unencrypted_regex`,
  `encrypted_regex` and `mac_only_encrypted` settings work as in SOPS. SOPS
  uses Go regular expressions. This module compiles them as PCRE, which gives
  the same result for usual patterns.

  Not supported: YAML, dotenv and INI files, and key groups (Shamir). Other key
  types in the file (PGP, KMS) are ignored.
  """

  @type error ::
          :invalid_identity
          | :invalid_document
          | :unsupported
          | :no_match
          | :decrypt_failure
          | :mac_mismatch

  @doc "Decrypts the contents of a SOPS binary-format file."
  @spec decrypt(binary(), AgeEx.identity() | [AgeEx.identity()]) ::
          {:ok, binary()} | {:error, error()}
  def decrypt(document, identities) when is_binary(document) do
    with {:ok, [{"data", data}] = tree, metadata} when is_binary(data) <- parse(document),
         {:ok, %{"data" => plaintext}} when is_binary(plaintext) <-
           decrypt_tree(tree, metadata, identities) do
      {:ok, plaintext}
    else
      {:error, _reason} = error -> error
      _ -> {:error, :invalid_document}
    end
  end

  @doc """
  Decrypts a SOPS JSON file to the terms that `JSON.decode/1` gives.

  SOPS keeps all JSON numbers as 64-bit floats. A number with no fraction part
  comes back as an integer, and other numbers as floats. A binary-format file
  gives `%{"data" => contents}`.
  """
  @spec decrypt_json(binary(), AgeEx.identity() | [AgeEx.identity()]) ::
          {:ok, map()} | {:error, error()}
  def decrypt_json(document, identities) when is_binary(document) do
    with {:ok, tree, metadata} <- parse(document) do
      decrypt_tree(tree, metadata, identities)
    end
  end

  defp parse(document) do
    # Keeps the key order of objects, and numbers as their JSON text, because
    # the MAC depends on both.
    decoders = [
      object_finish: fn pairs, old_acc -> {{:object, Enum.reverse(pairs)}, old_acc} end,
      integer: &{:number, &1},
      float: &{:number, &1}
    ]

    with {{:object, pairs}, _acc, rest} <- JSON.decode(document, nil, decoders),
         true <- rest =~ ~r/\A[ \t\n\r]*\z/,
         {[{"sops", sops}], tree} <- Enum.split_with(pairs, &match?({"sops", _}, &1)),
         {:ok, metadata} <- metadata(to_map(sops)) do
      {:ok, tree, metadata}
    else
      {:error, :unsupported} = error -> error
      _ -> {:error, :invalid_document}
    end
  end

  defp to_map({:object, pairs}), do: Map.new(pairs, fn {key, value} -> {key, to_map(value)} end)
  defp to_map(list) when is_list(list), do: Enum.map(list, &to_map/1)
  defp to_map(value), do: value

  defp metadata(%{"mac" => mac, "lastmodified" => lastmodified} = sops)
       when is_binary(mac) and is_binary(lastmodified) do
    if Map.has_key?(sops, "key_groups") do
      {:error, :unsupported}
    else
      with {:ok, rule} <- rule(sops) do
        {:ok,
         %{
           mac: mac,
           lastmodified: lastmodified,
           data_keys: for(%{"enc" => enc} when is_binary(enc) <- List.wrap(sops["age"]), do: enc),
           rule: rule,
           mac_only_encrypted: sops["mac_only_encrypted"] == true
         }}
      end
    end
  end

  defp metadata(_sops), do: {:error, :invalid_document}

  @rules ~w(unencrypted_suffix encrypted_suffix unencrypted_regex encrypted_regex
            unencrypted_comment_regex encrypted_comment_regex)

  # SOPS allows one rule in a file. With no rule, it uses "_unencrypted".
  defp rule(sops) do
    case for name <- @rules, sops[name] not in [nil, ""], do: {name, sops[name]} do
      [] ->
        {:ok, {:unencrypted_suffix, "_unencrypted"}}

      [{"unencrypted_suffix", suffix}] when is_binary(suffix) ->
        {:ok, {:unencrypted_suffix, suffix}}

      [{"encrypted_suffix", suffix}] when is_binary(suffix) ->
        {:ok, {:encrypted_suffix, suffix}}

      [{"unencrypted_regex", regex}] when is_binary(regex) ->
        compile_rule(:unencrypted_regex, regex)

      [{"encrypted_regex", regex}] when is_binary(regex) ->
        compile_rule(:encrypted_regex, regex)

      # JSON has no comments, so a comment rule applies to all values the same way.
      [{"unencrypted_comment_regex", regex}] when is_binary(regex) ->
        {:ok, :all_encrypted}

      [{"encrypted_comment_regex", regex}] when is_binary(regex) ->
        {:ok, :none_encrypted}

      _ ->
        {:error, :invalid_document}
    end
  end

  defp compile_rule(name, regex) do
    case Regex.compile(regex, "u") do
      {:ok, regex} -> {:ok, {name, regex}}
      {:error, _} -> {:error, :invalid_document}
    end
  end

  # The path holds the keys from the value up to the root.
  defp encrypted?({:unencrypted_suffix, suffix}, path),
    do: not Enum.any?(path, &String.ends_with?(&1, suffix))

  defp encrypted?({:encrypted_suffix, suffix}, path),
    do: Enum.any?(path, &String.ends_with?(&1, suffix))

  defp encrypted?({:unencrypted_regex, regex}, path),
    do: not Enum.any?(path, &Regex.match?(regex, &1))

  defp encrypted?({:encrypted_regex, regex}, path), do: Enum.any?(path, &Regex.match?(regex, &1))
  defp encrypted?(:all_encrypted, _path), do: true
  defp encrypted?(:none_encrypted, _path), do: false

  defp data_key(entries, identities) do
    Enum.reduce_while(entries, {:error, :no_match}, fn enc, no_match ->
      case AgeEx.decrypt(enc, identities) do
        {:ok, <<_::binary-size(32)>> = key} -> {:halt, {:ok, key}}
        {:error, :invalid_identity} = error -> {:halt, error}
        _ -> {:cont, no_match}
      end
    end)
  end

  # SOPS starts the hash with these bytes when the MAC covers only the
  # encrypted values, so that the two MAC modes never give the same MAC.
  @mac_only_encrypted_init Base.decode16!(
                             "8A3FD2AD54CE66527B1034F3D147BE0B0B975B3BF44F72C6FDADEC8176F27D69"
                           )

  defp decrypt_tree(tree, metadata, identities) do
    with {:ok, key} <- data_key(metadata.data_keys, identities) do
      hash = :crypto.hash_init(:sha512)

      hash =
        if metadata.mac_only_encrypted,
          do: :crypto.hash_update(hash, @mac_only_encrypted_init),
          else: hash

      try do
        walk({:object, tree}, [], hash, Map.put(metadata, :key, key))
      catch
        {__MODULE__, reason} -> {:error, reason}
      else
        {value, hash} ->
          with :ok <- verify_mac(metadata, key, :crypto.hash_final(hash)), do: {:ok, value}
      end
    end
  end

  defp walk({:object, pairs}, path, hash, state) do
    {pairs, hash} =
      Enum.map_reduce(pairs, hash, fn {key, value}, hash ->
        {value, hash} = walk(value, [key | path], hash, state)
        {{key, value}, hash}
      end)

    map = Map.new(pairs)
    if map_size(map) != length(pairs), do: fail(:invalid_document)
    {map, hash}
  end

  defp walk(list, path, hash, state) when is_list(list),
    do: Enum.map_reduce(list, hash, &walk(&1, path, &2, state))

  # SOPS does not encrypt null, and it is not part of the MAC.
  defp walk(nil, _path, hash, _state), do: {nil, hash}

  defp walk(leaf, path, hash, state) do
    if encrypted?(state.rule, path) do
      {value, mac_bytes} = decrypt_leaf(leaf, path, state.key)
      {value, :crypto.hash_update(hash, mac_bytes)}
    else
      {value, mac_bytes} = clear_leaf(leaf)

      if state.mac_only_encrypted,
        do: {value, hash},
        else: {value, :crypto.hash_update(hash, mac_bytes)}
    end
  end

  # Each leaf gives its value and the bytes that SOPS adds to the MAC for it.
  defp decrypt_leaf(leaf, path, key) when is_binary(leaf) do
    aad = Enum.reduce(path, "", &(&1 <> ":" <> &2))

    with {:ok, {value, type}} <- parse_value(leaf),
         {:ok, plaintext} <- open(value, key, aad),
         {:ok, result} <- typed(plaintext, type) do
      result
    else
      {:error, reason} -> fail(reason)
    end
  end

  defp decrypt_leaf(_leaf, _path, _key), do: fail(:invalid_document)

  defp clear_leaf(leaf) when is_binary(leaf), do: {leaf, leaf}
  defp clear_leaf(true), do: {true, "True"}
  defp clear_leaf(false), do: {false, "False"}

  defp clear_leaf({:number, text}) do
    case Float.parse(text) do
      {float, ""} -> number(float)
      _ -> fail(:invalid_document)
    end
  end

  defp typed(plaintext, type) when type in ["str", "bytes"], do: {:ok, {plaintext, plaintext}}

  defp typed(plaintext, "int") do
    case Integer.parse(plaintext) do
      {int, ""} -> {:ok, {int, Integer.to_string(int)}}
      _ -> {:error, :invalid_document}
    end
  end

  defp typed(plaintext, "float") do
    case Float.parse(plaintext) do
      {float, ""} -> {:ok, number(float)}
      _ -> {:error, :invalid_document}
    end
  end

  # The values that Go's strconv.ParseBool accepts.
  defp typed(plaintext, "bool") when plaintext in ~w(1 t T TRUE true True),
    do: {:ok, {true, "True"}}

  defp typed(plaintext, "bool") when plaintext in ~w(0 f F FALSE false False),
    do: {:ok, {false, "False"}}

  defp typed(_plaintext, _type), do: {:error, :invalid_document}

  defp number(float) do
    value = if trunc(float) == float, do: trunc(float), else: float
    {value, format_float(float)}
  end

  # Go's strconv.FormatFloat(f, 'f', -1, 64): the shortest digits that give the
  # same float, with no exponent. For example 1.0e21 is "1" and 21 zeros.
  defp format_float(float) do
    {sign, short} =
      case :erlang.float_to_binary(float, [:short]) do
        "-" <> short -> {"-", short}
        short -> {"", short}
      end

    {mantissa, exponent} =
      case String.split(short, "e") do
        [mantissa] -> {mantissa, 0}
        [mantissa, exponent] -> {mantissa, String.to_integer(exponent)}
      end

    [int, fraction] = String.split(mantissa, ".")
    all = int <> fraction
    significant = String.trim_leading(all, "0")
    # The position of the decimal point in the significant digits.
    point = byte_size(int) + exponent - (byte_size(all) - byte_size(significant))
    digits = String.trim_trailing(significant, "0")
    size = byte_size(digits)

    cond do
      digits == "" ->
        sign <> "0"

      point <= 0 ->
        sign <> "0." <> String.duplicate("0", -point) <> digits

      point >= size ->
        sign <> digits <> String.duplicate("0", point - size)

      true ->
        sign <> binary_part(digits, 0, point) <> "." <> binary_part(digits, point, size - point)
    end
  end

  defp fail(reason), do: throw({__MODULE__, reason})

  defp verify_mac(%{mac: mac, lastmodified: lastmodified}, key, digest) do
    expected = Base.encode16(digest)

    with {:ok, {value, "str"}} <- parse_value(mac),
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
  defp parse_value(""), do: {:ok, {:empty, "str"}}

  defp parse_value("ENC[AES256_GCM," <> rest) do
    with true <- String.ends_with?(rest, "]"),
         fields = binary_part(rest, 0, byte_size(rest) - 1),
         ["data:" <> data, "iv:" <> iv, "tag:" <> tag, "type:" <> type] <-
           String.split(fields, ","),
         {:ok, ciphertext} <- Base.decode64(data),
         {:ok, iv} when iv != "" <- Base.decode64(iv),
         {:ok, <<_::binary-size(16)>> = tag} <- Base.decode64(tag) do
      {:ok, {{ciphertext, iv, tag}, type}}
    else
      _ -> {:error, :invalid_document}
    end
  end

  defp parse_value(_value), do: {:error, :invalid_document}

  defp open(:empty, _key, _aad), do: {:ok, ""}

  defp open({ciphertext, iv, tag}, key, aad) do
    case :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, ciphertext, aad, tag, false) do
      :error -> {:error, :decrypt_failure}
      plaintext -> {:ok, plaintext}
    end
  end
end
