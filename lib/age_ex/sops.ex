defmodule AgeEx.Sops do
  @moduledoc """
  Decrypts SOPS files in the JSON, binary, dotenv and INI formats with age
  identities.

  A SOPS JSON file is a JSON document with the encrypted values and the `sops`
  metadata. The binary format is what `sops encrypt --input-type binary`
  writes: a JSON file with only one value, `data`. A dotenv file has one
  `NAME=value` line for each value, and `sops_` lines for the metadata. An INI
  file has its metadata in a `[sops]` section. The steps:

    1. Decrypt one of the `sops.age` entries to get the 32-byte data key.
    2. Walk the values in file order. Decrypt each encrypted value with
       AES-256-GCM. The additional data is the path of keys to the value, for
       example `"db:password:"`. The items of a list share the path of the list.
    3. Decrypt `sops.mac` with `sops.lastmodified` as the additional data, and
       compare it with the SHA-512 of the values from step 2.

  The `unencrypted_suffix`, `encrypted_suffix`, `unencrypted_regex`,
  `encrypted_regex`, `unencrypted_comment_regex`, `encrypted_comment_regex`
  and `mac_only_encrypted` settings work as in SOPS. SOPS uses Go regular
  expressions. This module compiles them as PCRE, which gives the same result
  for usual patterns. A JSON file has no comments, so a comment rule applies
  to all its values the same way.

  The MAC does not include comments. With a comment rule, a changed comment
  can change which values are encrypted. The MAC check still finds a changed
  value, but with `mac_only_encrypted` it does not find a new clear-text value.

  Not supported: YAML files, and key groups (Shamir). Other key types
  in the file (PGP, KMS) are ignored.
  """

  alias AgeEx.Sops.{Metadata, Value}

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
  def decrypt(document, identities) do
    case run(document, identities, &parse_binary/1) do
      {:ok, %{"data" => plaintext}} when is_binary(plaintext) -> {:ok, plaintext}
      {:ok, _data} -> {:error, :invalid_document}
      error -> error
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
  def decrypt_json(document, identities), do: run(document, identities, &parse_json/1)

  @doc """
  Decrypts a SOPS dotenv file to a map of names to values.

  The file must be UTF-8. As in SOPS, `\\n` in a value is a newline, and quotes
  are part of the value. Comments are not in the result. A value that SOPS
  stored with a type other than a string, for example after
  `sops encrypt --input-type json --output-type dotenv`, comes back with that
  type, as in `decrypt_json/2`.
  """
  @spec decrypt_dotenv(binary(), AgeEx.identity() | [AgeEx.identity()]) ::
          {:ok, %{String.t() => term()}} | {:error, error()}
  def decrypt_dotenv(document, identities), do: run(document, identities, &parse_dotenv/1)

  # As in SOPS: each line that is not empty is a comment ("#" first), or a
  # name and a value split at the first "=". The lines with names that start
  # with "sops_" hold the metadata. PCRE raises for text that is not UTF-8, so
  # such a file is refused before the rules run.
  defp parse_dotenv(document) do
    if not String.valid?(document), do: fail(:invalid_document)

    items =
      for line <- String.split(document, "\n"), line != "" do
        case line do
          "#" <> text ->
            {:comment, text}

          _ ->
            case :binary.split(line, "=") do
              [name, value] -> {name, String.replace(value, "\\n", "\n")}
              [_line] -> fail(:invalid_document)
            end
        end
      end

    {sops, tree} = Enum.split_with(items, &match?({"sops_" <> _, _}, &1))

    with {:ok, metadata} <-
           Metadata.from_flat(for {"sops_" <> name, value} <- sops, do: {name, value}),
         do: {:ok, tree, metadata}
  end

  @doc """
  Decrypts a SOPS INI file to a map of section names to maps of keys to
  values.

  The file must be UTF-8. The result has a `"DEFAULT"` section, which holds
  the keys before the first section header, as in `sops decrypt`. The values
  are strings, with the same exception as in `decrypt_dotenv/2`. Comments are
  not in the result. A duplicate section or key is refused.

  SOPS keeps the comment above a key after that key, so the comment rules
  apply it to the next key. A comment above a section header applies to the
  first key of that section.
  """
  @spec decrypt_ini(binary(), AgeEx.identity() | [AgeEx.identity()]) ::
          {:ok, %{String.t() => %{String.t() => term()}}} | {:error, error()}
  def decrypt_ini(document, identities), do: run(document, identities, &parse_ini/1)

  # All public functions start here. The parsers and the walk call fail/1 for
  # a bad document, and this function catches it. A FunctionClauseError would
  # show the identities in its arguments, so a document that is not a binary
  # gives an ArgumentError.
  defp run(document, identities, parse) when is_binary(document) do
    with {:ok, tree, metadata} <- parse.(document) do
      decrypt_tree(tree, metadata, identities)
    end
  catch
    {__MODULE__, reason} -> {:error, reason}
  end

  defp run(_document, _identities, _parse),
    do: raise(ArgumentError, "the document must be a binary")

  # The "sops" section holds the metadata, with flat key names as in dotenv
  # but without the "sops_" prefix.
  defp parse_ini(document) do
    if not String.valid?(document), do: fail(:invalid_document)

    with {:ok, sections} <- AgeEx.Sops.Ini.parse(document),
         {[{"sops", _comment, keys}], sections} <-
           Enum.split_with(sections, &match?({"sops", _, _}, &1)),
         {:ok, metadata} <-
           Metadata.from_flat(for {name, value, _comment} <- keys, do: {name, value}) do
      {:ok, Enum.map(sections, &ini_section/1), metadata}
    else
      {:error, _reason} = error -> error
      _ -> {:error, :invalid_document}
    end
  end

  # The same order as the tree that SOPS makes: the section comment first,
  # and the comment of each key after the key.
  defp ini_section({name, comment, keys}) do
    items =
      for {key, value, key_comment} <- keys,
          item <- [{key, value} | ini_comment(key_comment)],
          do: item

    {name, {:object, ini_comment(comment) ++ items}}
  end

  # SOPS removes the comment marks and spaces at the start, as Go's
  # strings.TrimLeft(comment, "; ") or TrimLeft(comment, "# ") does. A comment
  # from the parser always starts with ";" or "#".
  defp ini_comment(""), do: []
  defp ini_comment(";" <> _ = text), do: [{:comment, Regex.replace(~r/\A[; ]+/, text, "")}]
  defp ini_comment("#" <> _ = text), do: [{:comment, Regex.replace(~r/\A[# ]+/, text, "")}]

  # The binary format is a JSON file with one string value, "data".
  defp parse_binary(document) do
    case parse_json(document) do
      {:ok, [{"data", data}], _metadata} = result when is_binary(data) -> result
      {:ok, _tree, _metadata} -> {:error, :invalid_document}
      error -> error
    end
  end

  defp parse_json(document) do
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
         {:ok, metadata} <- Metadata.from_map(to_map(sops)) do
      {:ok, tree, metadata}
    else
      {:error, :unsupported} = error -> error
      _ -> {:error, :invalid_document}
    end
  end

  defp to_map({:object, pairs}), do: Map.new(pairs, fn {key, value} -> {key, to_map(value)} end)
  defp to_map(list) when is_list(list), do: Enum.map(list, &to_map/1)
  defp to_map(value), do: value

  defp data_key(entries, identities) do
    Enum.reduce_while(entries, {:error, :no_match}, fn enc, no_match ->
      case AgeEx.decrypt(enc, identities) do
        {:ok, <<_::binary-32>> = key} -> {:halt, {:ok, key}}
        {:error, :invalid_identity} = error -> {:halt, error}
        _ -> {:cont, no_match}
      end
    end)
  end

  # SOPS starts the hash with these bytes when the MAC covers only the
  # encrypted values, so that the two MAC modes never give the same MAC.
  @mac_only_prefix <<0x8A3FD2AD54CE66527B1034F3D147BE0B0B975B3BF44F72C6FDADEC8176F27D69::256>>

  defp decrypt_tree(tree, metadata, identities) do
    with {:ok, key} <- data_key(metadata.data_keys, identities) do
      hash = :crypto.hash_init(:sha512)

      hash =
        if metadata.mac_only_encrypted,
          do: :crypto.hash_update(hash, @mac_only_prefix),
          else: hash

      state = %{rule: metadata.rule, mac_only_encrypted: metadata.mac_only_encrypted, key: key}
      {value, hash} = walk({:object, tree}, [], false, hash, state)
      with :ok <- verify_mac(metadata, key, :crypto.hash_final(hash)), do: {:ok, value}
    end
  end

  # `matched` tells whether the rule matches a key on the path, or a comment
  # before the value or before one of its parents. As in SOPS, a comment
  # applies to the comments and the one value after it. Comments are not part
  # of the MAC, and they are not in the result.
  defp walk({:object, items}, path, matched, hash, state) do
    {pairs, {hash, _matched}} =
      Enum.flat_map_reduce(items, {hash, matched}, fn
        {:comment, text}, {hash, active} ->
          {[], {hash, active or matches?(state.rule, :comment, text)}}

        {key, value}, {hash, active} ->
          active = active or matches?(state.rule, :key, key)
          {value, hash} = walk(value, [key | path], active, hash, state)
          {[{key, value}], {hash, matched}}
      end)

    map = Map.new(pairs)
    if map_size(map) != length(pairs), do: fail(:invalid_document)
    {map, hash}
  end

  defp walk(list, path, matched, hash, state) when is_list(list),
    do: Enum.map_reduce(list, hash, &walk(&1, path, matched, &2, state))

  # SOPS does not encrypt null, and it is not part of the MAC.
  defp walk(nil, _path, _matched, hash, _state), do: {nil, hash}

  defp walk(leaf, path, matched, hash, state) do
    if Metadata.encrypted?(state.rule, matched) do
      aad = Enum.reduce(path, "", &(&1 <> ":" <> &2))
      {value, mac_bytes} = ok!(Value.decrypt(leaf, aad, state.key))
      {value, :crypto.hash_update(hash, mac_bytes)}
    else
      {value, mac_bytes} = ok!(Value.clear(leaf))

      if state.mac_only_encrypted,
        do: {value, hash},
        else: {value, :crypto.hash_update(hash, mac_bytes)}
    end
  end

  # The walk keeps the result as a flag, so each key and each comment is
  # checked at most once.
  defp matches?(rule, target, text), do: ok!(Metadata.match(rule, target, text))

  defp ok!({:ok, value}), do: value
  defp ok!({:error, reason}), do: fail(reason)

  defp fail(reason), do: throw({__MODULE__, reason})

  defp verify_mac(%Metadata{mac: mac, lastmodified: lastmodified}, key, digest) do
    expected = Base.encode16(digest)

    with {:ok, file_mac, "str"} when byte_size(file_mac) == byte_size(expected) <-
           Value.open(mac, lastmodified, key),
         true <- :crypto.hash_equals(file_mac, expected) do
      :ok
    else
      _ -> {:error, :mac_mismatch}
    end
  end
end
