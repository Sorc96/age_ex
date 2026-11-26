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
    with {:ok, [{"data", data}] = tree, metadata} when is_binary(data) <- parse_json(document),
         {:ok, %{"data" => plaintext}} when is_binary(plaintext) <-
           decrypt_tree(tree, metadata, identities) do
      {:ok, plaintext}
    else
      {:error, _reason} = error -> error
      _ -> {:error, :invalid_document}
    end
  end

  def decrypt(_document, _identities), do: raise(ArgumentError, "the document must be a binary")

  @doc """
  Decrypts a SOPS JSON file to the terms that `JSON.decode/1` gives.

  SOPS keeps all JSON numbers as 64-bit floats. A number with no fraction part
  comes back as an integer, and other numbers as floats. A binary-format file
  gives `%{"data" => contents}`.
  """
  @spec decrypt_json(binary(), AgeEx.identity() | [AgeEx.identity()]) ::
          {:ok, map()} | {:error, error()}
  def decrypt_json(document, identities) when is_binary(document) do
    with {:ok, tree, metadata} <- parse_json(document) do
      decrypt_tree(tree, metadata, identities)
    end
  end

  def decrypt_json(_document, _identities),
    do: raise(ArgumentError, "the document must be a binary")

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
  def decrypt_dotenv(document, identities) when is_binary(document) do
    with {:ok, tree, metadata} <- parse_dotenv(document) do
      decrypt_tree(tree, metadata, identities)
    end
  end

  def decrypt_dotenv(_document, _identities),
    do: raise(ArgumentError, "the document must be a binary")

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

    with {:ok, metadata} <- flat_metadata(for {"sops_" <> name, value} <- sops, do: {name, value}),
         do: {:ok, tree, metadata}
  catch
    {__MODULE__, reason} -> {:error, reason}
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
  def decrypt_ini(document, identities) when is_binary(document) do
    with {:ok, tree, metadata} <- parse_ini(document) do
      decrypt_tree(tree, metadata, identities)
    end
  end

  def decrypt_ini(_document, _identities),
    do: raise(ArgumentError, "the document must be a binary")

  # The "sops" section holds the metadata, with flat key names as in dotenv
  # but without the "sops_" prefix.
  defp parse_ini(document) do
    with true <- String.valid?(document),
         {:ok, sections} <- AgeEx.Sops.Ini.parse(document),
         {[{"sops", _comment, keys}], sections} <-
           Enum.split_with(sections, &match?({"sops", _, _}, &1)),
         {:ok, metadata} <- flat_metadata(for {name, value, _comment} <- keys, do: {name, value}) do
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

  defp flat_metadata(pairs) do
    metadata(unflatten(for {name, value} <- pairs, do: {tokenize(name), value}))
  catch
    {__MODULE__, reason} -> {:error, reason}
  end

  # A flat file keeps each metadata value under one name that holds the path,
  # for example "age__list_0__map_enc" for the "enc" field of the first "age"
  # entry. The path becomes a list of map keys (strings) and list indexes.
  defp tokenize(name) do
    [first | rest] = Regex.split(~r/__(?:map|list)_/, name, include_captures: true)
    [first | path_tokens(rest)]
  end

  defp path_tokens([]), do: []
  defp path_tokens(["__map_", key | rest]), do: [key | path_tokens(rest)]

  defp path_tokens(["__list_", index | rest]) do
    case Integer.parse(index) do
      {index, ""} when index >= 0 -> [index | path_tokens(rest)]
      _ -> fail(:invalid_document)
    end
  end

  # Builds the nested metadata from {path, value} entries. As in SOPS, a
  # duplicate path, a path that is both a value and a parent, and a list with
  # a missing index are invalid.
  defp unflatten([{[], value}]), do: value

  defp unflatten(entries) do
    groups =
      Enum.group_by(
        entries,
        fn
          {[token | _rest], _value} -> token
          {[], _value} -> fail(:invalid_document)
        end,
        fn {[_token | rest], value} -> {rest, value} end
      )

    tokens = Enum.sort(Map.keys(groups))

    cond do
      Enum.all?(tokens, &is_binary/1) ->
        Map.new(groups, fn {key, entries} -> {key, unflatten(entries)} end)

      tokens == Enum.to_list(0..(length(tokens) - 1)//1) ->
        Enum.map(tokens, &unflatten(groups[&1]))

      true ->
        fail(:invalid_document)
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
      with {:ok, rule} <- rule(sops),
           {:ok, mac_only_encrypted} <- metadata_bool(sops["mac_only_encrypted"]) do
        {:ok,
         %{
           mac: mac,
           lastmodified: lastmodified,
           data_keys: for(%{"enc" => enc} when is_binary(enc) <- List.wrap(sops["age"]), do: enc),
           rule: rule,
           mac_only_encrypted: mac_only_encrypted
         }}
      end
    end
  end

  defp metadata(_sops), do: {:error, :invalid_document}

  # The values that Go's strconv.ParseBool accepts.
  @go_true ~w(1 t T TRUE true True)
  @go_false ~w(0 f F FALSE false False)

  # SOPS reads the metadata with weak types. Thus a flat file, such as dotenv,
  # can give a bool as text.
  defp metadata_bool(value) when value in [nil, false, ""], do: {:ok, false}
  defp metadata_bool(value) when value in [true | @go_true], do: {:ok, true}
  defp metadata_bool(value) when value in @go_false, do: {:ok, false}
  defp metadata_bool(_value), do: {:error, :invalid_document}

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

      [{"unencrypted_comment_regex", regex}] when is_binary(regex) ->
        compile_rule(:unencrypted_comment_regex, regex)

      [{"encrypted_comment_regex", regex}] when is_binary(regex) ->
        compile_rule(:encrypted_comment_regex, regex)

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

  # A value is encrypted or not by whether the rule matches a key on its path,
  # or a comment before it. The walk keeps this as a flag, so each key and
  # each comment is checked at most once.
  defp key_matches?({rule, suffix}, key) when rule in [:unencrypted_suffix, :encrypted_suffix],
    do: String.ends_with?(key, suffix)

  defp key_matches?({rule, regex}, key) when rule in [:unencrypted_regex, :encrypted_regex],
    do: regex_matches?(regex, key)

  defp key_matches?(_comment_rule, _key), do: false

  # SOPS matches the comment text as the file stores it, so an encrypted
  # comment is matched as its "ENC[...]" text.
  defp comment_matches?({rule, regex}, text)
       when rule in [:unencrypted_comment_regex, :encrypted_comment_regex],
       do: regex_matches?(regex, text)

  defp comment_matches?(_key_rule, _text), do: false

  # Regex.match?/2 gives false when PCRE stops at its match limit. A pattern
  # that needs that much work makes the document invalid.
  defp regex_matches?(regex, text) do
    case :re.run(text, regex.re_pattern, [:report_errors, capture: :none]) do
      :match -> true
      :nomatch -> false
      {:error, _reason} -> fail(:invalid_document)
    end
  end

  defp encrypted?({rule, _}, matched)
       when rule in [:unencrypted_suffix, :unencrypted_regex, :unencrypted_comment_regex],
       do: not matched

  defp encrypted?({rule, _}, matched)
       when rule in [:encrypted_suffix, :encrypted_regex, :encrypted_comment_regex],
       do: matched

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

      try do
        walk({:object, tree}, [], false, hash, Map.put(metadata, :key, key))
      catch
        {__MODULE__, reason} -> {:error, reason}
      else
        {value, hash} ->
          with :ok <- verify_mac(metadata, key, :crypto.hash_final(hash)), do: {:ok, value}
      end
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
          {[], {hash, active or comment_matches?(state.rule, text)}}

        {key, value}, {hash, active} ->
          active = active or key_matches?(state.rule, key)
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
    if encrypted?(state.rule, matched) do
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

  defp typed(plaintext, "bool") when plaintext in @go_true, do: {:ok, {true, "True"}}
  defp typed(plaintext, "bool") when plaintext in @go_false, do: {:ok, {false, "False"}}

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
  # SOPS always writes a 32-byte IV. OpenSSL raises for some other sizes, and
  # the exception would show the data key.
  defp parse_value(""), do: {:ok, {:empty, "str"}}

  defp parse_value("ENC[AES256_GCM," <> rest) do
    with true <- String.ends_with?(rest, "]"),
         fields = binary_part(rest, 0, byte_size(rest) - 1),
         ["data:" <> data, "iv:" <> iv, "tag:" <> tag, "type:" <> type] <-
           String.split(fields, ","),
         {:ok, ciphertext} <- Base.decode64(data),
         {:ok, <<_::binary-32>> = iv} <- Base.decode64(iv),
         {:ok, <<_::binary-16>> = tag} <- Base.decode64(tag) do
      {:ok, {{ciphertext, iv, tag}, type}}
    else
      _ -> {:error, :invalid_document}
    end
  end

  defp parse_value(_value), do: {:error, :invalid_document}

  defp open(:empty, _key, _aad), do: {:ok, ""}

  # An exception from OpenSSL holds the key in its arguments, so it must not
  # get out of this function.
  defp open({ciphertext, iv, tag}, key, aad) do
    case :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, ciphertext, aad, tag, false) do
      :error -> {:error, :decrypt_failure}
      plaintext -> {:ok, plaintext}
    end
  rescue
    _ in [ArgumentError, ErlangError] -> {:error, :invalid_document}
  end
end
