defmodule AgeEx.Sops.Metadata do
  @moduledoc false
  # The "sops" metadata of a file: the encrypted data keys, the MAC, and the
  # rule that tells which values are encrypted. A JSON file keeps it as a
  # nested object. A flat file, such as dotenv or INI, keeps each value under
  # one name that holds its path.

  alias AgeEx.Sops.Value

  @enforce_keys [:mac, :lastmodified, :data_keys, :rule, :mac_only_encrypted]
  defstruct @enforce_keys

  @type rule :: %{
          target: :key | :comment,
          pattern: {:suffix, String.t()} | {:regex, Regex.t()},
          encrypt_on_match: boolean()
        }

  @type t :: %__MODULE__{
          mac: String.t(),
          lastmodified: String.t(),
          data_keys: [String.t()],
          rule: rule(),
          mac_only_encrypted: boolean()
        }

  @type error :: {:error, :invalid_document | :unsupported}

  @doc "Reads the metadata from the nested map of a JSON file."
  @spec from_map(term()) :: {:ok, t()} | error()
  def from_map(%{"mac" => mac, "lastmodified" => lastmodified} = sops)
      when is_binary(mac) and is_binary(lastmodified) do
    if Map.has_key?(sops, "key_groups") do
      {:error, :unsupported}
    else
      with {:ok, rule} <- rule(sops),
           {:ok, mac_only_encrypted} <- metadata_bool(sops["mac_only_encrypted"]) do
        {:ok,
         %__MODULE__{
           mac: mac,
           lastmodified: lastmodified,
           data_keys: for(%{"enc" => enc} when is_binary(enc) <- List.wrap(sops["age"]), do: enc),
           rule: rule,
           mac_only_encrypted: mac_only_encrypted
         }}
      end
    end
  end

  def from_map(_sops), do: {:error, :invalid_document}

  @doc """
  Reads the metadata from the {name, value} pairs of a flat file, for example
  {"age__list_0__map_enc", value} for the "enc" field of the first "age" entry.
  """
  @spec from_flat([{String.t(), String.t()}]) :: {:ok, t()} | error()
  def from_flat(pairs) do
    from_map(unflatten(for {name, value} <- pairs, do: {tokenize(name), value}))
  catch
    {__MODULE__, reason} -> {:error, reason}
  end

  @doc """
  Tells whether the rule matches a key or a comment. SOPS matches the comment
  text as the file stores it, so an encrypted comment is matched as its
  "ENC[...]" text.
  """
  @spec match(rule(), :key | :comment, String.t()) ::
          {:ok, boolean()} | {:error, :invalid_document}
  def match(%{target: target, pattern: pattern}, target, text), do: pattern_match(pattern, text)
  def match(_rule, _target, _text), do: {:ok, false}

  @doc """
  Tells whether a value is encrypted. `matched` tells whether the rule
  matches a key on the path of the value, or a comment before it.
  """
  @spec encrypted?(rule(), boolean()) :: boolean()
  def encrypted?(%{encrypt_on_match: encrypt_on_match}, matched), do: matched == encrypt_on_match

  # The path becomes a list of map keys (strings) and list indexes.
  defp tokenize(name) do
    [first | rest] = Regex.split(~r/__(?:map|list)_/, name, include_captures: true)
    [first | path_tokens(rest)]
  end

  defp path_tokens([]), do: []
  defp path_tokens(["__map_", key | rest]), do: [key | path_tokens(rest)]

  defp path_tokens(["__list_", index | rest]) do
    case Integer.parse(index) do
      {index, ""} when index >= 0 -> [index | path_tokens(rest)]
      _ -> invalid()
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
          {[], _value} -> invalid()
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
        invalid()
    end
  end

  defp invalid, do: throw({__MODULE__, :invalid_document})

  # SOPS reads the metadata with weak types. Thus a flat file, such as dotenv,
  # can give a bool as text.
  defp metadata_bool(value) when value in [nil, false, ""], do: {:ok, false}
  defp metadata_bool(true), do: {:ok, true}

  defp metadata_bool(value) do
    case Value.parse_bool(value) do
      {:ok, bool} -> {:ok, bool}
      :error -> {:error, :invalid_document}
    end
  end

  # Each rule gives what it matches (keys or comments), how it matches, and
  # whether a match makes a value encrypted or not encrypted.
  @rules %{
    "unencrypted_suffix" => {:key, :suffix, false},
    "encrypted_suffix" => {:key, :suffix, true},
    "unencrypted_regex" => {:key, :regex, false},
    "encrypted_regex" => {:key, :regex, true},
    "unencrypted_comment_regex" => {:comment, :regex, false},
    "encrypted_comment_regex" => {:comment, :regex, true}
  }

  # SOPS allows one rule in a file. With no rule, it uses "_unencrypted".
  defp rule(sops) do
    case for {name, spec} <- @rules, sops[name] not in [nil, ""], do: {spec, sops[name]} do
      [] ->
        {:ok, %{target: :key, pattern: {:suffix, "_unencrypted"}, encrypt_on_match: false}}

      [{{target, kind, encrypt_on_match}, source}] when is_binary(source) ->
        with {:ok, pattern} <- pattern(kind, source),
             do: {:ok, %{target: target, pattern: pattern, encrypt_on_match: encrypt_on_match}}

      _ ->
        {:error, :invalid_document}
    end
  end

  defp pattern(:suffix, suffix), do: {:ok, {:suffix, suffix}}

  defp pattern(:regex, source) do
    case Regex.compile(source, "u") do
      {:ok, regex} -> {:ok, {:regex, regex}}
      {:error, _} -> {:error, :invalid_document}
    end
  end

  defp pattern_match({:suffix, suffix}, text), do: {:ok, String.ends_with?(text, suffix)}

  # Regex.match?/2 gives false when PCRE stops at its match limit. A pattern
  # that needs that much work makes the document invalid.
  defp pattern_match({:regex, regex}, text) do
    case :re.run(text, regex.re_pattern, [:report_errors, capture: :none]) do
      :match -> {:ok, true}
      :nomatch -> {:ok, false}
      {:error, _reason} -> {:error, :invalid_document}
    end
  end
end
