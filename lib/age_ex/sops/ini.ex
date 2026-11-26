defmodule AgeEx.Sops.Ini do
  @moduledoc false
  # Reads INI text as gopkg.in/ini.v1 1.67 reads it with the options that
  # SOPS uses (AllowNonUniqueSections, all others at their defaults). SOPS
  # reads INI files with that package, so the same text must give the same
  # names and values here.
  #
  # The result is a list of sections {name, comment, keys}, in file order. The
  # first section is "DEFAULT", which holds the keys before the first header.
  # A key is {name, value, comment}. The comment of a section or a key is the
  # comment lines before it and the comment after it on the same line, as one
  # text with "\n" between the lines. A comment at the end of the file is lost.
  #
  # One difference: go-ini keeps one key for a duplicate name, with the last
  # value. Here, both keys stay in the list, so the caller can refuse them.

  @type key :: {String.t(), String.t(), String.t()}
  @type section :: {String.t(), String.t(), [key()]}

  @spec parse(String.t()) :: {:ok, [section()]} | :error
  def parse(text) do
    lines = text |> String.replace_prefix("﻿", "") |> then(&Regex.split(~r/(?<=\n)/, &1))
    state = %{done: [], section: {"DEFAULT", ""}, keys: [], comment: "", count: 1}
    {:ok, read(lines, state)}
  catch
    {__MODULE__, :invalid} -> :error
  end

  defp read([], state), do: Enum.reverse([section(state) | state.done])

  defp read([line | rest], state) do
    case String.trim_leading(line) do
      "" ->
        read(rest, state)

      <<char, _::binary>> = line when char in [?#, ?;] ->
        read(rest, %{state | comment: state.comment <> line})

      "[" <> _ = line ->
        read(rest, new_section(line, state))

      line ->
        {rest, state} = new_key(line, rest, state)
        read(rest, state)
    end
  end

  defp section(%{section: {name, comment}, keys: keys}), do: {name, comment, Enum.reverse(keys)}

  # The name is the text up to the last "]", with no trim. A comment after
  # the "]" joins the comment lines before the header.
  defp new_section(line, state) do
    close = last_index(line, "]") || invalid()
    name = binary_part(line, 1, close - 1)
    if name == "", do: invalid()
    comment = state.comment <> clean_comment(tail(line, close + 1))

    %{
      state
      | done: [section(state) | state.done],
        section: {name, String.trim(comment)},
        keys: [],
        comment: "",
        count: 1
    }
  end

  # A key named "-" gets the next number in the section, for example "#1".
  defp new_key(line, rest, state) do
    {name, offset} = key_name(line)

    {name, count} =
      if name == "-",
        do: {"#" <> Integer.to_string(state.count), state.count + 1},
        else: {name, state.count}

    {value, rest, comment} = value(tail(line, offset), rest, state.comment)
    if name == "", do: invalid()
    key = {name, value, String.trim(comment)}
    {rest, %{state | keys: [key | state.keys], comment: "", count: count}}
  end

  # A key name can be in quotes: """name""", "name" or `name`. The value
  # starts after the first "=" or ":" after the name.
  defp key_name(line) do
    quote_mark =
      cond do
        byte_size(line) > 6 and String.starts_with?(line, ~s(""")) -> ~s(""")
        String.starts_with?(line, ~s(")) -> ~s(")
        String.starts_with?(line, "`") -> "`"
        true -> nil
      end

    if quote_mark do
      size = byte_size(quote_mark)

      with {pos, _} <- :binary.match(tail(line, size), quote_mark),
           {delimiter, _} <- :binary.match(tail(line, pos + 2 * size), ["=", ":"]) do
        {String.trim(binary_part(line, size, pos)), pos + 2 * size + delimiter + 1}
      else
        :nomatch -> invalid()
      end
    else
      case :binary.match(line, ["=", ":"]) do
        {delimiter, _} when delimiter > 0 ->
          {String.trim(binary_part(line, 0, delimiter)), delimiter + 1}

        _ ->
          invalid()
      end
    end
  end

  # Gives {value, rest of the lines, comment}.
  defp value(input, rest, comment) do
    line = String.trim_leading(input)

    cond do
      line == "" ->
        {"", rest, comment}

      byte_size(line) > 3 and String.starts_with?(line, ~s(""")) ->
        quoted(line, ~s("""), rest, comment)

      String.starts_with?(line, "`") ->
        quoted(line, "`", rest, comment)

      true ->
        plain(line, rest, comment)
    end
  end

  # The value ends at the last quote mark on the line. Text after it is
  # ignored. With no quote mark, the value continues on the next lines.
  defp quoted(line, quote_mark, rest, comment) do
    inner = tail(line, byte_size(quote_mark))

    case last_index(inner, quote_mark) do
      nil -> multiline(inner, quote_mark, rest, comment)
      pos -> {binary_part(inner, 0, pos), rest, comment}
    end
  end

  # Each line, with its line break, is part of the value until a line with
  # the quote mark. If "\" ends that line after the quote mark, the value
  # continues. A comment after the quote mark is kept.
  defp multiline(value, quote_mark, rest, comment) do
    {next, rest, eof?} = next_line(rest)

    case last_index(next, quote_mark) do
      nil ->
        if eof?, do: invalid()
        multiline(value <> next, quote_mark, rest, comment)

      pos ->
        if next
           |> tail(pos + byte_size(quote_mark))
           |> String.trim()
           |> String.ends_with?("\\") do
          multiline(value <> next, quote_mark, rest, comment)
        else
          after_quote = clean_comment(tail(next, pos))
          {value <> binary_part(next, 0, pos), rest, comment <> String.trim(after_quote)}
        end
    end
  end

  # A "\" at the end continues the value on the next line. Otherwise, the
  # value ends at the first "#" or ";", and the rest of the line is a comment.
  # Then one pair of quotes around the value is removed.
  defp plain(line, rest, comment) do
    line = String.trim(line)

    if String.ends_with?(line, "\\") do
      {value, rest} = continuation(drop_last(line), rest)
      {value, rest, comment}
    else
      case :binary.match(line, ["#", ";"]) do
        {pos, _} ->
          {unquote_value(String.trim(binary_part(line, 0, pos))), rest,
           comment <> tail(line, pos)}

        :nomatch ->
          {unquote_value(line), rest, comment}
      end
    end
  end

  # Each next line is trimmed and added, until an empty line or a line that
  # does not end with "\".
  defp continuation(value, rest) do
    {next, rest, _eof?} = next_line(rest)

    case String.trim(next) do
      "" ->
        {value, rest}

      next ->
        if String.ends_with?(next, "\\"),
          do: continuation(value <> drop_last(next), rest),
          else: {value <> next, rest}
    end
  end

  defp unquote_value(<<quote_mark, inner::binary>> = value) when quote_mark in [?", ?'] do
    if :binary.match(inner, <<quote_mark>>) == {byte_size(inner) - 1, 1},
      do: drop_last(inner),
      else: value
  end

  defp unquote_value(value), do: value

  # The text from the first "#" or ";", or "" if there is none.
  defp clean_comment(text) do
    case :binary.match(text, ["#", ";"]) do
      {pos, _} -> tail(text, pos)
      :nomatch -> ""
    end
  end

  # A line keeps its line break. The last line of the text has none.
  defp next_line([]), do: {"", [], true}
  defp next_line([line | rest]), do: {line, rest, not String.ends_with?(line, "\n")}

  # Go's strings.LastIndex. Each pattern here reads the same in reverse.
  defp last_index(text, pattern) do
    reversed = text |> :binary.bin_to_list() |> Enum.reverse() |> :binary.list_to_bin()

    case :binary.match(reversed, pattern) do
      {pos, size} -> byte_size(text) - pos - size
      :nomatch -> nil
    end
  end

  defp tail(text, from), do: binary_part(text, from, byte_size(text) - from)
  defp drop_last(text), do: binary_part(text, 0, byte_size(text) - 1)

  defp invalid, do: throw({__MODULE__, :invalid})
end
