defmodule AgeEx.Armor do
  @moduledoc false
  # The age ASCII armor: strict base64 with padding in 64-column lines, between
  # BEGIN and END lines. Whitespace is allowed before BEGIN and after END only.
  # A line may end with LF or CRLF.

  @begin_line "-----BEGIN AGE ENCRYPTED FILE-----"
  @end_line "-----END AGE ENCRYPTED FILE-----"
  @columns 64

  @spec armored?(binary()) :: boolean()
  def armored?(data), do: match?("-----" <> _, skip_whitespace(data))

  @spec encode(binary()) :: binary()
  def encode(ciphertext) do
    IO.iodata_to_binary([@begin_line, "\n", lines(Base.encode64(ciphertext)), @end_line, "\n"])
  end

  # Reads one line at a time and stops at the first bad line, so that bad
  # input does not make a large list of lines.
  @spec decode(binary()) :: {:ok, binary()} | {:error, :armor_failure}
  def decode(data) do
    with {:ok, @begin_line, rest} <- next_line(skip_whitespace(data)),
         {:ok, body, rest} <- body(rest, []),
         "" <- skip_whitespace(rest),
         encoded = IO.iodata_to_binary(body),
         {:ok, ciphertext} <- Base.decode64(encoded),
         ^encoded <- Base.encode64(ciphertext) do
      {:ok, ciphertext}
    else
      _ -> {:error, :armor_failure}
    end
  end

  defp lines(<<line::binary-size(@columns), rest::binary>>), do: [line, "\n" | lines(rest)]
  defp lines(""), do: []
  defp lines(last), do: [last, "\n"]

  # Every line is full except the last one, which is 1 to 64 columns. Then
  # comes the END line.
  defp body(data, acc) do
    case next_line(data) do
      {:ok, @end_line, rest} ->
        {:ok, Enum.reverse(acc), rest}

      {:ok, line, rest} when byte_size(line) == @columns ->
        body(rest, [line | acc])

      {:ok, line, rest} when line != "" and byte_size(line) < @columns ->
        case next_line(rest) do
          {:ok, @end_line, rest} -> {:ok, Enum.reverse([line | acc]), rest}
          _ -> :error
        end

      _ ->
        :error
    end
  end

  # A line ends with LF or CRLF. The last line can have no line end.
  defp next_line(data) do
    case :binary.split(data, "\n") do
      [line, rest] -> {:ok, trim_cr(line), rest}
      [line] -> {:ok, trim_cr(line), ""}
    end
  end

  defp trim_cr(line) do
    if String.ends_with?(line, "\r"), do: binary_part(line, 0, byte_size(line) - 1), else: line
  end

  defp skip_whitespace(<<c, rest::binary>>) when c in ~c" \t\r\n", do: skip_whitespace(rest)
  defp skip_whitespace(data), do: data
end
