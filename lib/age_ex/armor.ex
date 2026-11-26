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

  @spec decode(binary()) :: {:ok, binary()} | {:error, :armor_failure}
  def decode(data) do
    lines = data |> skip_whitespace() |> :binary.split("\n", [:global]) |> Enum.map(&trim_cr/1)

    with [@begin_line | rest] <- lines,
         {body, [@end_line | after_end]} <- Enum.split_while(rest, &(&1 != @end_line)),
         "" <- after_end |> Enum.join("\n") |> skip_whitespace(),
         true <- valid_lines?(body),
         encoded = Enum.join(body),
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

  # Every line is full except the last one, which is 1 to 64 columns.
  defp valid_lines?([]), do: true

  defp valid_lines?(lines) do
    {full, [last]} = Enum.split(lines, -1)
    Enum.all?(full, &(byte_size(&1) == @columns)) and byte_size(last) in 1..@columns
  end

  defp trim_cr(line) do
    if String.ends_with?(line, "\r"), do: binary_part(line, 0, byte_size(line) - 1), else: line
  end

  defp skip_whitespace(<<c, rest::binary>>) when c in ~c" \t\r\n", do: skip_whitespace(rest)
  defp skip_whitespace(data), do: data
end
