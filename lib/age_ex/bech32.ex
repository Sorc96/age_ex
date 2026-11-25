defmodule AgeEx.Bech32 do
  @moduledoc false
  # Bech32 (BIP 173) as age uses it: no 90-character limit, one case for the
  # whole string. decode/1 returns the human-readable part in its original case.

  import Bitwise

  @charset "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
  @chars @charset |> String.to_charlist() |> List.to_tuple()
  @generator [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]

  for {char, value} <- Enum.with_index(String.to_charlist(@charset)) do
    defp value(unquote(char)), do: {:ok, unquote(value)}
  end

  defp value(_char), do: :error

  @spec encode(String.t(), binary()) :: String.t()
  def encode(hrp, data) do
    values = to_5bit(data)
    hrp <> "1" <> for(v <- values ++ checksum(hrp, values), into: "", do: <<elem(@chars, v)>>)
  end

  @spec decode(String.t()) :: {:ok, String.t(), binary()} | :error
  def decode(string) do
    lower = String.downcase(string, :ascii)

    with true <- printable?(string),
         true <- string == lower or string == String.upcase(string, :ascii),
         {pos, 1} <- string |> :binary.matches("1") |> List.last(),
         true <- pos > 0 and byte_size(string) - pos - 1 >= 6,
         hrp = binary_part(lower, 0, pos),
         {:ok, values} <- to_values(binary_part(lower, pos + 1, byte_size(lower) - pos - 1)),
         1 <- polymod(hrp_expand(hrp) ++ values),
         {:ok, data} <- from_5bit(Enum.drop(values, -6)) do
      {:ok, binary_part(string, 0, pos), data}
    else
      _ -> :error
    end
  end

  defp printable?(string), do: string |> :binary.bin_to_list() |> Enum.all?(&(&1 in 33..126))

  defp to_values(data) do
    data
    |> :binary.bin_to_list()
    |> Enum.reduce_while({:ok, []}, fn char, {:ok, acc} ->
      case value(char) do
        {:ok, v} -> {:cont, {:ok, [v | acc]}}
        :error -> {:halt, :error}
      end
    end)
    |> case do
      {:ok, values} -> {:ok, Enum.reverse(values)}
      :error -> :error
    end
  end

  defp to_5bit(data) do
    pad = rem(5 - rem(bit_size(data), 5), 5)
    for <<(v::5 <- <<data::bitstring, 0::size(pad)>>)>>, do: v
  end

  # Leftover bits must be fewer than 5 and all zero.
  defp from_5bit(values) do
    bits = for v <- values, into: <<>>, do: <<v::5>>
    size = div(bit_size(bits), 8) * 8
    <<data::bitstring-size(^size), rest::bitstring>> = bits
    pad = bit_size(rest)
    if pad < 5 and rest == <<0::size(pad)>>, do: {:ok, data}, else: :error
  end

  defp checksum(hrp, values) do
    pm = bxor(polymod(hrp_expand(hrp) ++ values ++ [0, 0, 0, 0, 0, 0]), 1)
    for i <- 0..5, do: band(bsr(pm, 5 * (5 - i)), 31)
  end

  defp hrp_expand(hrp) do
    chars = :binary.bin_to_list(hrp)
    Enum.map(chars, &bsr(&1, 5)) ++ [0] ++ Enum.map(chars, &band(&1, 31))
  end

  defp polymod(values) do
    Enum.reduce(values, 1, fn v, chk ->
      top = bsr(chk, 25)
      chk = bxor(bsl(band(chk, 0x1FFFFFF), 5), v)

      @generator
      |> Enum.with_index()
      |> Enum.reduce(chk, fn {g, i}, acc ->
        if band(bsr(top, i), 1) == 1, do: bxor(acc, g), else: acc
      end)
    end)
  end
end
