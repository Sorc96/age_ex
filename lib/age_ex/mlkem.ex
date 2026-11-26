defmodule AgeEx.MLKEM do
  @moduledoc false
  # ML-KEM-768 key generation from a seed (FIPS 203, Algorithms 13 and 16).
  # OTP encapsulates and decapsulates, but it takes only the expanded
  # 2400-byte decapsulation key. age stores a seed, so this module makes the
  # keys from the seed. Polynomials are lists of 256 coefficients mod q.

  import Bitwise

  @q 3329
  @k 3

  bitrev7 = fn i -> for b <- 0..6, reduce: 0, do: (acc -> acc ||| (i >>> b &&& 1) <<< (6 - b)) end
  # zetas[i] = 17^BitRev7(i) mod q, for the NTT.
  @zetas List.to_tuple(for i <- 0..127, do: rem(Integer.pow(17, bitrev7.(i)), 3329))
  # gammas[i] = 17^(2 * BitRev7(i) + 1) mod q, for the multiplication of NTTs.
  @gammas for i <- 0..127, do: rem(Integer.pow(17, 2 * bitrev7.(i) + 1), 3329)

  @doc "Returns `{ek, dk}`: the 1184-byte encapsulation key and the 2400-byte decapsulation key."
  @spec key_gen(<<_::256>>, <<_::256>>) :: {binary(), binary()}
  def key_gen(<<d::binary-32>>, <<z::binary-32>>) do
    <<rho::binary-32, sigma::binary-32>> = :crypto.hash(:sha3_512, d <> <<@k>>)
    a_hat = for i <- 0..(@k - 1), do: for(j <- 0..(@k - 1), do: sample_ntt(rho <> <<j, i>>))
    s_hat = for n <- 0..(@k - 1), do: ntt(sample_cbd(sigma, n))
    e_hat = for n <- @k..(2 * @k - 1), do: ntt(sample_cbd(sigma, n))

    t_hat =
      for {row, e} <- Enum.zip(a_hat, e_hat) do
        row
        |> Enum.zip_with(s_hat, &multiply_ntts/2)
        |> Enum.reduce(e, &add/2)
      end

    ek = IO.iodata_to_binary([Enum.map(t_hat, &encode12/1), rho])
    dk = IO.iodata_to_binary([Enum.map(s_hat, &encode12/1), ek, :crypto.hash(:sha3_256, ek), z])
    {ek, dk}
  end

  # Algorithm 7: rejection sampling from SHAKE128. 840 bytes are almost always
  # enough. If not, a longer output of the same XOF gives the next bytes.
  defp sample_ntt(seed, size \\ 840) do
    case take_coefficients(:crypto.hash_xof(:shake128, seed, size * 8), 0, []) do
      {:ok, coefficients} -> coefficients
      :more -> sample_ntt(seed, size * 2)
    end
  end

  defp take_coefficients(_stream, 256, acc), do: {:ok, Enum.reverse(acc)}

  defp take_coefficients(<<c0, c1, c2, rest::binary>>, n, acc) do
    {n, acc} = keep(c0 + 256 * (c1 &&& 15), n, acc)
    {n, acc} = keep((c1 >>> 4) + 16 * c2, n, acc)
    take_coefficients(rest, n, acc)
  end

  defp take_coefficients(_stream, _n, _acc), do: :more

  defp keep(value, n, acc) when value < @q and n < 256, do: {n + 1, [value | acc]}
  defp keep(_value, n, acc), do: {n, acc}

  # Algorithm 8 with eta = 2, from PRF(sigma, n) = SHAKE256(sigma || n), 128
  # bytes. Each 4 bits give one coefficient: (b0 + b1) - (b2 + b3).
  defp sample_cbd(sigma, n) do
    for <<byte <- :crypto.hash_xof(:shake256, sigma <> <<n>>, 128 * 8)>>,
        bits <- [byte &&& 15, byte >>> 4] do
      x = (bits &&& 1) + (bits >>> 1 &&& 1)
      y = (bits >>> 2 &&& 1) + (bits >>> 3 &&& 1)
      rem(x - y + @q, @q)
    end
  end

  # Algorithm 9. Each layer splits the polynomial into blocks of 2 * len and
  # takes the next zeta for each block.
  defp ntt(f) do
    {f, _i} =
      Enum.reduce([128, 64, 32, 16, 8, 4, 2], {f, 1}, fn len, {f, i} ->
        {blocks, i} =
          f
          |> Enum.chunk_every(2 * len)
          |> Enum.map_reduce(i, fn block, i ->
            {butterflies(block, len, elem(@zetas, i)), i + 1}
          end)

        {Enum.concat(blocks), i}
      end)

    f
  end

  defp butterflies(block, len, zeta) do
    {low, high} = Enum.split(block, len)

    {low, high} =
      low
      |> Enum.zip_with(high, fn a, b ->
        t = rem(zeta * b, @q)
        {rem(a + t, @q), rem(a - t + @q, @q)}
      end)
      |> Enum.unzip()

    low ++ high
  end

  # Algorithms 11 and 12.
  defp multiply_ntts(f, g) do
    [Enum.chunk_every(f, 2), Enum.chunk_every(g, 2), @gammas]
    |> Enum.zip_with(fn [[a0, a1], [b0, b1], gamma] ->
      [rem(a0 * b0 + a1 * b1 * gamma, @q), rem(a0 * b1 + a1 * b0, @q)]
    end)
    |> Enum.concat()
  end

  defp add(f, g), do: Enum.zip_with(f, g, &rem(&1 + &2, @q))

  # Algorithm 5 with d = 12: two coefficients in three bytes, low bits first.
  defp encode12(f) do
    for [a, b] <- Enum.chunk_every(f, 2), into: <<>>, do: <<a ||| b <<< 12::little-24>>
  end
end
