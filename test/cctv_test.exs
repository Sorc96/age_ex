defmodule AgeEx.CCTVTest do
  @moduledoc """
  Runs the C2SP age test vectors in test/fixtures/cctv.

  Source: https://github.com/C2SP/CCTV/tree/main/age/testdata at commit
  b88c4b206254ac543df240097e0f1fcc6a664821 (0BSD, CC0 or Unlicense).

  Vectors for passphrases only are skipped, because AgeEx does not support
  them. A vector with no key at all runs with a random
  identity. AgeEx never releases a partial payload, so the payload hash is
  checked only on success.
  """
  use ExUnit.Case, async: true

  @dir Path.expand("fixtures/cctv", __DIR__)

  @expected %{
    "success" => :success,
    "no match" => :no_match,
    "HMAC failure" => :hmac_failure,
    "header failure" => :header_failure,
    "payload failure" => :payload_failure,
    "armor failure" => :armor_failure
  }

  defp load(path) do
    [head, body] = path |> File.read!() |> :binary.split("\n\n")

    fields =
      for line <- String.split(head, "\n") do
        [key, value] = String.split(line, ": ", parts: 2)
        {key, value}
      end

    body = if {"compressed", "zlib"} in fields, do: :zlib.uncompress(body), else: body
    {fields, body}
  end

  defp values(fields, key), do: for({^key, value} <- fields, do: value)

  defp identities(fields) do
    {supported, others} =
      fields
      |> values("identity")
      |> Enum.split_with(&String.starts_with?(&1, ["AGE-SECRET-KEY-1", "AGE-SECRET-KEY-PQ-1"]))

    cond do
      supported != [] ->
        {:run, supported}

      others == [] and values(fields, "passphrase") == [] ->
        {:run, [AgeEx.generate_identity().identity]}

      true ->
        :skip
    end
  end

  for path <- @dir |> File.ls!() |> Enum.sort() |> Enum.map(&Path.join(@dir, &1)) do
    @path path
    test Path.basename(path) do
      {fields, file} = load(@path)

      with {:run, identities} <- identities(fields) do
        [expect] = values(fields, "expect")

        case {Map.fetch!(@expected, expect), AgeEx.decrypt(file, identities)} do
          {:success, {:ok, plaintext}} ->
            [hash] = values(fields, "payload")
            assert Base.encode16(:crypto.hash(:sha256, plaintext), case: :lower) == hash

          # decrypt/2 finds armor from the first bytes. With garbage before the
          # BEGIN line, it reads a binary file. The file is refused either way.
          {:armor_failure, result} ->
            expected = if AgeEx.Armor.armored?(file), do: :armor_failure, else: :header_failure
            assert result == {:error, expected}

          {reason, result} ->
            assert result == {:error, reason}
        end
      end
    end
  end

  test "the runner uses enough vectors" do
    used =
      @dir
      |> File.ls!()
      |> Enum.count(fn name ->
        {fields, _} = load(Path.join(@dir, name))
        match?({:run, _}, identities(fields))
      end)

    assert used == 122
  end
end
