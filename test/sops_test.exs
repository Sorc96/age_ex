defmodule AgeEx.SopsTest do
  @moduledoc """
  Tests AgeEx.Sops with files from the sops CLI (see test/fixtures/sops/generate.sh).
  """
  use ExUnit.Case, async: true

  @dir Path.expand("fixtures/sops", __DIR__)

  defp fixture(name), do: File.read!(Path.join(@dir, name))

  defp identity(name) do
    {:ok, [identity]} = AgeEx.parse_identities(fixture(name))
    identity
  end

  defp update_json(file, fun), do: file |> JSON.decode!() |> fun.() |> JSON.encode!()

  # Builds an ENC[...] value with the given parts.
  defp enc(ciphertext, iv, tag) do
    "ENC[AES256_GCM,data:#{Base.encode64(ciphertext)},iv:#{Base.encode64(iv)},tag:#{Base.encode64(tag)},type:str]"
  end

  defp parts(value) do
    ["data:" <> data, "iv:" <> iv, "tag:" <> tag, _type] =
      value
      |> String.trim_leading("ENC[AES256_GCM,")
      |> String.trim_trailing("]")
      |> String.split(",")

    {Base.decode64!(data), Base.decode64!(iv), Base.decode64!(tag)}
  end

  describe "files from the sops CLI" do
    test "each recipient decrypts the config file" do
      for key <- ["key1.txt", "key2.txt"] do
        assert AgeEx.Sops.decrypt(fixture("config.exs.sops"), identity(key)) ==
                 {:ok, fixture("config.exs")}
      end
    end

    test "a list of identities works when one matches" do
      identities = [identity("other.txt"), identity("key2.txt")]

      assert AgeEx.Sops.decrypt(fixture("config.exs.sops"), identities) ==
               {:ok, fixture("config.exs")}
    end

    test "an empty file" do
      assert AgeEx.Sops.decrypt(fixture("empty.sops"), identity("key1.txt")) == {:ok, ""}
    end

    test "a 200 KB binary file" do
      {:ok, plaintext} = AgeEx.Sops.decrypt(fixture("large.sops"), identity("key1.txt"))

      assert Base.encode16(:crypto.hash(:sha256, plaintext), case: :lower) ==
               String.trim(fixture("large.sha256"))
    end

    test "extra metadata fields do not matter" do
      file =
        update_json(
          fixture("config.exs.sops"),
          &put_in(&1, ["sops", "unencrypted_suffix"], "_unencrypted")
        )

      assert AgeEx.Sops.decrypt(file, identity("key1.txt")) == {:ok, fixture("config.exs")}
    end
  end

  describe "refused input" do
    test "an identity that is not a recipient" do
      assert AgeEx.Sops.decrypt(fixture("config.exs.sops"), identity("other.txt")) ==
               {:error, :no_match}
    end

    test "an invalid identity" do
      assert AgeEx.Sops.decrypt(fixture("config.exs.sops"), "AGE-SECRET-KEY-1NOPE") ==
               {:error, :invalid_identity}
    end

    test "a SOPS tree file and other files that are not the binary format" do
      key = identity("key1.txt")
      assert AgeEx.Sops.decrypt(fixture("tree.sops.yaml"), key) == {:error, :invalid_file}
      assert AgeEx.Sops.decrypt("not json", key) == {:error, :invalid_file}
      assert AgeEx.Sops.decrypt(~s({"data": "x", "sops": {}}), key) == {:error, :invalid_file}
    end

    test "key groups (Shamir)" do
      file = update_json(fixture("config.exs.sops"), &put_in(&1, ["sops", "key_groups"], []))
      assert AgeEx.Sops.decrypt(file, identity("key1.txt")) == {:error, :unsupported}
    end
  end

  describe "tampered files" do
    test "a changed ciphertext byte" do
      file =
        update_json(fixture("config.exs.sops"), fn doc ->
          {<<first, rest::binary>>, iv, tag} = parts(doc["data"])
          %{doc | "data" => enc(<<Bitwise.bxor(first, 1), rest::binary>>, iv, tag)}
        end)

      assert AgeEx.Sops.decrypt(file, identity("key1.txt")) == {:error, :decrypt_failure}
    end

    test "a changed lastmodified" do
      file =
        update_json(
          fixture("config.exs.sops"),
          &put_in(&1, ["sops", "lastmodified"], "2000-01-01T00:00:00Z")
        )

      assert AgeEx.Sops.decrypt(file, identity("key1.txt")) == {:error, :mac_mismatch}
    end

    test "a MAC from another file" do
      mac = JSON.decode!(fixture("empty.sops"))["sops"]["mac"]
      file = update_json(fixture("config.exs.sops"), &put_in(&1, ["sops", "mac"], mac))
      assert AgeEx.Sops.decrypt(file, identity("key1.txt")) == {:error, :mac_mismatch}
    end

    test "new data encrypted with the real data key fails the MAC check" do
      doc = JSON.decode!(fixture("config.exs.sops"))
      [%{"enc" => enc} | _] = doc["sops"]["age"]
      {:ok, key} = AgeEx.decrypt(enc, identity("key1.txt"))
      iv = :crypto.strong_rand_bytes(32)

      {ciphertext, tag} =
        :crypto.crypto_one_time_aead(
          :aes_256_gcm,
          key,
          iv,
          "config :demo, secret: \"evil\"",
          "data:",
          true
        )

      file = JSON.encode!(%{doc | "data" => enc(ciphertext, iv, tag)})
      assert AgeEx.Sops.decrypt(file, identity("key1.txt")) == {:error, :mac_mismatch}
    end
  end

  describe "ConfigProvider" do
    alias AgeEx.Sops.ConfigProvider

    defp state(key),
      do:
        ConfigProvider.init(
          path: Path.join(@dir, "config.exs.sops"),
          identity_file: Path.join(@dir, key),
          env: :prod
        )

    test "merges the decrypted config" do
      config = ConfigProvider.load([demo: [other: 1, port: 4000]], state("key1.txt"))
      assert config[:demo] |> Enum.sort() == [other: 1, port: 4001, secret: "s3cret"]
    end

    test "stops with an error that does not show the secret" do
      error = assert_raise RuntimeError, fn -> ConfigProvider.load([], state("other.txt")) end
      assert error.message =~ ":no_match"
      refute error.message =~ "s3cret"
    end

    test "stops with an error when the identity file is missing" do
      error = assert_raise RuntimeError, fn -> ConfigProvider.load([], state("missing.txt")) end
      assert error.message =~ ":enoent"
    end
  end
end
