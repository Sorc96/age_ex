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

    test "a post-quantum key decrypts the config file" do
      assert AgeEx.Sops.decrypt(fixture("config.exs.pq.sops"), identity("pq.txt")) ==
               {:ok, fixture("config.exs")}

      assert AgeEx.Sops.decrypt(fixture("config.exs.pq.sops"), identity("key1.txt")) ==
               {:error, :no_match}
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
      assert AgeEx.Sops.decrypt(fixture("tree.sops.yaml"), key) == {:error, :invalid_document}
      assert AgeEx.Sops.decrypt("not json", key) == {:error, :invalid_document}
      assert AgeEx.Sops.decrypt(~s({"data": "x", "sops": {}}), key) == {:error, :invalid_document}

      number_data = fixture("number_data.sops.json")
      assert AgeEx.Sops.decrypt_json(number_data, key) == {:ok, %{"data" => 5}}
      assert AgeEx.Sops.decrypt(number_data, key) == {:error, :invalid_document}
    end

    test "a document that is not a binary raises without the identity" do
      key = identity("key1.txt")

      for fun <- [&AgeEx.Sops.decrypt/2, &AgeEx.Sops.decrypt_json/2] do
        {error, stacktrace} =
          try do
            fun.(nil, key)
          rescue
            error -> {error, __STACKTRACE__}
          end

        assert %ArgumentError{} = error
        refute Exception.format(:error, error, stacktrace) =~ key
      end
    end

    test "key groups (Shamir)" do
      file = update_json(fixture("config.exs.sops"), &put_in(&1, ["sops", "key_groups"], []))
      assert AgeEx.Sops.decrypt(file, identity("key1.txt")) == {:error, :unsupported}
    end
  end

  describe "tampered files" do
    # OpenSSL raises for an IV over 128 bytes, with the data key in the
    # exception. The decrypt must return an error tuple.
    test "an IV that is not 32 bytes is refused" do
      doc = fixture("tree.sops.json")
      [iv] = Regex.run(~r/iv:([^,]+)/, doc, capture: :all_but_first)

      for size <- [12, 129] do
        file = String.replace(doc, iv, Base.encode64(:binary.copy(<<1>>, size)), global: false)
        assert AgeEx.Sops.decrypt_json(file, identity("key1.txt")) == {:error, :invalid_document}
      end
    end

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

  describe "JSON files" do
    @tree %{
      "name" => "demo",
      "db" => %{
        "password" => "s3cret",
        "port" => 5432,
        "ratio" => 0.25,
        "ssl" => true,
        "empty" => "",
        "none" => nil
      },
      "list" => ["a", 2, ["b"], %{"k" => "v"}, false],
      "big" => 1_000_000_000_000_000_000_000,
      "unicode" => "žluťoučký kůň",
      "public_unencrypted" => %{
        "port" => 4000,
        "small" => 1.0e-7,
        "on" => false,
        "list" => [1.5, "x"]
      }
    }

    defp decrypt_json(file), do: AgeEx.Sops.decrypt_json(file, identity("key1.txt"))

    defp encrypted_value(file, key) do
      [value] = Regex.run(~r/"#{key}": ("ENC\[[^"]+")/, file, capture: :all_but_first)
      value
    end

    test "decrypts all value types" do
      assert decrypt_json(fixture("tree.sops.json")) == {:ok, @tree}
    end

    test "encrypted_regex and mac_only_encrypted" do
      file = fixture("regex.sops.json")
      assert file =~ ~s("name": "demo")
      assert decrypt_json(file) == {:ok, @tree}
    end

    test "a binary-format file is a JSON file with one value" do
      assert decrypt_json(fixture("config.exs.sops")) == {:ok, %{"data" => fixture("config.exs")}}

      assert AgeEx.Sops.decrypt(fixture("tree.sops.json"), identity("key1.txt")) ==
               {:error, :invalid_document}
    end

    test "a value moved to another key does not decrypt" do
      file = fixture("tree.sops.json")
      name = encrypted_value(file, "name")
      unicode = encrypted_value(file, "unicode")

      file =
        file
        |> String.replace(name, "SWAP")
        |> String.replace(unicode, name)
        |> String.replace("SWAP", unicode)

      assert decrypt_json(file) == {:error, :decrypt_failure}
    end

    test "a changed unencrypted value fails the MAC check" do
      file = String.replace(fixture("tree.sops.json"), "4000", "4001")
      assert decrypt_json(file) == {:error, :mac_mismatch}
    end

    test "with mac_only_encrypted, the MAC does not cover unencrypted values" do
      file = String.replace(fixture("regex.sops.json"), "4000", "4001")
      assert {:ok, %{"public_unencrypted" => %{"port" => 4001}}} = decrypt_json(file)
    end

    test "a changed key order fails the MAC check" do
      file = fixture("tree.sops.json") |> JSON.decode!() |> JSON.encode!()
      assert decrypt_json(file) == {:error, :mac_mismatch}
    end

    test "an encrypted value in clear text is refused" do
      file = fixture("tree.sops.json")
      file = String.replace(file, encrypted_value(file, "name"), ~s("demo"))
      assert decrypt_json(file) == {:error, :invalid_document}
    end

    test "a duplicate key is refused" do
      file =
        String.replace(fixture("tree.sops.json"), "{", ~s({"public_unencrypted": {},),
          global: false
        )

      assert decrypt_json(file) == {:error, :invalid_document}
    end

    # PCRE stops at its match limit after about 100 ms on the key
    # "public_unencrypted". The decrypt must stop there too.
    test "a regex that reaches the PCRE match limit is refused" do
      file =
        update_json(
          fixture("regex.sops.json"),
          &put_in(&1, ["sops", "encrypted_regex"], "^(?:[a-z_]|\\w|.)+\\d$")
        )

      assert decrypt_json(file) == {:error, :invalid_document}
    end

    # update_json/2 would change the key order, and the MAC depends on it.
    test "unencrypted_regex" do
      with_regex = fn regex ->
        String.replace(
          fixture("tree.sops.json"),
          ~s("unencrypted_suffix": "_unencrypted"),
          ~s("unencrypted_regex": "#{regex}")
        )
      end

      assert decrypt_json(with_regex.("_unencrypted$")) == {:ok, @tree}

      # The clear values under "public_unencrypted" are then read as encrypted.
      assert decrypt_json(with_regex.("^nothing$")) == {:error, :invalid_document}
    end

    test "more than one encryption rule is refused" do
      file =
        update_json(fixture("tree.sops.json"), &put_in(&1, ["sops", "encrypted_suffix"], "_enc"))

      assert decrypt_json(file) == {:error, :invalid_document}
    end
  end

  describe "dotenv files" do
    @comments %{"HOST" => "example.com", "PORT" => "4000", "DEBUG" => "false", "TOKEN" => "t0ken"}

    defp decrypt_dotenv(file), do: AgeEx.Sops.decrypt_dotenv(file, identity("key1.txt"))

    defp dotenv_value(file, name) do
      [value] = Regex.run(~r/^#{name}=(.*)$/m, file, capture: :all_but_first)
      value
    end

    test "decrypts the values" do
      assert decrypt_dotenv(fixture("secrets.sops.env")) ==
               {:ok,
                %{
                  "DB_PASSWORD" => "s3cret",
                  "EMPTY" => "",
                  "MULTI" => "\"line 1\nline 2\"",
                  "PORT_unencrypted" => "4000",
                  "UNICODE" => "žluťoučký kůň"
                }}
    end

    test "unencrypted_comment_regex with mac_only_encrypted" do
      file = fixture("unencrypted_comment.sops.env")
      assert file =~ "\nHOST=example.com\n"
      assert decrypt_dotenv(file) == {:ok, @comments}
    end

    test "encrypted_comment_regex" do
      file = fixture("encrypted_comment.sops.env")
      assert file =~ "\nPORT=4000\n"
      assert decrypt_dotenv(file) == {:ok, @comments}
    end

    test "a file in another format is refused" do
      assert decrypt_dotenv(fixture("tree.sops.json")) == {:error, :invalid_document}

      assert AgeEx.Sops.decrypt_json(fixture("secrets.sops.env"), identity("key1.txt")) ==
               {:error, :invalid_document}
    end

    test "a value moved to another name does not decrypt" do
      file = fixture("secrets.sops.env")
      password = dotenv_value(file, "DB_PASSWORD")
      unicode = dotenv_value(file, "UNICODE")

      file =
        file
        |> String.replace(password, "SWAP")
        |> String.replace(unicode, password)
        |> String.replace("SWAP", unicode)

      assert decrypt_dotenv(file) == {:error, :decrypt_failure}
    end

    test "a changed unencrypted value fails the MAC check" do
      file =
        String.replace(
          fixture("secrets.sops.env"),
          "PORT_unencrypted=4000",
          "PORT_unencrypted=4001"
        )

      assert decrypt_dotenv(file) == {:error, :mac_mismatch}
    end

    test "the MAC does not cover comments" do
      file = String.replace(fixture("secrets.sops.env"), ~r/^#.*$/m, "# changed", global: false)
      assert {:ok, %{"DB_PASSWORD" => "s3cret"}} = decrypt_dotenv(file)
    end

    test "a comment that no longer matches makes a clear value invalid" do
      file =
        String.replace(fixture("unencrypted_comment.sops.env"), "# sops:public", "# other",
          global: false
        )

      assert decrypt_dotenv(file) == {:error, :invalid_document}
    end

    test "an encrypted value after a new matching comment fails the MAC check" do
      file =
        String.replace(fixture("unencrypted_comment.sops.env"), "TOKEN=", "# sops:public\nTOKEN=")

      assert decrypt_dotenv(file) == {:error, :mac_mismatch}

      file = String.replace(fixture("encrypted_comment.sops.env"), "# sops:secret\n", "")
      assert decrypt_dotenv(file) == {:error, :mac_mismatch}
    end

    # SOPS works the same way: with mac_only_encrypted, the MAC does not cover
    # values that are not encrypted.
    test "with mac_only_encrypted, a new clear value after a matching comment passes" do
      file =
        String.replace(
          fixture("unencrypted_comment.sops.env"),
          "DEBUG=false\n",
          "DEBUG=false\n# sops:public\nEXTRA=1\n"
        )

      assert {:ok, %{"EXTRA" => "1"}} = decrypt_dotenv(file)
    end

    test "metadata as text" do
      file = fixture("unencrypted_comment.sops.env")
      lines = String.replace(file, "sops_mac_only_encrypted=true", "sops_mac_only_encrypted=1")
      assert decrypt_dotenv(lines) == {:ok, @comments}

      for {from, to} <- [
            {"sops_mac_only_encrypted=true", "sops_mac_only_encrypted=maybe"},
            # A list with no first item.
            {"sops_age__list_0__", "sops_age__list_1__"},
            {"sops_age__list_0__", "sops_age__list_x__"},
            # A path that is both a value and a parent.
            {"sops_lastmodified=", "sops_age=x\nsops_lastmodified="},
            {"sops_lastmodified=", "sops_lastmodified=x\nsops_lastmodified="},
            {"HOST=example.com", "HOST"},
            {"HOST=example.com", "HOST=example.com\xFF"}
          ] do
        assert decrypt_dotenv(String.replace(file, from, to)) == {:error, :invalid_document},
               "with #{inspect(to)}"
      end
    end
  end

  describe "INI files" do
    @ini_comments %{
      "DEFAULT" => %{},
      "server" => %{"host" => "example.com", "port" => "4000", "token" => "t0ken", "key" => "k3y"},
      "public" => %{"url" => "https://example.com"}
    }

    defp decrypt_ini(file), do: AgeEx.Sops.decrypt_ini(file, identity("key1.txt"))

    defp ini_value(file, key) do
      [value] = Regex.run(~r/^#{key} *= (.*)$/m, file, capture: :all_but_first)
      value
    end

    test "decrypts the values" do
      assert decrypt_ini(fixture("secrets.sops.ini")) ==
               {:ok,
                %{
                  "DEFAULT" => %{"name" => "demo"},
                  "db" => %{
                    "password" => "s3cret",
                    "port" => "5432",
                    "url" => "postgres://host/db;sslmode=require",
                    "padded" => "  spaced  ",
                    "empty" => "",
                    "multi" => "line 1\nline 2",
                    "public_unencrypted" => "4000"
                  },
                  "unicode" => %{"text" => "žluťoučký kůň"}
                }}
    end

    # The comment above "host" applies to "port", and the comment above the
    # [public] header applies to "url".
    test "unencrypted_comment_regex with mac_only_encrypted" do
      file = fixture("unencrypted_comment.sops.ini")
      assert ini_value(file, "host") =~ "ENC["
      assert ini_value(file, "port") == "4000"
      assert ini_value(file, "url") == "https://example.com"
      assert decrypt_ini(file) == {:ok, @ini_comments}
    end

    test "encrypted_comment_regex" do
      file = fixture("encrypted_comment.sops.ini")
      assert ini_value(file, "token") == "t0ken"
      assert ini_value(file, "key") =~ "ENC["
      assert decrypt_ini(file) == {:ok, @ini_comments}
    end

    test "a file in another format is refused" do
      for name <- ["tree.sops.json", "secrets.sops.env"] do
        assert decrypt_ini(fixture(name)) == {:error, :invalid_document}
      end
    end

    test "a value moved to another section does not decrypt" do
      file = fixture("secrets.sops.ini")
      password = ini_value(file, "password")
      text = ini_value(file, "text")

      file =
        file
        |> String.replace(password, "SWAP")
        |> String.replace(text, password)
        |> String.replace("SWAP", text)

      assert decrypt_ini(file) == {:error, :decrypt_failure}
    end

    test "a changed unencrypted value fails the MAC check" do
      file = String.replace(fixture("secrets.sops.ini"), "= 4000", "= 4001")
      assert decrypt_ini(file) == {:error, :mac_mismatch}
    end

    test "a comment that no longer matches makes a clear value invalid" do
      file =
        String.replace(fixture("unencrypted_comment.sops.ini"), "; sops:public\n", "",
          global: false
        )

      assert decrypt_ini(file) == {:error, :invalid_document}
    end

    test "duplicate and missing sections and keys are refused" do
      file = fixture("secrets.sops.ini")

      for {from, to} <- [
            {"[sops]", "[db]\n[sops]"},
            {"[unicode]", "[sops]"},
            {"[sops]", "[other]"},
            {"text =", "text = x\ntext ="},
            {"[db]", "[db"}
          ] do
        assert decrypt_ini(String.replace(file, from, to)) == {:error, :invalid_document},
               "with #{inspect(to)}"
      end
    end
  end

  describe "INI parser" do
    alias AgeEx.Sops.Ini

    # The values match what sops 3.13.0 (go-ini 1.67.2) reads from this text.
    test "reads values as go-ini does" do
      text = """
      top = before any section ; inline
         indented = yes
      [ spaced ]  ; header comment
      colon: value
      inline = a # b ; c
      hashnospace = a#b
      dq = "  quoted  "
      sq = 'single'
      notsurrounded = "a"b"
      cont = one \\
         two\\
      three
      contstop = x \\

      after = y
      bt = `has ; semicolon`
      btmulti = `line 1
      line 2` ; after
      tq = \"""triple "quoted" value\"""
      tqmulti = \"""first
        second
      \"""   # trailing
      "quoted key" = qk
      `bt=key` = bk
      \"""tri`key\""" = tk
      empty =
        spaces =
      ; one
      ; two
      [s]
      - = auto1
      - = auto2
      """

      assert Ini.parse("﻿" <> text) ==
               {:ok,
                [
                  {"DEFAULT", "",
                   [{"top", "before any section", "; inline"}, {"indented", "yes", ""}]},
                  {" spaced ", "; header comment",
                   [
                     {"colon", "value", ""},
                     {"inline", "a", "# b ; c"},
                     {"hashnospace", "a", "#b"},
                     {"dq", "  quoted  ", ""},
                     {"sq", "single", ""},
                     {"notsurrounded", ~s("a"b"), ""},
                     {"cont", "one twothree", ""},
                     {"contstop", "x ", ""},
                     {"after", "y", ""},
                     {"bt", "has ; semicolon", ""},
                     {"btmulti", "line 1\nline 2", "; after"},
                     {"tq", ~s(triple "quoted" value), ""},
                     {"tqmulti", "first\n  second\n", "# trailing"},
                     {"quoted key", "qk", ""},
                     {"bt=key", "bk", ""},
                     {"tri`key", "tk", ""},
                     {"empty", "", ""},
                     {"spaces", "", ""}
                   ]},
                  {"s", "; one\n; two", [{"#1", "auto1", ""}, {"#2", "auto2", ""}]}
                ]}
    end

    test "refuses text that go-ini refuses" do
      for text <- ["[unclosed\n", "[]\n", "no delimiter\n", "= x\n", ~s("" = x\n), "k = `open\n"] do
        assert Ini.parse(text) == :error, "with #{inspect(text)}"
      end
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

    test "reads a post-quantum key file" do
      state =
        ConfigProvider.init(
          path: Path.join(@dir, "config.exs.pq.sops"),
          identity_file: Path.join(@dir, "pq.txt")
        )

      assert ConfigProvider.load([], state)[:demo] |> Enum.sort() == [
               port: 4001,
               secret: "s3cret"
             ]
    end

    test "stops with an error that does not show the secret" do
      error = assert_raise RuntimeError, fn -> ConfigProvider.load([], state("other.txt")) end
      assert error.message =~ ":no_match"
      refute error.message =~ "s3cret"
    end

    for {file, type} <- [
          {"syntax_error.exs.sops", "SyntaxError"},
          {"raise_error.exs.sops", "ArgumentError"}
        ] do
      test "an error in the config code does not show the secret: #{file}" do
        path = Path.join(@dir, unquote(file))
        state = ConfigProvider.init(path: path, identity_file: Path.join(@dir, "key1.txt"))

        {error, stacktrace} =
          try do
            ConfigProvider.load([], state)
          rescue
            error -> {error, __STACKTRACE__}
          end

        assert error.message =~ "could not evaluate #{path}"
        assert error.message =~ unquote(type)
        refute Exception.format(:error, error, stacktrace) =~ "s3cret"
      end
    end

    test "stops with an error when the identity file is missing" do
      error = assert_raise RuntimeError, fn -> ConfigProvider.load([], state("missing.txt")) end
      assert error.message =~ ":enoent"
    end

    # Sets a variable with a name that no other test uses, because the tests
    # run at the same time.
    defp env_state(value) do
      var = "AGE_EX_TEST_KEY_#{System.unique_integer([:positive])}"
      if value, do: System.put_env(var, value)
      on_exit(fn -> System.delete_env(var) end)

      state = ConfigProvider.init(path: Path.join(@dir, "config.exs.sops"), identity_env: var)
      {var, state}
    end

    test "reads the key from an environment variable" do
      {_var, state} = env_state(fixture("key2.txt"))
      config = ConfigProvider.load([], state)
      assert config[:demo] |> Enum.sort() == [port: 4001, secret: "s3cret"]
    end

    test "stops with an error when the environment variable is not set" do
      {var, state} = env_state(nil)
      error = assert_raise RuntimeError, fn -> ConfigProvider.load([], state) end
      assert error.message =~ "{:identity_env, #{inspect(var)}, :not_set}"
    end

    test "stops with an error that does not show an invalid key" do
      {_var, state} = env_state("AGE-SECRET-KEY-1NOTAKEY")
      error = assert_raise RuntimeError, fn -> ConfigProvider.load([], state) end
      assert error.message =~ ":invalid_identity"
      refute error.message =~ "NOTAKEY"
    end

    test "needs exactly one of identity_file and identity_env" do
      path = Path.join(@dir, "config.exs.sops")

      assert_raise ArgumentError, ~r/give one of/, fn -> ConfigProvider.init(path: path) end

      assert_raise ArgumentError, ~r/give one of/, fn ->
        ConfigProvider.init(path: path, identity_file: "key.txt", identity_env: "KEY")
      end
    end
  end
end
