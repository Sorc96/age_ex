defmodule AgeExTest do
  use ExUnit.Case, async: true

  @sizes [0, 1, 65_535, 65_536, 65_537, 2 * 65_536, 200_000]

  setup do
    %{identity: identity, recipient: recipient} = AgeEx.generate_identity()
    %{identity: identity, recipient: recipient}
  end

  describe "round trip" do
    for size <- @sizes, armor <- [false, true] do
      test "#{size} bytes, armor: #{armor}", %{identity: identity, recipient: recipient} do
        plaintext = :crypto.strong_rand_bytes(unquote(size))
        {:ok, file} = AgeEx.encrypt(plaintext, recipient, armor: unquote(armor))
        assert AgeEx.decrypt(file, identity) == {:ok, plaintext}
      end
    end
  end

  test "each of several recipients can decrypt", %{identity: identity, recipient: recipient} do
    other = AgeEx.generate_identity()
    {:ok, file} = AgeEx.encrypt("data", [recipient, other.recipient])
    assert AgeEx.decrypt(file, identity) == {:ok, "data"}
    assert AgeEx.decrypt(file, other.identity) == {:ok, "data"}
  end

  test "a wrong identity gives no match", %{recipient: recipient} do
    {:ok, file} = AgeEx.encrypt("data", recipient)
    assert AgeEx.decrypt(file, AgeEx.generate_identity().identity) == {:error, :no_match}
  end

  test "a changed payload byte gives a payload failure", %{
    identity: identity,
    recipient: recipient
  } do
    {:ok, file} = AgeEx.encrypt("data", recipient)
    size = byte_size(file) - 1
    <<head::binary-size(^size), last>> = file

    assert AgeEx.decrypt(<<head::binary, Bitwise.bxor(last, 1)>>, identity) ==
             {:error, :payload_failure}
  end

  test "recipient/1 matches the generated recipient", %{identity: identity, recipient: recipient} do
    assert AgeEx.recipient(identity) == {:ok, recipient}
  end

  test "bad keys are refused", %{identity: identity, recipient: recipient} do
    assert AgeEx.encrypt("data", []) == {:error, :no_recipients}
    assert AgeEx.encrypt("data", "age1nope") == {:error, :invalid_recipient}
    assert AgeEx.encrypt("data", identity) == {:error, :invalid_recipient}
    assert AgeEx.decrypt("data", recipient) == {:error, :invalid_identity}
    assert AgeEx.decrypt("data", String.downcase(identity)) == {:error, :invalid_identity}
    assert AgeEx.decrypt("data", []) == {:error, :invalid_identity}
  end

  describe "post-quantum keys" do
    setup do
      AgeEx.generate_identity(post_quantum: true)
    end

    test "have the age key format", %{identity: identity, recipient: recipient} do
      assert "AGE-SECRET-KEY-PQ-1" <> _ = identity
      assert "age1pq1" <> _ = recipient
      assert AgeEx.recipient(identity) == {:ok, recipient}
    end

    for size <- [0, 65_537] do
      test "round trip, #{size} bytes", %{identity: identity, recipient: recipient} do
        plaintext = :crypto.strong_rand_bytes(unquote(size))
        {:ok, file} = AgeEx.encrypt(plaintext, recipient, armor: true)
        assert AgeEx.decrypt(file, identity) == {:ok, plaintext}
      end
    end

    test "a wrong identity of either type gives no match", %{recipient: recipient} do
      {:ok, file} = AgeEx.encrypt("data", recipient)
      others = [AgeEx.generate_identity(post_quantum: true), AgeEx.generate_identity()]
      assert AgeEx.decrypt(file, Enum.map(others, & &1.identity)) == {:error, :no_match}
    end

    test "cannot be mixed with X25519 recipients", %{recipient: recipient} do
      assert AgeEx.encrypt("data", [recipient, AgeEx.generate_identity().recipient]) ==
               {:error, :incompatible_recipients}
    end

    test "a recipient with a changed checksum or size is refused", %{recipient: recipient} do
      last = if String.ends_with?(recipient, "q"), do: "p", else: "q"
      changed = binary_part(recipient, 0, byte_size(recipient) - 1) <> last
      assert AgeEx.encrypt("data", changed) == {:error, :invalid_recipient}

      {:ok, "age1pq", key} = AgeEx.Bech32.decode(recipient)
      short = AgeEx.Bech32.encode("age1pq", binary_part(key, 0, 1215))
      assert AgeEx.encrypt("data", short) == {:error, :invalid_recipient}
    end
  end

  test "a ciphertext that is not a binary raises without the identity", %{identity: identity} do
    {error, stacktrace} =
      try do
        AgeEx.decrypt(nil, identity)
      rescue
        error -> {error, __STACKTRACE__}
      end

    assert %ArgumentError{} = error
    refute Exception.format(:error, error, stacktrace) =~ identity
  end

  test "parse_identities/1 skips comments and empty lines", %{identity: identity} do
    text = "# created: today\n# public key: age1...\n#{identity}\n\n"
    assert AgeEx.parse_identities(text) == {:ok, [identity]}
    assert AgeEx.parse_identities("# only a comment\n") == {:error, :invalid_identity}
    assert AgeEx.parse_identities("#{identity}\nnot a key\n") == {:error, :invalid_identity}
  end

  test "parse_identities/1 skips plugin identities", %{identity: identity} do
    plugin = "age-plugin-yubikey" |> AgeEx.Bech32.encode("slot data") |> String.upcase()
    text = "# Recipient: age1yubikey1...\n#{plugin}\n#{identity}\n"
    assert AgeEx.parse_identities(text) == {:ok, [identity]}
    assert AgeEx.parse_identities("#{plugin}\n") == {:error, :invalid_identity}
  end

  # A YubiKey keeps its P-256 key inside. These tests use a software key and
  # decrypt with piv_decrypt/3, which follows age-plugin-yubikey.
  describe "YubiKey recipients" do
    setup do
      p256_key()
    end

    test "only the P-256 key decrypts", %{recipient: recipient} = key do
      {:ok, file} = AgeEx.encrypt("data", recipient)
      assert piv_decrypt(file, key) == {:ok, "data"}
      assert piv_decrypt(file, p256_key()) == :no_match
    end

    test "the stanza has the tag of the key", %{recipient: recipient, public: public} do
      {:ok, file} = AgeEx.encrypt("data", recipient)
      {:ok, %{stanzas: [stanza]}, _payload} = AgeEx.Header.parse(file)
      tag = AgeEx.Header.encode_b64(binary_part(:crypto.hash(:sha256, public), 0, 4))
      assert %{type: "piv-p256", args: [^tag, share], body: <<_::binary-32>>} = stanza
      assert {:ok, <<prefix, _::binary-32>>} = AgeEx.Header.decode_b64(share)
      assert prefix in [2, 3]
    end

    test "can be mixed with X25519 but not with post-quantum recipients",
         %{recipient: recipient} = key do
      x25519 = AgeEx.generate_identity()
      {:ok, file} = AgeEx.encrypt("data", [recipient, x25519.recipient])
      assert piv_decrypt(file, key) == {:ok, "data"}
      assert AgeEx.decrypt(file, x25519.identity) == {:ok, "data"}

      pq = AgeEx.generate_identity(post_quantum: true)

      assert AgeEx.encrypt("data", [recipient, pq.recipient]) ==
               {:error, :incompatible_recipients}
    end

    test "a point that is not a compressed point on the curve is refused", %{public: public} do
      <<_prefix, x::binary-32>> = public

      for key <- [<<4, x::binary>>, <<2, 1::256>>, <<2, -1::256>>, binary_part(public, 0, 32)] do
        assert AgeEx.encrypt("data", AgeEx.Bech32.encode("age1yubikey", key)) ==
                 {:error, :invalid_recipient}
      end
    end
  end

  describe "interop with age-plugin-yubikey" do
    @describetag :age_plugin_yubikey
    @describetag :tmp_dir

    # The plugin encrypts in software, with no YubiKey.
    test "piv_decrypt/3 decrypts the plugin output", %{tmp_dir: dir} do
      %{recipient: recipient} = key = p256_key()
      plain_path = Path.join(dir, "plain")
      out_path = Path.join(dir, "out.age")
      File.write!(plain_path, "data")

      {_, 0} =
        System.cmd("age", ["-r", recipient, "-o", out_path, plain_path], stderr_to_stdout: true)

      assert piv_decrypt(File.read!(out_path), key) == {:ok, "data"}
    end
  end

  defp p256_key do
    {<<4, x::binary-32, y::binary-32>>, secret} = :crypto.generate_key(:ecdh, :secp256r1)
    public = <<2 + rem(:binary.last(y), 2), x::binary>>
    %{secret: secret, public: public, recipient: AgeEx.Bech32.encode("age1yubikey", public)}
  end

  defp piv_decrypt(file, %{secret: secret, public: public}) do
    {:ok, header, payload} = AgeEx.Header.parse(file)
    tag = AgeEx.Header.encode_b64(binary_part(:crypto.hash(:sha256, public), 0, 4))

    case for(%{type: "piv-p256", args: [^tag, share]} = s <- header.stanzas, do: {share, s.body}) do
      [{share, body}] ->
        {:ok, share} = AgeEx.Header.decode_b64(share)
        shared = :crypto.compute_key(:ecdh, share, secret, :secp256r1)
        key = AgeEx.Crypto.hkdf(shared, share <> public, "piv-p256")
        {:ok, file_key} = AgeEx.Crypto.open(key, <<0::96>>, body)
        :ok = AgeEx.Header.verify_mac(header, file_key)
        AgeEx.Payload.decrypt(file_key, payload)

      [] ->
        :no_match
    end
  end

  # Post-quantum keys need age 1.3 or later (see test_helper.exs).
  for {type, keygen_args, tag} <- [
        {"X25519", [], :age_cli},
        {"post-quantum", ["-pq"], :age_cli_pq}
      ] do
    describe "interop with the age CLI, #{type} keys" do
      @describetag tag
      @describetag :tmp_dir

      setup %{tmp_dir: dir} do
        key_file = Path.join(dir, "key.txt")

        {_, 0} =
          System.cmd("age-keygen", unquote(keygen_args) ++ ["-o", key_file],
            stderr_to_stdout: true
          )

        {:ok, [identity]} = AgeEx.parse_identities(File.read!(key_file))
        {recipient, 0} = System.cmd("age-keygen", ["-y", key_file])
        %{dir: dir, key_file: key_file, identity: identity, cli_recipient: String.trim(recipient)}
      end

      test "recipient/1 matches age-keygen -y", %{
        identity: identity,
        cli_recipient: cli_recipient
      } do
        assert AgeEx.recipient(identity) == {:ok, cli_recipient}
      end

      for size <- @sizes, armor <- [false, true] do
        test "age decrypts AgeEx output, #{size} bytes, armor: #{armor}", ctx do
          plaintext = :crypto.strong_rand_bytes(unquote(size))
          {:ok, file} = AgeEx.encrypt(plaintext, ctx.cli_recipient, armor: unquote(armor))
          in_path = Path.join(ctx.dir, "in.age")
          out_path = Path.join(ctx.dir, "out")
          File.write!(in_path, file)

          {_, 0} =
            System.cmd("age", ["-d", "-i", ctx.key_file, "-o", out_path, in_path],
              stderr_to_stdout: true
            )

          assert File.read!(out_path) == plaintext
        end

        test "AgeEx decrypts age output, #{size} bytes, armor: #{armor}", ctx do
          plaintext = :crypto.strong_rand_bytes(unquote(size))
          plain_path = Path.join(ctx.dir, "plain")
          out_path = Path.join(ctx.dir, "out.age")
          File.write!(plain_path, plaintext)
          args = if unquote(armor), do: ["-a"], else: []

          {_, 0} =
            System.cmd("age", args ++ ["-r", ctx.cli_recipient, "-o", out_path, plain_path],
              stderr_to_stdout: true
            )

          assert AgeEx.decrypt(File.read!(out_path), ctx.identity) == {:ok, plaintext}
        end
      end
    end
  end
end
