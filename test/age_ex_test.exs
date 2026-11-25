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

  test "parse_identities/1 skips comments and empty lines", %{identity: identity} do
    text = "# created: today\n# public key: age1...\n#{identity}\n\n"
    assert AgeEx.parse_identities(text) == {:ok, [identity]}
    assert AgeEx.parse_identities("# only a comment\n") == {:error, :invalid_identity}
    assert AgeEx.parse_identities("#{identity}\nnot a key\n") == {:error, :invalid_identity}
  end

  describe "interop with the age CLI" do
    @describetag :age_cli
    @describetag :tmp_dir

    setup %{tmp_dir: dir} do
      key_file = Path.join(dir, "key.txt")
      {_, 0} = System.cmd("age-keygen", ["-o", key_file], stderr_to_stdout: true)
      {:ok, [identity]} = AgeEx.parse_identities(File.read!(key_file))
      {recipient, 0} = System.cmd("age-keygen", ["-y", key_file])
      %{dir: dir, key_file: key_file, identity: identity, cli_recipient: String.trim(recipient)}
    end

    test "recipient/1 matches age-keygen -y", %{identity: identity, cli_recipient: cli_recipient} do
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
