defmodule AgeEx.Header do
  @moduledoc false
  # The age v1 header: the version line, the recipient stanzas, and the header
  # MAC. The parser is strict: LF line ends, canonical unpadded base64, body
  # lines of 64 columns that end with one shorter line.

  alias AgeEx.Crypto

  @version_line "age-encryption.org/v1"
  @columns 64
  # " " + 43 base64 characters (32 bytes) + "\n"
  @mac_suffix_size 45

  @type stanza :: %{type: String.t(), args: [String.t()], body: binary()}
  @type t :: %{stanzas: [stanza()], unsigned: binary(), mac: binary()}

  @spec encode([stanza()], binary()) :: binary()
  def encode(stanzas, file_key) do
    unsigned =
      IO.iodata_to_binary([@version_line, "\n", Enum.map(stanzas, &encode_stanza/1), "---"])

    unsigned <> " " <> encode_b64(mac(file_key, unsigned)) <> "\n"
  end

  @spec parse(binary()) :: {:ok, t(), binary()} | {:error, :header_failure}
  def parse(ciphertext) do
    with {:ok, @version_line, rest} <- line(ciphertext),
         {:ok, stanzas, mac, payload} <- stanzas(rest, []) do
      unsigned =
        binary_part(ciphertext, 0, byte_size(ciphertext) - byte_size(payload) - @mac_suffix_size)

      {:ok, %{stanzas: stanzas, unsigned: unsigned, mac: mac}, payload}
    else
      _ -> {:error, :header_failure}
    end
  end

  @spec verify_mac(t(), binary()) :: :ok | {:error, :hmac_failure}
  def verify_mac(%{unsigned: unsigned, mac: mac}, file_key) do
    if :crypto.hash_equals(mac(file_key, unsigned), mac), do: :ok, else: {:error, :hmac_failure}
  end

  @spec encode_b64(binary()) :: String.t()
  def encode_b64(data), do: Base.encode64(data, padding: false)

  # Canonical unpadded base64 only.
  @spec decode_b64(String.t()) :: {:ok, binary()} | :error
  def decode_b64(string) do
    with {:ok, data} <- Base.decode64(string, padding: false),
         ^string <- encode_b64(data) do
      {:ok, data}
    else
      _ -> :error
    end
  end

  defp mac(file_key, unsigned) do
    :crypto.mac(:hmac, :sha256, Crypto.hkdf(file_key, "", "header"), unsigned)
  end

  defp encode_stanza(%{type: type, args: args, body: body}) do
    ["-> ", Enum.join([type | args], " "), "\n", body_lines(encode_b64(body))]
  end

  # Full lines, then one shorter line. It is empty when the length is a multiple of 64.
  defp body_lines(<<line::binary-size(@columns), rest::binary>>),
    do: [line, "\n" | body_lines(rest)]

  defp body_lines(last), do: [last, "\n"]

  defp stanzas(data, acc) do
    case line(data) do
      {:ok, "-> " <> args, rest} ->
        with {:ok, [type | args]} <- parse_args(args),
             {:ok, body, rest} <- body(rest, []) do
          stanzas(rest, [%{type: type, args: args, body: body} | acc])
        end

      {:ok, "--- " <> mac, payload} ->
        with {:ok, <<_::binary-32>> = mac} <- decode_b64(mac) do
          {:ok, Enum.reverse(acc), mac, payload}
        end

      _ ->
        :error
    end
  end

  # Arguments are separated by one space and contain only printable ASCII.
  defp parse_args(string) do
    args = :binary.split(string, " ", [:global])
    if Enum.all?(args, &valid_arg?/1), do: {:ok, args}, else: :error
  end

  # Reads the bytes in place. A list of the bytes uses much more memory.
  defp valid_arg?(""), do: false
  defp valid_arg?(arg), do: printable?(arg)

  defp printable?(<<c, rest::binary>>) when c in 0x21..0x7E, do: printable?(rest)
  defp printable?(<<>>), do: true
  defp printable?(_arg), do: false

  defp body(data, acc) do
    case line(data) do
      {:ok, line, rest} when byte_size(line) == @columns ->
        body(rest, [acc, line])

      {:ok, line, rest} when byte_size(line) < @columns ->
        with {:ok, body} <- decode_b64(IO.iodata_to_binary([acc, line])), do: {:ok, body, rest}

      _ ->
        :error
    end
  end

  defp line(data) do
    case :binary.split(data, "\n") do
      [line, rest] -> {:ok, line, rest}
      _ -> :error
    end
  end
end
