defmodule AgeEx.Sops.Value do
  @moduledoc false
  # One SOPS value. An encrypted value is an "ENC[...]" text that holds the
  # AES-256-GCM ciphertext and the type of the plaintext. Each function that
  # gives a value also gives the bytes that SOPS adds to the MAC for it.

  @type result :: {:ok, {term(), binary()}} | {:error, :invalid_document | :decrypt_failure}

  @doc "Decrypts an encrypted value. `aad` is the path of keys to the value."
  @spec decrypt(term(), binary(), binary()) :: result()
  def decrypt(text, aad, key) when is_binary(text) do
    with {:ok, plaintext, type} <- open(text, aad, key), do: typed(plaintext, type)
  end

  def decrypt(_text, _aad, _key), do: {:error, :invalid_document}

  @doc "Gives a value that is not encrypted."
  @spec clear(binary() | boolean() | {:number, String.t()}) :: result()
  def clear(text) when is_binary(text), do: {:ok, {text, text}}
  def clear(true), do: {:ok, {true, "True"}}
  def clear(false), do: {:ok, {false, "False"}}

  def clear({:number, text}) do
    case Float.parse(text) do
      {float, ""} -> {:ok, number(float)}
      _ -> {:error, :invalid_document}
    end
  end

  @doc "Decrypts an encrypted value to its plaintext and its type, with no type conversion."
  @spec open(binary(), binary(), binary()) ::
          {:ok, binary(), String.t()} | {:error, :invalid_document | :decrypt_failure}
  def open(text, aad, key) do
    with {:ok, sealed, type} <- parse(text),
         {:ok, plaintext} <- aes_gcm(sealed, key, aad),
         do: {:ok, plaintext, type}
  end

  # The values that Go's strconv.ParseBool accepts.
  @go_true ~w(1 t T TRUE true True)
  @go_false ~w(0 f F FALSE false False)

  @doc "Reads a bool as Go's strconv.ParseBool does."
  @spec parse_bool(term()) :: {:ok, boolean()} | :error
  def parse_bool(text) when text in @go_true, do: {:ok, true}
  def parse_bool(text) when text in @go_false, do: {:ok, false}
  def parse_bool(_text), do: :error

  # SOPS stores an empty value as "" without encryption. Other values look like
  # "ENC[AES256_GCM,data:<base64>,iv:<base64>,tag:<base64>,type:<type>]".
  # SOPS always writes a 32-byte IV. OpenSSL raises for some other sizes, and
  # the exception would show the data key.
  defp parse(""), do: {:ok, :empty, "str"}

  defp parse("ENC[AES256_GCM," <> rest) do
    with true <- String.ends_with?(rest, "]"),
         fields = binary_part(rest, 0, byte_size(rest) - 1),
         ["data:" <> data, "iv:" <> iv, "tag:" <> tag, "type:" <> type] <-
           String.split(fields, ","),
         {:ok, ciphertext} <- Base.decode64(data),
         {:ok, <<_::binary-32>> = iv} <- Base.decode64(iv),
         {:ok, <<_::binary-16>> = tag} <- Base.decode64(tag) do
      {:ok, {ciphertext, iv, tag}, type}
    else
      _ -> {:error, :invalid_document}
    end
  end

  defp parse(_text), do: {:error, :invalid_document}

  defp aes_gcm(:empty, _key, _aad), do: {:ok, ""}

  # An exception from OpenSSL holds the key in its arguments, so it must not
  # get out of this function.
  defp aes_gcm({ciphertext, iv, tag}, key, aad) do
    case :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, ciphertext, aad, tag, false) do
      :error -> {:error, :decrypt_failure}
      plaintext -> {:ok, plaintext}
    end
  rescue
    _ in [ArgumentError, ErlangError] -> {:error, :invalid_document}
  end

  defp typed(plaintext, type) when type in ["str", "bytes"], do: {:ok, {plaintext, plaintext}}

  defp typed(plaintext, "int") do
    case Integer.parse(plaintext) do
      {int, ""} -> {:ok, {int, Integer.to_string(int)}}
      _ -> {:error, :invalid_document}
    end
  end

  defp typed(plaintext, "float") do
    case Float.parse(plaintext) do
      {float, ""} -> {:ok, number(float)}
      _ -> {:error, :invalid_document}
    end
  end

  defp typed(plaintext, "bool") do
    case parse_bool(plaintext) do
      {:ok, true} -> {:ok, {true, "True"}}
      {:ok, false} -> {:ok, {false, "False"}}
      :error -> {:error, :invalid_document}
    end
  end

  defp typed(_plaintext, _type), do: {:error, :invalid_document}

  # SOPS keeps all numbers as 64-bit floats. A number with no fraction part
  # gives an integer.
  defp number(float) do
    value = if trunc(float) == float, do: trunc(float), else: float
    {value, format_float(float)}
  end

  # Go's strconv.FormatFloat(f, 'f', -1, 64): the shortest digits that give the
  # same float, with no exponent. For example 1.0e21 is "1" and 21 zeros.
  defp format_float(float) do
    {sign, short} =
      case :erlang.float_to_binary(float, [:short]) do
        "-" <> short -> {"-", short}
        short -> {"", short}
      end

    {mantissa, exponent} =
      case String.split(short, "e") do
        [mantissa] -> {mantissa, 0}
        [mantissa, exponent] -> {mantissa, String.to_integer(exponent)}
      end

    [int, fraction] = String.split(mantissa, ".")
    all = int <> fraction
    significant = String.trim_leading(all, "0")
    # The position of the decimal point in the significant digits.
    point = byte_size(int) + exponent - (byte_size(all) - byte_size(significant))
    digits = String.trim_trailing(significant, "0")
    size = byte_size(digits)

    cond do
      digits == "" ->
        sign <> "0"

      point <= 0 ->
        sign <> "0." <> String.duplicate("0", -point) <> digits

      point >= size ->
        sign <> digits <> String.duplicate("0", point - size)

      true ->
        sign <> binary_part(digits, 0, point) <> "." <> binary_part(digits, point, size - point)
    end
  end
end
