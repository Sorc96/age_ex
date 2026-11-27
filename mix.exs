defmodule AgeEx.MixProject do
  use Mix.Project

  @version "0.1.0"
  @source_url "https://github.com/Sorc96/age_ex"

  def project do
    [
      app: :age_ex,
      version: @version,
      elixir: "~> 1.18",
      start_permanent: Mix.env() == :prod,
      test_ignore_filters: [&String.starts_with?(&1, "test/fixtures/")],
      deps: deps(),
      description: description(),
      package: package(),
      source_url: @source_url,
      docs: docs()
    ]
  end

  def application do
    [extra_applications: [:crypto]]
  end

  defp deps do
    [{:ex_doc, "~> 0.40", only: :dev, runtime: false}]
  end

  defp description do
    "The age file encryption format in pure Elixir, with no NIFs and no dependencies. " <>
      "X25519 and post-quantum ML-KEM-768 keys. Also decrypts SOPS files."
  end

  defp package do
    [licenses: ["MIT"], links: %{"GitHub" => @source_url}]
  end

  defp docs do
    [main: "readme", extras: ["README.md"], source_ref: "v#{@version}"]
  end
end
