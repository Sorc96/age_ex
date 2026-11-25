defmodule AgeEx.MixProject do
  use Mix.Project

  def project do
    [
      app: :age_ex,
      version: "0.1.0",
      elixir: "~> 1.18",
      start_permanent: Mix.env() == :prod,
      test_ignore_filters: [&String.starts_with?(&1, "test/fixtures/")],
      deps: []
    ]
  end

  def application do
    [extra_applications: [:crypto]]
  end
end
