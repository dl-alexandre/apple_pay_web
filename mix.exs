defmodule ApplePayWeb.MixProject do
  use Mix.Project

  @version "0.1.0"
  @source_url "https://github.com/dl-alexandre/apple_pay_web"

  def project do
    [
      app: :apple_pay_web,
      version: @version,
      elixir: "~> 1.19",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      description: description(),
      package: package(),
      docs: docs(),
      source_url: @source_url
    ]
  end

  def application do
    [extra_applications: [:crypto, :inets, :public_key, :ssl]]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  defp deps do
    [
      {:jason, "~> 1.4"},
      {:ex_doc, "~> 0.34", only: :dev, runtime: false},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false}
    ]
  end

  defp description do
    "Apple Pay on the Web merchant sessions and payment token authentication."
  end

  defp package do
    [
      licenses: ["MIT"],
      links: %{"GitHub" => @source_url},
      files: ~w(lib priv mix.exs mix.lock README.md CHANGELOG.md LICENSE .formatter.exs)
    ]
  end

  defp docs do
    [
      main: "readme",
      extras: ["README.md", "CHANGELOG.md", "LICENSE"],
      source_ref: "v#{@version}",
      groups_for_modules: [
        Merchant: [ApplePayWeb, ApplePayWeb.MerchantIdentity, ApplePayWeb.MerchantSession],
        Payment: [ApplePayWeb.Credential, ApplePayWeb.Payment],
        Errors: [ApplePayWeb.Error]
      ]
    ]
  end
end
