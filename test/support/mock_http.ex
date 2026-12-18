defmodule ApplePayWeb.TestHTTP do
  @moduledoc false

  @behaviour ApplePayWeb.HTTP

  @impl true
  def request(url, payload, ssl_options, http_options) do
    Process.put(:apple_pay_web_mock_request, {url, payload, ssl_options, http_options})

    Process.get(:apple_pay_web_mock_response, %{
      status: 200,
      body: Jason.encode!(%{"epochTimestamp" => 1, "merchantSessionIdentifier" => "synthetic"})
    })
    |> then(&{:ok, &1})
  end
end
