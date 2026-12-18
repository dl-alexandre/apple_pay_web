defmodule ApplePayWeb.HTTP do
  @moduledoc false

  @callback request(String.t(), map(), keyword(), keyword()) ::
              {:ok, %{status: non_neg_integer(), body: binary()}} | {:error, term()}
end

defmodule ApplePayWeb.HTTP.Httpc do
  @moduledoc false
  @behaviour ApplePayWeb.HTTP

  @impl true
  def request(url, payload, ssl_options, http_options) do
    headers = [
      {~c"accept", ~c"application/json"},
      {~c"content-type", ~c"application/json"}
    ]

    options = [
      timeout: Keyword.fetch!(http_options, :timeout),
      connect_timeout: Keyword.fetch!(http_options, :connect_timeout),
      autoredirect: false,
      ssl: ssl_options
    ]

    request = {String.to_charlist(url), headers, ~c"application/json", Jason.encode!(payload)}
    # Per-request socket options disable httpc connection pooling. A connection
    # authenticated with one merchant certificate must never serve a different one.
    request_options = [body_format: :binary, socket_opts: [nodelay: true]]

    case :httpc.request(:post, request, options, request_options) do
      {:ok, {{_http_version, status, _reason}, _headers, body}} when is_integer(status) ->
        {:ok, %{status: status, body: body}}

      {:error, reason} ->
        {:error, reason}
    end
  end
end
