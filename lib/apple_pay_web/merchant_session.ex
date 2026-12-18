defmodule ApplePayWeb.MerchantSession do
  @moduledoc false

  alias ApplePayWeb.{Error, HTTP.Httpc, MerchantIdentity}

  @endpoints %{
    {:production, :global} => "apple-pay-gateway.apple.com",
    {:production, :china} => "cn-apple-pay-gateway.apple.com",
    {:sandbox, :global} => "apple-pay-gateway-cert.apple.com",
    {:sandbox, :china} => "cn-apple-pay-gateway-cert.apple.com"
  }

  @max_response_bytes 65_536

  @spec create(map(), keyword()) :: {:ok, map()} | {:error, Error.t()}
  def create(params, opts) when is_map(params) and is_list(opts) do
    with {:ok, payload} <- validate_params(params),
         {:ok, host} <- endpoint(opts),
         {:ok, identity} <- identity(opts),
         :ok <- validate_identity_files(identity),
         {:ok, response} <- request(host, payload, identity, opts) do
      decode_session(response)
    end
  rescue
    _ -> {:error, Error.new(:merchant_session_failed)}
  end

  def create(_, _), do: {:error, Error.new(:invalid_input)}

  defp validate_params(params) do
    merchant_identifier = Map.get(params, :merchant_identifier)
    display_name = Map.get(params, :display_name)
    initiative_context = Map.get(params, :initiative_context)

    with true <- valid_merchant_identifier?(merchant_identifier),
         true <- valid_display_name?(display_name),
         true <- valid_domain?(initiative_context) do
      {:ok,
       %{
         "merchantIdentifier" => merchant_identifier,
         "displayName" => display_name,
         "initiative" => "web",
         "initiativeContext" => initiative_context
       }}
    else
      _ -> {:error, Error.new(:invalid_input)}
    end
  end

  defp endpoint(opts) do
    environment = Keyword.get(opts, :environment, :production)
    region = Keyword.get(opts, :region, :global)

    case Map.fetch(@endpoints, {environment, region}) do
      {:ok, host} -> {:ok, host}
      :error -> {:error, Error.new(:invalid_input)}
    end
  end

  defp identity(opts) do
    case Keyword.get(opts, :identity) do
      %MerchantIdentity{certificate_path: certificate_path, private_key_path: private_key_path} = id
      when is_binary(certificate_path) and is_binary(private_key_path) ->
        {:ok, id}

      _ ->
        {:error, Error.new(:invalid_credentials)}
    end
  end

  defp validate_identity_files(%MerchantIdentity{
         certificate_path: certificate_path,
         private_key_path: private_key_path
       }) do
    with {:ok, cert_pem} <- File.read(certificate_path),
         {:ok, key_pem} <- File.read(private_key_path),
         true <- certificate_pem?(cert_pem),
         true <- private_key_pem?(key_pem) do
      :ok
    else
      _ -> {:error, Error.new(:invalid_credentials)}
    end
  end

  defp certificate_pem?(pem) do
    entries = :public_key.pem_decode(pem)
    entries != [] and Enum.all?(entries, &(elem(&1, 0) in [:Certificate, :OTPCertificate]))
  end

  defp private_key_pem?(pem) do
    case :public_key.pem_decode(pem) do
      [{type, _der, :not_encrypted}]
      when type in [:ECPrivateKey, :PrivateKeyInfo, :RSAPrivateKey] ->
        true

      _ ->
        false
    end
  end

  defp request(host, payload, identity, opts) do
    url = "https://#{host}/paymentservices/paymentSession"

    http_client = Application.get_env(:apple_pay_web, :http_client, Httpc)

    ssl_options = [
      verify: :verify_peer,
      reuse_sessions: false,
      session_tickets: :disabled,
      cacerts: :public_key.cacerts_get(),
      server_name_indication: String.to_charlist(host),
      customize_hostname_check: [
        match_fun: :public_key.pkix_verify_hostname_match_fun(:https)
      ],
      versions: [:"tlsv1.2", :"tlsv1.3"],
      certfile: String.to_charlist(identity.certificate_path),
      keyfile: String.to_charlist(identity.private_key_path)
    ]

    http_options = [
      timeout: bounded_timeout(Keyword.get(opts, :timeout, 15_000)),
      connect_timeout: bounded_timeout(Keyword.get(opts, :connect_timeout, 5_000))
    ]

    if is_atom(http_client) and Code.ensure_loaded?(http_client) and
         function_exported?(http_client, :request, 4) do
      case http_client.request(url, payload, ssl_options, http_options) do
        {:ok, %{status: status, body: body}} when is_integer(status) and is_binary(body) ->
          {:ok, %{status: status, body: body}}

        _ ->
          {:error, Error.new(:transport_failed)}
      end
    else
      {:error, Error.new(:transport_failed)}
    end
  end

  defp decode_session(%{status: 200, body: body}) when byte_size(body) <= @max_response_bytes do
    case Jason.decode(body) do
      {:ok, session} when is_map(session) and map_size(session) > 0 -> {:ok, session}
      _ -> {:error, Error.new(:merchant_session_failed)}
    end
  end

  defp decode_session(_), do: {:error, Error.new(:merchant_session_failed)}

  defp valid_merchant_identifier?(value) when is_binary(value) do
    byte_size(value) <= 255 and Regex.match?(~r/\Amerchant\.[A-Za-z0-9][A-Za-z0-9._-]*\z/, value)
  end

  defp valid_merchant_identifier?(_), do: false

  defp valid_display_name?(value) when is_binary(value) do
    String.valid?(value) and String.length(value) in 1..64 and
      Enum.all?(String.to_charlist(value), &(&1 >= 32 and &1 != 127))
  end

  defp valid_display_name?(_), do: false

  defp valid_domain?(value) when is_binary(value) do
    byte_size(value) <= 253 and
      Regex.match?(
        ~r/\A(?=.{1,253}\z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/,
        value
      ) and not ipv4_address?(value)
  end

  defp valid_domain?(_), do: false

  defp ipv4_address?(value),
    do: match?({:ok, {_, _, _, _}}, :inet.parse_ipv4_address(String.to_charlist(value)))

  defp bounded_timeout(value) when is_integer(value) and value in 1..60_000, do: value
  defp bounded_timeout(_), do: 15_000
end
