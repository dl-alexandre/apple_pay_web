defmodule ApplePayWebTest do
  use ExUnit.Case, async: false

  alias ApplePayWeb.{Error, HTTP.Httpc, MerchantIdentity}

  setup_all do
    fixtures = ApplePayWeb.TestFixtures.build()
    previous_http_client = Application.get_env(:apple_pay_web, :http_client)
    Application.put_env(:apple_pay_web, :http_client, ApplePayWeb.TestHTTP)

    on_exit(fn ->
      ApplePayWeb.TestFixtures.cleanup(fixtures)

      if previous_http_client do
        Application.put_env(:apple_pay_web, :http_client, previous_http_client)
      else
        Application.delete_env(:apple_pay_web, :http_client)
      end
    end)

    {:ok, fixtures: fixtures}
  end

  setup do
    Process.delete(:apple_pay_web_mock_request)
    Process.delete(:apple_pay_web_mock_response)
    :ok
  end

  test "creates a merchant session through the selected fixed Apple endpoint", %{fixtures: fixtures} do
    params = %{
      merchant_identifier: fixtures.merchant_id,
      display_name: "Example Store",
      initiative_context: "checkout.example.com"
    }

    identity = %MerchantIdentity{
      certificate_path: Path.join(fixtures.dir, "root.pem"),
      private_key_path: Path.join(fixtures.dir, "root.key")
    }

    assert {:ok, session} =
             ApplePayWeb.create_merchant_session(params,
               identity: identity,
               environment: :sandbox,
               region: :china
             )

    assert session["merchantSessionIdentifier"] == "synthetic"

    assert {url, payload, ssl_options, http_options} = Process.get(:apple_pay_web_mock_request)
    assert url == "https://cn-apple-pay-gateway-cert.apple.com/paymentservices/paymentSession"

    assert payload == %{
             "merchantIdentifier" => fixtures.merchant_id,
             "displayName" => "Example Store",
             "initiative" => "web",
             "initiativeContext" => "checkout.example.com"
           }

    assert ssl_options[:verify] == :verify_peer
    assert ssl_options[:server_name_indication] == ~c"cn-apple-pay-gateway-cert.apple.com"
    assert ssl_options[:versions] == [:"tlsv1.2", :"tlsv1.3"]
    assert ssl_options[:certfile] == String.to_charlist(identity.certificate_path)
    assert ssl_options[:keyfile] == String.to_charlist(identity.private_key_path)
    assert http_options[:timeout] == 15_000
    assert http_options[:connect_timeout] == 5_000
  end

  test "rejects invalid domains and endpoint selections before making a request", %{
    fixtures: fixtures
  } do
    identity = %MerchantIdentity{
      certificate_path: Path.join(fixtures.dir, "root.pem"),
      private_key_path: Path.join(fixtures.dir, "root.key")
    }

    params = %{
      merchant_identifier: fixtures.merchant_id,
      display_name: "Example Store",
      initiative_context: "https://127.0.0.1/metadata"
    }

    assert {:error, %Error{code: :invalid_input}} =
             ApplePayWeb.create_merchant_session(params,
               identity: identity
             )

    assert Process.get(:apple_pay_web_mock_request) == nil

    params = Map.put(params, :initiative_context, "checkout.example.com")

    assert {:error, %Error{code: :invalid_input}} =
             ApplePayWeb.create_merchant_session(params,
               identity: identity,
               environment: :attacker
             )

    assert Process.get(:apple_pay_web_mock_request) == nil
  end

  test "the HTTP adapter negotiates separate mutual TLS sessions for two identities", %{
    fixtures: fixtures
  } do
    {cert, key} = ApplePayWeb.TestFixtures.loopback_identity(fixtures)

    {:ok, server} =
      :ssl.listen(0,
        ip: {127, 0, 0, 1},
        active: false,
        mode: :binary,
        certfile: cert,
        keyfile: key,
        cacerts: [fixtures.root_der],
        verify: :verify_peer,
        fail_if_no_peer_cert: true
      )

    on_exit(fn -> :ssl.close(server) end)
    {:ok, {_, port}} = :ssl.sockname(server)

    listener =
      Task.async(fn ->
        for _ <- 1..2 do
          {:ok, transport} = :ssl.transport_accept(server, 5000)
          {:ok, socket} = :ssl.handshake(transport, 5000)
          {:ok, peer} = :ssl.peercert(socket)
          {:ok, "POST /paymentservices/paymentSession " <> _} = :ssl.recv(socket, 0, 5000)

          :ok =
            :ssl.send(
              socket,
              "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\n{}"
            )

          peer
        end
      end)

    expected =
      for merchant <- [fixtures.ec, fixtures.rsa] do
        identity = %MerchantIdentity{
          certificate_path: merchant.signer_cert,
          private_key_path: merchant.signer_key
        }

        params = %{
          merchant_identifier: fixtures.merchant_id,
          display_name: "Shop",
          initiative_context: "shop.example.com"
        }

        assert {:ok, _} = ApplePayWeb.create_merchant_session(params, identity: identity)
        {_, payload, tls, timeouts} = Process.get(:apple_pay_web_mock_request)
        chain = ApplePayWeb.TestFixtures.chain_file(fixtures, merchant.signer_cert)

        tls =
          Keyword.merge(tls,
            cacerts: [fixtures.root_der],
            server_name_indication: ~c"localhost",
            certfile: chain
          )

        url = "https://127.0.0.1:#{port}/paymentservices/paymentSession"
        assert {:ok, %{status: 200}} = Httpc.request(url, payload, tls, timeouts)

        [{:Certificate, der, :not_encrypted}] =
          :public_key.pem_decode(File.read!(merchant.signer_cert))

        der
      end

    assert expected == Task.await(listener)
  end

  test "returns a safe error for a rejected or malformed Apple response", %{fixtures: fixtures} do
    identity = %MerchantIdentity{
      certificate_path: Path.join(fixtures.dir, "root.pem"),
      private_key_path: Path.join(fixtures.dir, "root.key")
    }

    params = %{
      merchant_identifier: fixtures.merchant_id,
      display_name: "Example Store",
      initiative_context: "checkout.example.com"
    }

    Process.put(:apple_pay_web_mock_response, %{
      status: 400,
      body: "secret upstream response body"
    })

    assert {:error, %Error{code: :merchant_session_failed} = error} =
             ApplePayWeb.create_merchant_session(params,
               identity: identity
             )

    refute Exception.message(error) =~ "secret upstream"

    Process.put(:apple_pay_web_mock_response, %{status: 200, body: "not-json"})

    assert {:error, %Error{code: :merchant_session_failed}} =
             ApplePayWeb.create_merchant_session(params,
               identity: identity
             )
  end
end
