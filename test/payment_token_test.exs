defmodule ApplePayWeb.PaymentTokenTest do
  use ExUnit.Case, async: false

  alias ApplePayWeb.{Error, Payment, PaymentToken}

  setup_all do
    fixtures = ApplePayWeb.TestFixtures.build()
    on_exit(fn -> ApplePayWeb.TestFixtures.cleanup(fixtures) end)
    {:ok, fixtures: fixtures}
  end

  test "authenticates and decrypts a synthetic EC_v1 token", %{fixtures: fixtures} do
    token = ApplePayWeb.TestFixtures.token(fixtures, :ec)

    token =
      put_in(token, ["header", "transactionId"], String.upcase(token["header"]["transactionId"]))

    credential = ApplePayWeb.TestFixtures.credential(fixtures, :ec)

    assert {:ok, %Payment{} = payment} =
             PaymentToken.authenticate_with_trust(
               Jason.encode!(token),
               [
                 credentials: [credential],
                 expected_application_data: "order-42",
                 expected: %{currency_code: "840", transaction_amount: 1299}
               ],
               ApplePayWeb.TestFixtures.trust_options(fixtures)
             )

    assert payment.version == "EC_v1"
    assert payment.data == %{"currencyCode" => "840", "transactionAmount" => 1299}
    assert payment.transaction_id == String.downcase(token["header"]["transactionId"])
    assert payment.application_data == token["header"]["applicationData"]
  end

  test "authenticates and decrypts a synthetic RSA_v1 token", %{fixtures: fixtures} do
    token = ApplePayWeb.TestFixtures.token(fixtures, :rsa)
    credential = ApplePayWeb.TestFixtures.credential(fixtures, :rsa)

    assert {:ok, %Payment{version: "RSA_v1", data: data}} =
             PaymentToken.authenticate_with_trust(
               token,
               [credentials: [credential]],
               ApplePayWeb.TestFixtures.trust_options(fixtures)
             )

    assert data["currencyCode"] == "840"
    assert data["transactionAmount"] == 1299
  end

  test "rejects a changed signed field and a changed CMS signature", %{fixtures: fixtures} do
    credential = ApplePayWeb.TestFixtures.credential(fixtures, :ec)
    token = ApplePayWeb.TestFixtures.token(fixtures, :ec)
    changed_data = put_in(token, ["data"], Base.encode64(:crypto.strong_rand_bytes(48)))
    changed_signature = ApplePayWeb.TestFixtures.token(fixtures, :ec, tamper: :signature)
    opts = [credentials: [credential]]
    trust = ApplePayWeb.TestFixtures.trust_options(fixtures)

    assert {:error, %Error{code: :signature_invalid}} =
             PaymentToken.authenticate_with_trust(changed_data, opts, trust)

    assert {:error, %Error{code: :signature_invalid}} =
             PaymentToken.authenticate_with_trust(changed_signature, opts, trust)
  end

  test "rejects a token chained to a non-Apple test root in the public verifier", %{
    fixtures: fixtures
  } do
    token = ApplePayWeb.TestFixtures.token(fixtures, :ec)
    credential = ApplePayWeb.TestFixtures.credential(fixtures, :ec)

    assert {:error, %Error{code: :signature_invalid}} =
             PaymentToken.authenticate(token, credentials: [credential])
  end

  test "rejects stale CMS signing time", %{fixtures: fixtures} do
    token = ApplePayWeb.TestFixtures.token(fixtures, :ec)
    header = token["header"]

    signed_content =
      Base.decode64!(header["ephemeralPublicKey"]) <>
        Base.decode64!(token["data"]) <>
        Base.decode16!(header["transactionId"], case: :mixed) <>
        Base.decode16!(header["applicationData"], case: :mixed)

    now = DateTime.add(DateTime.utc_now(), 600, :second)

    assert {:error, :stale_token} =
             ApplePayWeb.CMS.verify(
               Base.decode64!(token["signature"]),
               signed_content,
               "EC_v1",
               Keyword.put(ApplePayWeb.TestFixtures.trust_options(fixtures), :now, now)
             )
  end

  test "binds application data, order amount, and merchant key", %{fixtures: fixtures} do
    token = ApplePayWeb.TestFixtures.token(fixtures, :ec)
    credential = ApplePayWeb.TestFixtures.credential(fixtures, :ec)
    trust = ApplePayWeb.TestFixtures.trust_options(fixtures)

    assert {:error, %Error{code: :data_binding_mismatch}} =
             PaymentToken.authenticate_with_trust(
               token,
               [credentials: [credential], expected_application_data: "another-order"],
               trust
             )

    assert {:error, %Error{code: :data_binding_mismatch}} =
             PaymentToken.authenticate_with_trust(
               token,
               [credentials: [credential], expected: %{transaction_amount: 1300}],
               trust
             )

    wrong_merchant = %{credential | merchant_identifier: "merchant.com.other.store"}

    assert {:error, %Error{code: :key_mismatch}} =
             PaymentToken.authenticate_with_trust(token, [credentials: [wrong_merchant]], trust)
  end

  test "rejects a bad GCM tag after the synthetic CMS signature verifies", %{fixtures: fixtures} do
    token = ApplePayWeb.TestFixtures.token(fixtures, :ec, tamper: :gcm_tag)
    credential = ApplePayWeb.TestFixtures.credential(fixtures, :ec)

    assert {:error, %Error{code: :decryption_failed}} =
             PaymentToken.authenticate_with_trust(
               token,
               [credentials: [credential]],
               ApplePayWeb.TestFixtures.trust_options(fixtures)
             )
  end

  test "rejects malformed and unsupported token envelopes" do
    assert {:error, %Error{code: :invalid_payment_token}} =
             PaymentToken.authenticate(%{"version" => "EC_v1"}, credentials: [])

    assert {:error, %Error{code: :invalid_payment_token}} =
             PaymentToken.authenticate(
               %{"version" => "future", "data" => "", "signature" => "", "header" => %{}},
               credentials: []
             )
  end
end
