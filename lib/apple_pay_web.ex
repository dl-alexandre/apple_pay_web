defmodule ApplePayWeb do
  @moduledoc """
  Server-side Apple Pay on the Web merchant validation and payment-token helpers.

  Merchant session requests use a fixed Apple endpoint selected by the closed
  `:environment` and `:region` options. Payment tokens are authenticated against
  Apple Root CA - G3 before their encrypted payment data is decrypted.

  This package does not charge cards, keep transaction state, or prevent replay
  on its own. The caller must atomically reject a previously processed
  `transaction_id`, bind the token to the expected order, amount, currency, and
  application data, then send the authenticated payment data to its processor.
  """

  alias ApplePayWeb.{MerchantSession, PaymentToken}

  @type opts :: keyword()
  @type result(value) :: {:ok, value} | {:error, ApplePayWeb.Error.t()}

  @doc "Create one opaque Apple merchant session using server-side mTLS."
  @spec create_merchant_session(map(), opts()) :: result(map())
  def create_merchant_session(params, opts \\ []) do
    MerchantSession.create(params, opts)
  end

  @doc "Authenticate and decrypt an Apple Pay `EC_v1` or `RSA_v1` payment token."
  @spec authenticate_payment_token(map() | binary(), opts()) :: result(ApplePayWeb.Payment.t())
  def authenticate_payment_token(token, opts \\ []) do
    PaymentToken.authenticate(token, opts)
  end
end
