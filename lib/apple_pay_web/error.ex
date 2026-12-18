defmodule ApplePayWeb.Error do
  @moduledoc "A safe, non-sensitive Apple Pay error."

  defexception [:code]

  @type code ::
          :invalid_input
          | :invalid_credentials
          | :unsupported_version
          | :invalid_payment_token
          | :signature_invalid
          | :stale_token
          | :key_mismatch
          | :data_binding_mismatch
          | :decryption_failed
          | :merchant_session_failed
          | :transport_failed
          | :openssl_unavailable

  @type t :: %__MODULE__{code: code()}

  @messages %{
    invalid_input: "Apple Pay input is invalid",
    invalid_credentials: "Apple Pay credentials are invalid",
    unsupported_version: "Apple Pay token version is not supported",
    invalid_payment_token: "Apple Pay payment token is invalid",
    signature_invalid: "Apple Pay signature or certificate chain is invalid",
    stale_token: "Apple Pay token signing time is outside the accepted window",
    key_mismatch: "Apple Pay token does not match a configured merchant key",
    data_binding_mismatch: "Apple Pay token does not match the expected transaction data",
    decryption_failed: "Apple Pay payment data could not be authenticated and decrypted",
    merchant_session_failed: "Apple Pay did not return a valid merchant session",
    transport_failed: "Apple Pay could not be reached securely",
    openssl_unavailable: "OpenSSL 3 or later with CMS support is required"
  }

  @impl Exception
  def message(%__MODULE__{code: code}), do: Map.get(@messages, code, "Apple Pay request failed")

  @spec new(code()) :: t()
  def new(code), do: %__MODULE__{code: code}
end
