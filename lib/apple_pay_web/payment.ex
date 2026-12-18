defmodule ApplePayWeb.Payment do
  @moduledoc "Authenticated, decrypted payment-token data."

  @enforce_keys [:version, :transaction_id, :public_key_hash, :data, :signing_time]
  defstruct [:version, :transaction_id, :public_key_hash, :application_data, :data, :signing_time]

  @type t :: %__MODULE__{
          version: String.t(),
          transaction_id: String.t(),
          public_key_hash: String.t(),
          application_data: String.t() | nil,
          data: map(),
          signing_time: DateTime.t()
        }
end
