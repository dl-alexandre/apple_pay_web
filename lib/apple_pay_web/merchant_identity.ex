defmodule ApplePayWeb.MerchantIdentity do
  @moduledoc "Paths to the Merchant Identity certificate and unencrypted PEM private key for mTLS."

  @derive {Inspect, only: []}
  @enforce_keys [:certificate_path, :private_key_path]
  defstruct [:certificate_path, :private_key_path]

  @type t :: %__MODULE__{
          certificate_path: Path.t(),
          private_key_path: Path.t()
        }
end
