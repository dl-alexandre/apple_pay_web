defmodule ApplePayWeb.Credential do
  @moduledoc """
  A payment-processing key pair and its merchant identifier.

  `certificate` and `private_key` are explicit sources, either `{:pem, pem}` or
  `{:file, path}`. Use a credential store or protected file permissions for
  production key material.
  """

  @derive {Inspect, only: [:merchant_identifier]}
  @enforce_keys [:merchant_identifier, :certificate, :private_key]
  defstruct [:merchant_identifier, :certificate, :private_key]

  @type source :: {:pem, binary()} | {:file, Path.t()}
  @type t :: %__MODULE__{
          merchant_identifier: String.t(),
          certificate: source(),
          private_key: source()
        }
end
