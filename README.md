# ApplePayWeb

An Elixir package for server-side Apple Pay on the Web merchant validation and
payment-token authentication.

## Installation

Token verification requires an OpenSSL 3 or later executable with CMS support on
the service's `PATH`. Merchant sessions use the Erlang TLS client. This package
is tested on Erlang/OTP 27, 28, and 29.


```elixir
def deps do
  [
    {:apple_pay_web, "~> 0.1.0"}
  ]
end
```

## Merchant sessions

Apple requires the server to request a new opaque merchant session for each
payment, authenticate with the Merchant Identity certificate over mTLS, and
return Apple's response unchanged. This API selects from fixed Apple hosts;
there is no option for an arbitrary URL or proxy.

```elixir
identity = %ApplePayWeb.MerchantIdentity{
  certificate_path: System.fetch_env!("APPLE_PAY_IDENTITY_CERT_PEM"),
  private_key_path: System.fetch_env!("APPLE_PAY_IDENTITY_KEY_PEM")
}

{:ok, merchant_session} =
  ApplePayWeb.create_merchant_session(
    %{
      merchant_identifier: "merchant.com.example.store",
      display_name: "Example Store",
      initiative_context: "checkout.example.com"
    },
    identity: identity,
    environment: :production,
    region: :global
  )
```

`environment` is `:production` or `:sandbox`; `region` is `:global` or `:china`.
The package maps these choices to Apple's documented gateway hosts and always
posts to `/paymentservices/paymentSession`. It does not accept the browser's
`validationURL`, which would make the client certificate a credential-forwarding
target. Your server should validate its own checkout domain before creating a
session.

The default global production host is `apple-pay-gateway.apple.com`; the China
production host is `cn-apple-pay-gateway.apple.com`. Sandbox uses the
development hosts listed on Apple's [Setting Up Your Server](https://developer.apple.com/documentation/applepayontheweb/setting-up-your-server)
page. The request uses peer certificate and hostname verification, SNI, TLS 1.2
or later, bounded timeouts, and disabled redirects. Each request uses a new TLS
connection so merchant identities remain separate. Errors never include
Apple's response body.

The Merchant Identity private key must be an unencrypted PEM file readable by
the BEAM process. This flow does not accept inline keys, PKCS#12, custom
certificate authorities, arbitrary HTTP options, or caller-selected hosts.

## Authenticate a payment token

Pass the inner `paymentData` dictionary from `ApplePayPaymentToken`, either as
a map with string keys or as its JSON serialization. Configure one or more
payment-processing credentials so the package can select the matching
certificate by `header.publicKeyHash`:

```elixir
credentials = [
  %ApplePayWeb.Credential{
    merchant_identifier: "merchant.com.example.store",
    certificate: {:file, System.fetch_env!("APPLE_PAY_PROCESSING_CERT_PEM")},
    private_key: {:file, System.fetch_env!("APPLE_PAY_PROCESSING_KEY_PEM")}
  }
]

{:ok, payment} =
  ApplePayWeb.authenticate_payment_token(payment_data,
    credentials: credentials,
    expected_application_data: order_reference,
    expected: %{
      merchant_identifier: "merchant.com.example.store",
      currency_code: "840",
      transaction_amount: 12.99
    }
  )
```

Use the order reference from your server for `expected_application_data`. Pass the
original bytes here and their Base64 representation to the browser's
[`applicationData` field](https://developer.apple.com/documentation/applepayontheweb/applepaypaymentrequest/applicationdata).
For example, if your server stores `"order-42"`, set the browser field to
`"b3JkZXItNDI="` and pass `"order-42"` to this library. It hashes those bytes
exactly once and compares the result with the signed header. This byte contract
is covered by synthetic tests and still requires confirmation with an Apple-issued
web token before production use.

Supply `expected` as a nonempty map with the atom keys shown above. A configuration
with multiple merchant IDs requires an explicit `:merchant_identifier` in this
map. Supply the amount as a number in the same units as the signed JSON amount.
A string amount fails validation. Omit a field only
when your application verifies it separately before processing the payment.
Unknown or duplicate top-level options and unrecognized expectations fail validation.

On success, `%ApplePayWeb.Payment{}` identifies the merchant matched by the
processing certificate. It includes a normalized transaction ID, token version,
public-key hash, optional application-data hash, CMS signing time, and decrypted
data. Inspect output omits the payment data and private key material. Accessing
`payment.data` directly exposes sensitive account data. Keep it out of logs.

## Verification performed

Before decryption the package:

- accepts only `EC_v1` and `RSA_v1` with their version-specific header fields;
- reconstructs Apple's signed byte sequence from the decoded key, encrypted
  `data`, hexadecimal transaction ID, and optional application-data hash;
- checks the detached CMS structure, single signer, SHA-256 digest, content
  digest, signature algorithm, and signed `signingTime` attribute;
- requires the Apple leaf and intermediate marker OIDs, a two-certificate CMS
  chain, and a valid chain to the bundled Apple Root CA - G3 certificate;
- requires the signed time to be within five minutes of the current system time;
- selects a merchant payment-processing certificate by its SHA-256 SPKI hash,
  verifies its Apple merchant-ID hash extension and its match with the supplied
  private key;
- derives the `EC_v1` key with P-256 ECDH and the documented SHA-256 concatenation
  KDF, or unwraps the `RSA_v1` key with RSA-OAEP using SHA-256 for OAEP and MGF1;
- authenticates AES-GCM data using Apple's version-specific AES key size and a
  16-byte all-zero IV, then requires a non-empty JSON object.

The package pins the SHA-256 fingerprint of its bundled Apple Root CA - G3
certificate. Test root and clock overrides are excluded from production builds.

## Caller responsibilities and limits

This library is stateless. It does not enforce one-time token use, replay
prevention, order status, authorization, capture, settlement, or processor
formatting. Before processing a payment, the caller must atomically reject an
already-used `transaction_id`; bind the token to the correct merchant, order,
currency, amount, and expected application data; and apply the payment once
under the caller's order/idempotency rules. CMS signing-time freshness alone is
not replay protection.

The package verifies the Apple CMS chain and token signature and authenticates
the GCM payload. It does not query certificate revocation services, use an HSM
or KMS, or claim PCI compliance. Test fixtures use local synthetic certificates
and a loopback mTLS server. No live merchant keys or Apple sessions are used.

## Tests and package checks

```sh
mix deps.get
mix format --check-formatted
mix compile --warnings-as-errors
mix test
mix credo --strict
mix docs
mix hex.build
```

## Apple documentation

- [Requesting an Apple Pay payment session](https://developer.apple.com/documentation/applepayontheweb/requesting-an-apple-pay-payment-session)
- [Setting Up Your Server](https://developer.apple.com/documentation/applepayontheweb/setting-up-your-server)
- [Payment token format reference](https://developer.apple.com/documentation/passkit/payment-token-format-reference)
- [Restoring the symmetric key](https://developer.apple.com/documentation/passkit/restoring-the-symmetric-key)
- [Apple PKI](https://www.apple.com/certificateauthority/)

## License

MIT. See [LICENSE](LICENSE).
