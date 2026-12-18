defmodule ApplePayWeb.PaymentToken do
  @moduledoc false

  alias ApplePayWeb.{CMS, Credential, Error, Payment}

  @max_token_bytes 262_144
  @max_data_bytes 131_072
  @max_credentials 16
  @ec_p256_oid {1, 2, 840, 10_045, 3, 1, 7}
  @ec_public_key_oid {1, 2, 840, 10_045, 2, 1}
  @rsa_encryption_oid {1, 2, 840, 113_549, 1, 1, 1}
  @p256_oid_der <<6, 8, 42, 134, 72, 206, 61, 3, 1, 7>>

  @p256_parameters [@p256_oid_der, {:namedCurve, @ec_p256_oid}]

  @spec authenticate(map() | binary(), keyword()) ::
          {:ok, Payment.t()} | {:error, Error.t()}
  def authenticate(token, opts) when is_list(opts), do: do_authenticate(token, opts, &CMS.verify/3)
  def authenticate(_, _), do: {:error, Error.new(:invalid_input)}

  if Mix.env() == :test do
    def authenticate_with_trust(token, opts, trust_opts) do
      do_authenticate(token, opts, &CMS.verify(&1, &2, &3, trust_opts))
    end
  end

  defp do_authenticate(token, opts, verify) do
    with :ok <- validate_options(opts),
         {:ok, parsed} <- parse(token),
         {:ok, signature_info} <- verify.(parsed.signature, parsed.signed_content, parsed.version),
         {:ok, credential, cert, private_key, merchant_hash} <-
           find_credential(parsed, Keyword.get(opts, :credentials, [])),
         :ok <- verify_expected_merchant(credential, opts),
         :ok <- verify_expected_application_data(parsed, opts),
         {:ok, symmetric_key} <- restore_key(parsed, cert, private_key, merchant_hash),
         {:ok, plaintext} <- decrypt_data(parsed, symmetric_key),
         {:ok, payment_data} <- decode_payment_data(plaintext),
         :ok <- verify_expected_transaction(payment_data, opts) do
      {:ok,
       %Payment{
         version: parsed.version,
         merchant_identifier: credential.merchant_identifier,
         transaction_id: parsed.transaction_id,
         public_key_hash: parsed.public_key_hash,
         application_data: parsed.application_data,
         data: payment_data,
         signing_time: signature_info.signing_time
       }}
    else
      {:error, %Error{} = error} -> {:error, error}
      {:error, reason} -> {:error, Error.new(error_code(reason))}
      _ -> {:error, Error.new(:invalid_payment_token)}
    end
  rescue
    _ -> {:error, Error.new(:invalid_payment_token)}
  end

  defp validate_options(opts) do
    allowed = [:credentials, :expected_application_data, :expected]

    if Keyword.keyword?(opts) and Keyword.keys(opts) -- allowed == [] do
      :ok
    else
      {:error, :invalid_input}
    end
  end

  defp verify_expected_merchant(credential, opts) do
    expected = Keyword.get(opts, :expected, %{})

    case expected do
      %{merchant_identifier: id} when id == credential.merchant_identifier ->
        :ok

      %{merchant_identifier: _} ->
        {:error, :data_binding_mismatch}

      %{} ->
        if Enum.all?(
             opts[:credentials],
             &(&1.merchant_identifier == credential.merchant_identifier)
           ),
           do: :ok,
           else: {:error, :data_binding_mismatch}

      _ ->
        {:error, :data_binding_mismatch}
    end
  end

  defp parse(token) when is_binary(token) and byte_size(token) <= @max_token_bytes do
    case Jason.decode(token) do
      {:ok, decoded} when is_map(decoded) -> parse(decoded)
      _ -> {:error, :invalid_payment_token}
    end
  end

  defp parse(token) when is_map(token) do
    allowed_keys = ["version", "data", "signature", "header"]
    header = Map.get(token, "header")

    with true <- map_size(token) == 4,
         true <- Enum.all?(Map.keys(token), &(&1 in allowed_keys)),
         true <- is_map(header),
         true <- map_size(header) in 3..4,
         true <-
           Enum.all?(
             Map.keys(header),
             &(&1 in [
                 "publicKeyHash",
                 "transactionId",
                 "applicationData",
                 "ephemeralPublicKey",
                 "wrappedKey"
               ])
           ),
         {:ok, fields} <- token_fields(token, header) do
      {:ok, fields}
    else
      false -> {:error, :invalid_payment_token}
      _ -> {:error, :invalid_payment_token}
    end
  end

  defp parse(_), do: {:error, :invalid_payment_token}

  defp token_fields(token, header) do
    version = Map.get(token, "version")
    data_b64 = Map.get(token, "data")
    signature_b64 = Map.get(token, "signature")
    public_key_hash_b64 = Map.get(header, "publicKeyHash")
    transaction_id = Map.get(header, "transactionId")
    application_data = Map.get(header, "applicationData")

    with true <- version in ["EC_v1", "RSA_v1"],
         {:ok, data} <- strict_base64(data_b64, @max_data_bytes),
         true <- byte_size(data) >= 16,
         {:ok, signature} <- strict_base64(signature_b64, 131_072),
         {:ok, public_key_hash} <- strict_base64(public_key_hash_b64, 32),
         true <- byte_size(public_key_hash) == 32,
         {:ok, transaction_id_bytes} <- strict_hex(transaction_id, 64),
         {:ok, application_data_bytes, application_data} <- optional_hex(application_data),
         {:ok, key_field, key_bytes, key_b64} <- version_key(version, header) do
      signed_content = key_bytes <> data <> transaction_id_bytes <> application_data_bytes

      {:ok,
       %{
         version: version,
         data: data,
         signature: signature,
         header_key: key_bytes,
         header_key_b64: key_b64,
         header_key_field: key_field,
         public_key_hash: public_key_hash_b64,
         public_key_hash_bytes: public_key_hash,
         transaction_id: String.downcase(transaction_id),
         transaction_id_bytes: transaction_id_bytes,
         application_data: application_data,
         application_data_bytes: application_data_bytes,
         signed_content: signed_content
       }}
    else
      false -> {:error, :invalid_payment_token}
      _ -> {:error, :invalid_payment_token}
    end
  end

  defp version_key("EC_v1", header) do
    with false <- Map.has_key?(header, "wrappedKey"),
         {:ok, decoded} <- strict_base64(Map.get(header, "ephemeralPublicKey"), 4096),
         true <- valid_ephemeral_key?(decoded) do
      {:ok, "ephemeralPublicKey", decoded, Map.get(header, "ephemeralPublicKey")}
    else
      _ -> {:error, :invalid_payment_token}
    end
  end

  defp version_key("RSA_v1", header) do
    with false <- Map.has_key?(header, "ephemeralPublicKey"),
         {:ok, decoded} <- strict_base64(Map.get(header, "wrappedKey"), 4096),
         true <- byte_size(decoded) >= 256 do
      {:ok, "wrappedKey", decoded, Map.get(header, "wrappedKey")}
    else
      _ -> {:error, :invalid_payment_token}
    end
  end

  defp valid_ephemeral_key?(der) do
    case :public_key.der_decode(:SubjectPublicKeyInfo, der) do
      {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, @ec_public_key_oid, params},
       <<4, _::binary-size(64)>>}
      when params in @p256_parameters ->
        true

      _ ->
        false
    end
  rescue
    _ -> false
  end

  defp strict_base64(value, max_bytes)
       when is_binary(value) and byte_size(value) <= max_bytes * 2 do
    case Base.decode64(value) do
      {:ok, decoded} when byte_size(decoded) <= max_bytes -> {:ok, decoded}
      _ -> {:error, :invalid_payment_token}
    end
  end

  defp strict_base64(_, _), do: {:error, :invalid_payment_token}

  defp strict_hex(value, expected_characters) when is_binary(value) do
    if byte_size(value) == expected_characters and Regex.match?(~r/\A[0-9A-Fa-f]+\z/, value) do
      case Base.decode16(value, case: :mixed) do
        {:ok, decoded} -> {:ok, decoded}
        _ -> {:error, :invalid_payment_token}
      end
    else
      {:error, :invalid_payment_token}
    end
  end

  defp strict_hex(_, _), do: {:error, :invalid_payment_token}

  defp optional_hex(nil), do: {:ok, <<>>, nil}

  defp optional_hex(value) do
    with {:ok, decoded} <- strict_hex(value, 64),
         true <- byte_size(decoded) == 32 do
      {:ok, decoded, String.downcase(value)}
    else
      _ -> {:error, :invalid_payment_token}
    end
  end

  defp find_credential(parsed, credentials)
       when is_list(credentials) and length(credentials) in 1..@max_credentials do
    with {:ok, candidates} <- parse_credentials(credentials),
         matches <-
           Enum.filter(candidates, &secure_equal(&1.public_key_hash, parsed.public_key_hash_bytes)),
         [candidate] <- matches,
         :ok <- verify_merchant_binding(candidate),
         :ok <- verify_key_matches_certificate(candidate, parsed.version) do
      {:ok, candidate.credential, candidate.certificate, candidate.private_key,
       candidate.merchant_hash}
    else
      [] -> {:error, :key_mismatch}
      [_candidate, _other | _] -> {:error, :invalid_credentials}
      {:error, reason} -> {:error, reason}
      _ -> {:error, :key_mismatch}
    end
  end

  defp find_credential(_, _), do: {:error, :invalid_credentials}

  defp parse_credentials(credentials) do
    parsed = Enum.map(credentials, &parse_credential/1)

    case Enum.find(parsed, &match?({:error, _}, &1)) do
      nil -> {:ok, Enum.map(parsed, fn {:ok, value} -> value end)}
      {:error, _} -> {:error, :invalid_credentials}
    end
  end

  defp parse_credential(%Credential{
         merchant_identifier: merchant_identifier,
         certificate: certificate_source,
         private_key: private_key_source
       })
       when is_binary(merchant_identifier) do
    with true <- valid_merchant_identifier?(merchant_identifier),
         {:ok, certificate_der} <- certificate_der(certificate_source),
         {:ok, certificate} <- decode_certificate(certificate_der),
         {:ok, private_key} <- private_key(private_key_source),
         {:SubjectPublicKeyInfo, _, _} = public_key <- CMS.certificate_public_key(certificate),
         spki_der <- :public_key.der_encode(:SubjectPublicKeyInfo, public_key),
         {:ok, merchant_hash} <- CMS.merchant_identifier_hash(certificate) do
      {:ok,
       %{
         credential: %Credential{
           merchant_identifier: merchant_identifier,
           certificate: certificate_source,
           private_key: private_key_source
         },
         certificate: certificate,
         private_key: private_key,
         public_key: public_key,
         public_key_hash: :crypto.hash(:sha256, spki_der),
         merchant_hash: merchant_hash,
         merchant_identifier: merchant_identifier
       }}
    else
      _ -> {:error, :invalid_credentials}
    end
  rescue
    _ -> {:error, :invalid_credentials}
  end

  defp parse_credential(_), do: {:error, :invalid_credentials}

  defp certificate_der({:pem, pem}) when is_binary(pem) do
    case :public_key.pem_decode(pem) do
      [{type, der, :not_encrypted}] when type in [:Certificate, :OTPCertificate] -> {:ok, der}
      _ -> {:error, :invalid_credentials}
    end
  end

  defp certificate_der({:file, path}) when is_binary(path) do
    with {:ok, pem} <- File.read(path), do: certificate_der({:pem, pem})
  end

  defp certificate_der(_), do: {:error, :invalid_credentials}

  defp decode_certificate(der) do
    case :public_key.der_decode(:Certificate, der) do
      {:Certificate, {:TBSCertificate, _, _, _, _, _, _, _, _, _, _}, _, _} = certificate ->
        {:ok, certificate}

      _ ->
        {:error, :invalid_credentials}
    end
  rescue
    _ -> {:error, :invalid_credentials}
  end

  defp private_key({:pem, pem}) when is_binary(pem) do
    case :public_key.pem_decode(pem) do
      [{type, _der, :not_encrypted} = entry]
      when type in [:ECPrivateKey, :PrivateKeyInfo, :RSAPrivateKey] ->
        {:ok, :public_key.pem_entry_decode(entry)}

      _ ->
        {:error, :invalid_credentials}
    end
  rescue
    _ -> {:error, :invalid_credentials}
  end

  defp private_key({:file, path}) when is_binary(path) do
    with {:ok, pem} <- File.read(path), do: private_key({:pem, pem})
  end

  defp private_key(_), do: {:error, :invalid_credentials}

  defp verify_merchant_binding(%{
         merchant_hash: cert_hash,
         merchant_identifier: merchant_identifier
       }) do
    if secure_equal(cert_hash, :crypto.hash(:sha256, merchant_identifier)),
      do: :ok,
      else: {:error, :key_mismatch}
  end

  defp verify_key_matches_certificate(%{public_key: public_key, private_key: private_key}, "EC_v1") do
    with {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, @ec_public_key_oid, params}, cert_point}
         when params in @p256_parameters <- public_key,
         {:ECPrivateKey, version, private_scalar, {:namedCurve, @ec_p256_oid}, private_point,
          _attrs}
         when version in [1, :ecPrivkeyVer1] <- private_key,
         {:ok, derived_point} <- private_ec_public_key(private_scalar, private_point),
         true <- secure_equal(cert_point, derived_point) do
      :ok
    else
      _ -> {:error, :key_mismatch}
    end
  end

  defp verify_key_matches_certificate(%{public_key: public_key, private_key: private_key}, "RSA_v1") do
    with {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, @rsa_encryption_oid, _}, public_der} <-
           public_key,
         {:RSAPublicKey, modulus, exponent} <- :public_key.der_decode(:RSAPublicKey, public_der),
         {:RSAPrivateKey, _, ^modulus, ^exponent, _, _, _, _, _, _, _} <- private_key,
         true <- String.length(Integer.to_string(modulus, 2)) >= 2048 do
      :ok
    else
      _ -> {:error, :key_mismatch}
    end
  rescue
    _ -> {:error, :key_mismatch}
  end

  defp verify_key_matches_certificate(_, _), do: {:error, :key_mismatch}

  defp private_ec_public_key(_private_scalar, private_point) when is_binary(private_point),
    do: {:ok, private_point}

  defp private_ec_public_key(private_scalar, :asn1_NOVALUE) do
    {point, _private} = :crypto.generate_key(:ecdh, :secp256r1, private_scalar)
    {:ok, point}
  rescue
    _ -> {:error, :key_mismatch}
  end

  defp private_ec_public_key(_, _), do: {:error, :key_mismatch}

  defp verify_expected_application_data(parsed, opts) do
    case Keyword.fetch(opts, :expected_application_data) do
      :error ->
        :ok

      {:ok, value} when is_binary(value) ->
        expected_hash = :crypto.hash(:sha256, value)

        if is_binary(parsed.application_data_bytes) and
             secure_equal(parsed.application_data_bytes, expected_hash),
           do: :ok,
           else: {:error, :data_binding_mismatch}

      _ ->
        {:error, :data_binding_mismatch}
    end
  end

  defp restore_key(
         %{version: "EC_v1", header_key: ephemeral_der},
         _cert,
         private_key,
         merchant_hash
       ) do
    with {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, @ec_public_key_oid, params},
          <<4, _::binary-size(64)>> = point}
         when params in @p256_parameters <-
           :public_key.der_decode(:SubjectPublicKeyInfo, ephemeral_der),
         shared_secret when is_binary(shared_secret) <-
           :public_key.compute_key({:ECPoint, point}, private_key) do
      key =
        :crypto.hash(
          :sha256,
          <<1::unsigned-integer-size(32)>> <>
            shared_secret <>
            <<13>> <> "id-aes256-GCM" <> "Apple" <> merchant_hash
        )

      {:ok, key}
    else
      _ -> {:error, :decryption_failed}
    end
  rescue
    _ -> {:error, :decryption_failed}
  end

  defp restore_key(
         %{version: "RSA_v1", header_key: wrapped_key},
         _cert,
         private_key,
         _merchant_hash
       ) do
    key =
      :crypto.private_decrypt(
        :rsa,
        wrapped_key,
        rsa_private_key(private_key),
        rsa_oaep_options()
      )

    if byte_size(key) == 16, do: {:ok, key}, else: {:error, :decryption_failed}
  rescue
    _ -> {:error, :decryption_failed}
  end

  defp restore_key(_, _, _, _), do: {:error, :decryption_failed}

  defp rsa_private_key(
         {:RSAPrivateKey, _, modulus, exponent, private_exponent, p, q, exp1, exp2, coeff, _}
       ) do
    [exponent, modulus, private_exponent, p, q, exp1, exp2, coeff]
  end

  defp rsa_oaep_options do
    [rsa_padding: :rsa_pkcs1_oaep_padding, rsa_oaep_md: :sha256, rsa_mgf1_md: :sha256]
  end

  defp decrypt_data(%{version: "EC_v1", data: ciphertext}, key) do
    decrypt_gcm(ciphertext, key, :aes_256_gcm, 32)
  end

  defp decrypt_data(%{version: "RSA_v1", data: ciphertext}, key) do
    decrypt_gcm(ciphertext, key, :aes_128_gcm, 16)
  end

  defp decrypt_gcm(ciphertext_and_tag, key, cipher, expected_key_size) do
    tag_size = 16

    with true <- byte_size(key) == expected_key_size,
         true <- byte_size(ciphertext_and_tag) > tag_size do
      ciphertext_size = byte_size(ciphertext_and_tag) - tag_size

      <<ciphertext::binary-size(^ciphertext_size), tag::binary-size(^tag_size)>> =
        ciphertext_and_tag

      case :crypto.crypto_one_time_aead(cipher, key, <<0::128>>, ciphertext, <<>>, tag, false) do
        plaintext when is_binary(plaintext) -> {:ok, plaintext}
        _ -> {:error, :decryption_failed}
      end
    else
      _ -> {:error, :decryption_failed}
    end
  rescue
    _ -> {:error, :decryption_failed}
  end

  defp decode_payment_data(plaintext) when byte_size(plaintext) in 1..@max_data_bytes do
    case Jason.decode(plaintext) do
      {:ok, data} when is_map(data) and map_size(data) > 0 -> {:ok, data}
      _ -> {:error, :decryption_failed}
    end
  end

  defp decode_payment_data(_), do: {:error, :decryption_failed}

  defp verify_expected_transaction(payment_data, opts) do
    case Keyword.fetch(opts, :expected) do
      :error ->
        :ok

      {:ok, expected} when is_map(expected) and map_size(expected) > 0 ->
        if Enum.all?(expected, &matches_field?(&1, payment_data)),
          do: :ok,
          else: {:error, :data_binding_mismatch}

      _ ->
        {:error, :data_binding_mismatch}
    end
  end

  # Merchant identity is checked against the selected credential before decryption.
  defp matches_field?({:merchant_identifier, _}, _), do: true

  defp matches_field?({:currency_code, code}, %{"currencyCode" => code})
       when is_binary(code), do: Regex.match?(~r/\A[0-9]{3}\z/, code)

  defp matches_field?({:transaction_amount, expected}, %{"transactionAmount" => actual})
       when is_number(expected) and is_number(actual), do: expected == actual

  defp matches_field?({:transaction_amount, expected}, %{"transactionAmount" => expected})
       when is_binary(expected), do: expected != ""

  defp matches_field?(_, _), do: false

  defp valid_merchant_identifier?(value) do
    byte_size(value) <= 255 and Regex.match?(~r/\Amerchant\.[A-Za-z0-9][A-Za-z0-9._-]*\z/, value)
  end

  defp secure_equal(left, right)
       when is_binary(left) and is_binary(right) and byte_size(left) == byte_size(right),
       do: :crypto.hash_equals(left, right)

  defp secure_equal(_, _), do: false

  defp error_code(reason)
       when reason in [
              :invalid_input,
              :invalid_credentials,
              :unsupported_version,
              :invalid_payment_token,
              :signature_invalid,
              :stale_token,
              :key_mismatch,
              :data_binding_mismatch,
              :decryption_failed,
              :openssl_unavailable
            ],
       do: reason

  defp error_code(_), do: :invalid_payment_token
end
