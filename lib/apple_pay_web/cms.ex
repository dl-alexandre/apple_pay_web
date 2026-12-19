defmodule ApplePayWeb.CMS do
  @moduledoc false

  @signed_data_oid {1, 2, 840, 113_549, 1, 7, 2}
  @data_oid {1, 2, 840, 113_549, 1, 7, 1}
  @sha256_oid {2, 16, 840, 1, 101, 3, 4, 2, 1}
  @ecdsa_sha256_oid {1, 2, 840, 10_045, 4, 3, 2}
  @rsa_sha256_oid {1, 2, 840, 113_549, 1, 1, 11}
  @rsa_encryption_oid {1, 2, 840, 113_549, 1, 1, 1}
  @ec_public_key_oid {1, 2, 840, 10_045, 2, 1}
  @leaf_marker_oid {1, 2, 840, 113_635, 100, 6, 29}
  @intermediate_marker_oid {1, 2, 840, 113_635, 100, 6, 2, 14}
  @merchant_identifier_oid {1, 2, 840, 113_635, 100, 6, 32}
  @p256_oid_der <<6, 8, 42, 134, 72, 206, 61, 3, 1, 7>>
  @p256_parameters [@p256_oid_der, {:namedCurve, {1, 2, 840, 10_045, 3, 1, 7}}]
  @root_fingerprint "63343ABFB89A6A03EBB57E9B3F5FA7BE7C4F5C756F3017B3A8C488C3653E9179"
  @max_skew_seconds 300

  @spec verify(binary(), binary(), String.t()) ::
          {:ok, %{signing_time: DateTime.t(), leaf_certificate: tuple()}} | {:error, atom()}
  def verify(cms_der, signed_content, version) do
    do_verify(cms_der, signed_content, version, apple_root(), DateTime.utc_now())
  end

  if Mix.env() == :test do
    def verify(cms_der, signed_content, version, opts) do
      root = {:ok, Keyword.fetch!(opts, :root_der), Keyword.fetch!(opts, :root_pem)}
      do_verify(cms_der, signed_content, version, root, Keyword.get(opts, :now, DateTime.utc_now()))
    end
  end

  defp do_verify(cms_der, signed_content, version, root, now)
       when is_binary(cms_der) and is_binary(signed_content) do
    with {:ok, root_der, root_pem} <- root,
         {:ok, {@signed_data_oid, signed}} <- decode_content_info(cms_der),
         {:ok, signer} <- one_signer(signed),
         :ok <- validate_signed_data(signed, signer, signed_content, version),
         {:ok, signing_time} <- signing_time(signer),
         :ok <- fresh?(signing_time, now),
         {:ok, leaf, intermediate} <- signing_chain(signed, signer, version),
         :ok <- valid_chain?(root_der, leaf, intermediate),
         :ok <- openssl_verify(cms_der, signed_content, root_pem) do
      {:ok, %{signing_time: signing_time, leaf_certificate: leaf}}
    else
      {:error, reason} when reason in [:stale_token, :openssl_unavailable] -> {:error, reason}
      _ -> {:error, :signature_invalid}
    end
  rescue
    _ -> {:error, :signature_invalid}
  end

  defp do_verify(_, _, _, _, _), do: {:error, :signature_invalid}

  @doc false
  @spec merchant_identifier_hash(tuple()) :: {:ok, binary()} | :error
  def merchant_identifier_hash({:Certificate, tbs, _, _}) do
    tbs
    |> extensions()
    |> Enum.find_value(:error, fn
      {:Extension, @merchant_identifier_oid, _, value} -> decode_merchant_hash(value)
      _ -> nil
    end)
  rescue
    _ -> :error
  end

  def merchant_identifier_hash(_), do: :error

  @doc false
  def certificate_public_key(
        {:Certificate, {:TBSCertificate, _, _, _, _, _, _, spki, _, _, _}, _, _}
      ),
      do: spki

  @doc false
  def has_extension?({:Certificate, tbs, _, _}, oid) do
    tbs
    |> extensions()
    |> Enum.any?(fn
      {:Extension, ^oid, _, _} -> true
      _ -> false
    end)
  end

  def has_extension?(_, _), do: false

  defp decode_content_info(der) do
    case :public_key.der_decode(:ContentInfo, der) do
      {:ContentInfo, oid, {:SignedData, _, _, _, _, _, _} = signed} ->
        {:ok, {oid, normalize_signed_data(signed)}}

      _ ->
        {:error, :bad_cms}
    end
  rescue
    _ -> {:error, :bad_cms}
  end

  # OTP 28 switched from PKCS #7 records to the CMS 2009 ASN.1 schema.
  # Normalize only the supported detached v1 form. OpenSSL always verifies
  # the original bytes, and certificate records stay in the native OTP format.
  defp normalize_signed_data(
         {:SignedData, :v1, digests, {:EncapsulatedContentInfo, oid, content}, certs, crls,
          [
            {:SignerInfo, :v1, {:issuerAndSerialNumber, id}, digest, attrs,
             {:SignatureAlgorithmIdentifier, algorithm, params}, signature, unsigned}
          ]}
       )
       when is_list(attrs) do
    attributes =
      Enum.map(attrs, fn {:Attribute, type, values} -> {:"AttributePKCS-7", type, values} end)

    signer =
      {:SignerInfo, :siVer1, id, digest, {:aaSet, attributes},
       {:DigestEncryptionAlgorithmIdentifier, algorithm, params}, signature, unsigned}

    {:SignedData, :sdVer1, {:daSet, digests}, {:ContentInfo, oid, content}, {:certSet, certs}, crls,
     {:siSet, [signer]}}
  end

  defp normalize_signed_data(signed), do: signed

  defp one_signer({:SignedData, :sdVer1, _, _, _, _, {:siSet, [signer]}}), do: {:ok, signer}
  defp one_signer(_), do: {:error, :bad_cms}

  defp validate_signed_data(signed, signer, content, version) do
    with :ok <- detached_content?(signed),
         :ok <- valid_digest_algorithm?(signed, signer),
         :ok <- valid_signature_algorithm?(signer, version) do
      valid_authenticated_attributes?(signer, content)
    end
  end

  defp detached_content?(
         {:SignedData, :sdVer1, _, {:ContentInfo, @data_oid, :asn1_NOVALUE}, _, _, _}
       ),
       do: :ok

  defp detached_content?(_), do: {:error, :bad_cms}

  defp valid_digest_algorithm?(
         {:SignedData, :sdVer1, {:daSet, [signed_digest]}, _, _, _, _},
         {:SignerInfo, :siVer1, _, signer_digest, _, _, _, _}
       ) do
    with {:DigestAlgorithmIdentifier, @sha256_oid, signed_params} <- signed_digest,
         true <- null_or_absent?(signed_params),
         {:DigestAlgorithmIdentifier, @sha256_oid, signer_params} <- signer_digest,
         true <- null_or_absent?(signer_params) do
      :ok
    else
      _ -> {:error, :bad_cms}
    end
  end

  defp valid_digest_algorithm?(_, _), do: {:error, :bad_cms}

  defp valid_signature_algorithm?(
         {:SignerInfo, :siVer1, _, _, _,
          {:DigestEncryptionAlgorithmIdentifier, @ecdsa_sha256_oid, :asn1_NOVALUE}, _, _},
         "EC_v1"
       ),
       do: :ok

  defp valid_signature_algorithm?(
         {:SignerInfo, :siVer1, _, _, _, {:DigestEncryptionAlgorithmIdentifier, oid, params}, _, _},
         "RSA_v1"
       )
       when oid == @rsa_sha256_oid do
    if null_or_absent?(params), do: :ok, else: {:error, :bad_cms}
  end

  defp valid_signature_algorithm?(_, _), do: {:error, :bad_cms}

  defp valid_authenticated_attributes?(
         {:SignerInfo, :siVer1, _, _, {:aaSet, attrs}, _, signature, :asn1_NOVALUE},
         content
       )
       when is_list(attrs) and is_binary(signature) and byte_size(signature) > 0 do
    with {:ok, [@data_oid]} <- required_attribute(attrs, {1, 2, 840, 113_549, 1, 9, 3}),
         {:ok, [digest]} when is_binary(digest) <-
           required_attribute(attrs, {1, 2, 840, 113_549, 1, 9, 4}),
         true <- secure_equal(digest, :crypto.hash(:sha256, content)),
         {:ok, [_time]} <- required_attribute(attrs, {1, 2, 840, 113_549, 1, 9, 5}) do
      :ok
    else
      _ -> {:error, :bad_cms}
    end
  end

  defp valid_authenticated_attributes?(_, _), do: {:error, :bad_cms}

  defp required_attribute(attrs, oid) do
    case Enum.filter(attrs, fn
           {:"AttributePKCS-7", ^oid, _} -> true
           _ -> false
         end) do
      [{:"AttributePKCS-7", ^oid, values}] when is_list(values) -> {:ok, values}
      _ -> {:error, :bad_cms}
    end
  end

  defp signing_time({:SignerInfo, _, _, _, {:aaSet, attrs}, _, _, _}) do
    case required_attribute(attrs, {1, 2, 840, 113_549, 1, 9, 5}) do
      {:ok, [{:utcTime, value}]} -> parse_utc_time(value)
      {:ok, [{:generalTime, value}]} -> parse_general_time(value)
      _ -> {:error, :bad_cms}
    end
  end

  defp signing_time(_), do: {:error, :bad_cms}

  defp parse_utc_time(value) do
    case Regex.run(~r/\A(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z\z/, List.to_string(value)) do
      [_, yy, month, day, hour, minute, second] ->
        year = String.to_integer(yy)
        full_year = if year >= 50, do: 1900 + year, else: 2000 + year
        build_datetime(Integer.to_string(full_year), month, day, hour, minute, second)

      _ ->
        {:error, :bad_cms}
    end
  end

  defp parse_general_time(value) do
    case Regex.run(~r/\A(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z\z/, List.to_string(value)) do
      [_, year, month, day, hour, minute, second] ->
        build_datetime(year, month, day, hour, minute, second)

      _ ->
        {:error, :bad_cms}
    end
  end

  defp build_datetime(year, month, day, hour, minute, second) do
    {:ok,
     DateTime.new!(
       Date.new!(String.to_integer(year), String.to_integer(month), String.to_integer(day)),
       Time.new!(String.to_integer(hour), String.to_integer(minute), String.to_integer(second)),
       "Etc/UTC"
     )}
  rescue
    _ -> {:error, :bad_cms}
  end

  defp fresh?(signing_time, now) do
    if abs(DateTime.diff(now, signing_time, :microsecond)) <= @max_skew_seconds * 1_000_000,
      do: :ok,
      else: {:error, :stale_token}
  end

  defp signing_chain(
         {:SignedData, :sdVer1, _, _, {:certSet, choices}, _, _},
         {:SignerInfo, _, _, _, _, _, _, _} = signer,
         version
       )
       when is_list(choices) and length(choices) == 2 do
    with {:ok, records} <- certificate_records(choices),
         {:ok, leaf} <- signer_certificate(records, signer),
         [intermediate] <- Enum.reject(records, &(&1 == leaf)),
         true <- has_extension?(leaf, @leaf_marker_oid),
         true <- has_extension?(intermediate, @intermediate_marker_oid),
         true <- leaf_algorithm_matches?(leaf, version) do
      {:ok, leaf, intermediate}
    else
      _ -> {:error, :bad_chain}
    end
  end

  defp signing_chain(_, _, _), do: {:error, :bad_chain}

  defp certificate_records(choices) do
    records =
      Enum.map(choices, fn
        {:certificate, {:Certificate, _, _, _} = cert} -> cert
        _ -> throw(:bad_certificate_choice)
      end)

    {:ok, records}
  catch
    _ -> {:error, :bad_chain}
  end

  defp signer_certificate(
         records,
         {:SignerInfo, _, {:IssuerAndSerialNumber, issuer, serial}, _, _, _, _, _}
       ) do
    case Enum.filter(records, fn
           {:Certificate, {:TBSCertificate, _, cert_serial, _, cert_issuer, _, _, _, _, _, _}, _, _} ->
             cert_issuer == issuer and cert_serial == serial

           _ ->
             false
         end) do
      [leaf] -> {:ok, leaf}
      _ -> {:error, :bad_chain}
    end
  end

  defp signer_certificate(_, _), do: {:error, :bad_chain}

  defp leaf_algorithm_matches?(
         {:Certificate,
          {:TBSCertificate, _, _, _, _, _, _,
           {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, @ec_public_key_oid, params},
            <<4, _::binary-size(64)>>}, _, _, _}, _, _},
         "EC_v1"
       )
       when params in @p256_parameters,
       do: true

  defp leaf_algorithm_matches?(
         {:Certificate,
          {:TBSCertificate, _, _, _, _, _, _,
           {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, @rsa_encryption_oid, _}, _}, _, _, _}, _,
          _},
         "RSA_v1"
       ),
       do: true

  defp leaf_algorithm_matches?(_, _), do: false

  defp valid_chain?(root_der, leaf, intermediate) do
    leaf_der = :public_key.der_encode(:Certificate, leaf)
    intermediate_der = :public_key.der_encode(:Certificate, intermediate)

    result =
      :public_key.pkix_path_validation(root_der, [intermediate_der, leaf_der], max_path_length: 1)

    case result do
      {:ok, _} -> :ok
      {:error, _} -> {:error, :bad_chain}
    end
  end

  defp openssl_verify(cms_der, content, root_pem) do
    with {:ok, openssl} <- openssl_binary(),
         {:ok, version} <- openssl_version(openssl),
         true <- version >= 3 do
      with_temp_dir(fn dir ->
        signature_path = Path.join(dir, "signature.der")
        content_path = Path.join(dir, "signed-content.bin")
        root_path = Path.join(dir, "root.pem")
        output_path = Path.join(dir, "verified.bin")

        :ok = private_write(signature_path, cms_der)
        :ok = private_write(content_path, content)
        :ok = private_write(root_path, root_pem)

        args = [
          "cms",
          "-verify",
          "-binary",
          "-inform",
          "DER",
          "-in",
          signature_path,
          "-content",
          content_path,
          "-CAfile",
          root_path,
          "-no-CApath",
          "-no-CAstore",
          "-purpose",
          "any",
          "-out",
          output_path
        ]

        run_cms_verify(openssl, args)
      end)
    else
      _ -> {:error, :openssl_unavailable}
    end
  rescue
    _ -> {:error, :openssl_unavailable}
  end

  defp run_cms_verify(openssl, args) do
    case System.cmd(openssl, args, stderr_to_stdout: true) do
      {_output, 0} -> :ok
      _ -> {:error, :signature_invalid}
    end
  end

  defp openssl_binary do
    case System.find_executable("openssl") do
      nil -> {:error, :openssl_unavailable}
      path -> {:ok, path}
    end
  end

  defp openssl_version(openssl) do
    case System.cmd(openssl, ["version"], stderr_to_stdout: true) do
      {output, 0} ->
        case Regex.run(~r/\AOpenSSL (\d+)\./, output) do
          [_, major] -> {:ok, String.to_integer(major)}
          _ -> {:error, :openssl_unavailable}
        end

      _ ->
        {:error, :openssl_unavailable}
    end
  end

  defp with_temp_dir(fun) do
    name = "apple-pay-web-" <> Base.encode16(:crypto.strong_rand_bytes(16), case: :lower)
    dir = Path.join(System.tmp_dir!(), name)
    :ok = File.mkdir(dir)
    :ok = File.chmod(dir, 0o700)

    try do
      fun.(dir)
    after
      File.rm_rf(dir)
    end
  end

  defp private_write(path, contents) do
    with :ok <- File.write(path, contents, [:binary, :exclusive]) do
      File.chmod(path, 0o600)
    end
  end

  defp apple_root do
    root_path = Path.join(:code.priv_dir(:apple_pay_web), "apple_root_ca_g3.pem")

    with {:ok, pem} <- File.read(root_path),
         [{:Certificate, der, :not_encrypted}] <- :public_key.pem_decode(pem),
         true <- secure_equal(:crypto.hash(:sha256, der), Base.decode16!(@root_fingerprint)) do
      {:ok, der, pem}
    else
      _ -> {:error, :bad_root}
    end
  rescue
    _ -> {:error, :bad_root}
  end

  defp extensions({:TBSCertificate, _, _, _, _, _, _, _, _, _, extensions})
       when is_list(extensions),
       do: extensions

  defp extensions(_), do: []

  defp decode_merchant_hash(value) when is_binary(value) do
    value = unwrap_octet_string(value)

    if byte_size(value) == 64 and Regex.match?(~r/\A[0-9A-Fa-f]{64}\z/, value) do
      case Base.decode16(value, case: :mixed) do
        {:ok, hash} -> {:ok, hash}
        :error -> :error
      end
    else
      :error
    end
  end

  defp decode_merchant_hash(_), do: :error

  defp unwrap_octet_string(<<4, length, rest::binary>>) when length == byte_size(rest), do: rest
  defp unwrap_octet_string(value), do: value

  defp null_or_absent?(:asn1_NOVALUE), do: true
  defp null_or_absent?({:asn1_OPENTYPE, <<5, 0>>}), do: true
  defp null_or_absent?(<<5, 0>>), do: true
  defp null_or_absent?(_), do: false

  defp secure_equal(left, right) when byte_size(left) == byte_size(right),
    do: :crypto.hash_equals(left, right)

  defp secure_equal(_, _), do: false
end
