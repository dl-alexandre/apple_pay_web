defmodule ApplePayWeb.TestFixtures do
  @moduledoc false

  alias ApplePayWeb.CMS

  @merchant_id "merchant.com.example.test"
  @p256 {:namedCurve, {1, 2, 840, 10_045, 3, 1, 7}}
  @rsa_options [rsa_padding: :rsa_pkcs1_oaep_padding, rsa_oaep_md: :sha256, rsa_mgf1_md: :sha256]

  def build do
    dir = Path.join(System.tmp_dir!(), "apple-pay-web-test-" <> random_hex(12))
    :ok = File.mkdir(dir)

    write!(dir, "intermediate.cnf", """
    [v3_ca]
    basicConstraints = critical,CA:TRUE,pathlen:0
    keyUsage = critical,keyCertSign,cRLSign
    subjectKeyIdentifier = hash
    authorityKeyIdentifier = keyid,issuer
    1.2.840.113635.100.6.2.14 = DER:04:01:01
    """)

    write!(dir, "signer.cnf", """
    [signer]
    basicConstraints = critical,CA:FALSE
    keyUsage = critical,digitalSignature
    subjectKeyIdentifier = hash
    authorityKeyIdentifier = keyid,issuer
    1.2.840.113635.100.6.29 = DER:04:01:01
    """)

    merchant_hash_hex =
      @merchant_id |> then(&:crypto.hash(:sha256, &1)) |> Base.encode16(case: :upper)

    merchant_hash_der =
      merchant_hash_hex
      |> :binary.bin_to_list()
      |> Enum.map_join(":", fn byte ->
        byte |> Integer.to_string(16) |> String.pad_leading(2, "0")
      end)

    write!(dir, "processing.cnf", """
    [processing]
    basicConstraints = critical,CA:FALSE
    keyUsage = critical,keyAgreement,keyEncipherment
    subjectKeyIdentifier = hash
    authorityKeyIdentifier = keyid,issuer
    1.2.840.113635.100.6.32 = DER:04:40:#{merchant_hash_der}
    """)

    run!(dir, [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      "root.key",
      "-out",
      "root.pem",
      "-days",
      "3650",
      "-subj",
      "/CN=ApplePayWeb Test Root",
      "-addext",
      "basicConstraints=critical,CA:TRUE",
      "-addext",
      "keyUsage=critical,keyCertSign,cRLSign",
      "-addext",
      "subjectKeyIdentifier=hash"
    ])

    run!(dir, [
      "genpkey",
      "-algorithm",
      "RSA",
      "-pkeyopt",
      "rsa_keygen_bits:2048",
      "-out",
      "intermediate.key"
    ])

    run!(dir, [
      "req",
      "-new",
      "-key",
      "intermediate.key",
      "-out",
      "intermediate.csr",
      "-subj",
      "/CN=ApplePayWeb Test Intermediate"
    ])

    run!(dir, [
      "x509",
      "-req",
      "-in",
      "intermediate.csr",
      "-CA",
      "root.pem",
      "-CAkey",
      "root.key",
      "-CAcreateserial",
      "-out",
      "intermediate.pem",
      "-days",
      "3000",
      "-sha256",
      "-extfile",
      "intermediate.cnf",
      "-extensions",
      "v3_ca"
    ])

    ec = create_keypair(dir, "ec", :ec)
    rsa = create_keypair(dir, "rsa", :rsa)
    ec_signer = create_signed_cert(dir, "ec-signer", ec.key_path, "signer.cnf", "signer")
    rsa_signer = create_signed_cert(dir, "rsa-signer", rsa.key_path, "signer.cnf", "signer")

    ec_processing =
      create_signed_cert(dir, "ec-processing", ec.key_path, "processing.cnf", "processing")

    rsa_processing_key = create_keypair(dir, "rsa-processing", :rsa)

    rsa_processing =
      create_signed_cert(
        dir,
        "rsa-processing",
        rsa_processing_key.key_path,
        "processing.cnf",
        "processing"
      )

    root_pem = File.read!(Path.join(dir, "root.pem"))
    [{:Certificate, root_der, :not_encrypted}] = :public_key.pem_decode(root_pem)

    %{
      dir: dir,
      root_der: root_der,
      root_pem: root_pem,
      intermediate_cert: Path.join(dir, "intermediate.pem"),
      merchant_id: @merchant_id,
      ec: Map.merge(ec_processing, %{signer_cert: ec_signer.cert_path, signer_key: ec.key_path}),
      rsa: Map.merge(rsa_processing, %{signer_cert: rsa_signer.cert_path, signer_key: rsa.key_path})
    }
  end

  def loopback_identity(fixtures) do
    dir = fixtures.dir

    write!(dir, "localhost.cnf", """
    [localhost]
    basicConstraints = critical,CA:FALSE
    subjectAltName = DNS:localhost
    extendedKeyUsage = serverAuth
    keyUsage = critical,digitalSignature,keyEncipherment
    """)

    key = create_keypair(dir, "localhost", :ec)
    server = create_signed_cert(dir, "localhost", key.key_path, "localhost.cnf", "localhost")
    {chain_file(fixtures, server.cert_path), String.to_charlist(server.key_path)}
  end

  def chain_file(fixtures, leaf_path) do
    chain = leaf_path <> ".chain"
    File.write!(chain, File.read!(leaf_path) <> File.read!(fixtures.intermediate_cert))
    String.to_charlist(chain)
  end

  def cleanup(%{dir: dir}), do: File.rm_rf(dir)

  def credential(fixtures, version) do
    processing = Map.fetch!(fixtures, version)

    %ApplePayWeb.Credential{
      merchant_identifier: fixtures.merchant_id,
      certificate: {:file, processing.cert_path},
      private_key: {:file, processing.key_path}
    }
  end

  def token(fixtures, version, opts \\ []) when version in [:ec, :rsa] do
    processing = Map.fetch!(fixtures, version)
    token_version = if version == :ec, do: "EC_v1", else: "RSA_v1"

    payment_data =
      Keyword.get(opts, :payment_data, %{"currencyCode" => "840", "transactionAmount" => 1299})

    plaintext = Jason.encode!(payment_data)
    symmetric_key = :crypto.strong_rand_bytes(if(version == :ec, do: 32, else: 16))
    transaction_id = :crypto.strong_rand_bytes(32)
    application_data = Keyword.get(opts, :application_data, "order-42")
    application_data_hash = :crypto.hash(:sha256, application_data)

    {header_key, header_key_der_or_wrapped} =
      if version == :ec do
        {ephemeral_public, ephemeral_private} = :crypto.generate_key(:ecdh, :secp256r1)

        shared =
          :crypto.compute_key(
            :ecdh,
            public_point(processing.cert_path),
            ephemeral_private,
            :secp256r1
          )

        merchant_hash = :crypto.hash(:sha256, fixtures.merchant_id)
        key = derive_ec_key(shared, merchant_hash)

        {:SubjectPublicKeyInfo, der, :not_encrypted} =
          :public_key.pem_entry_encode(:SubjectPublicKeyInfo, {{:ECPoint, ephemeral_public}, @p256})

        {Base.encode64(der), {der, key}}
      else
        private = private_key(processing.key_path)
        public = [elem(private, 3), elem(private, 2)]
        wrapped = :crypto.public_encrypt(:rsa, symmetric_key, public, @rsa_options)
        {Base.encode64(wrapped), {wrapped, symmetric_key}}
      end

    {data_key_bytes, key} = header_key_der_or_wrapped

    {ciphertext, tag} =
      :crypto.crypto_one_time_aead(cipher_for(version), key, <<0::128>>, plaintext, <<>>, 16, true)

    encrypted_data = ciphertext <> tag

    encrypted_data =
      if Keyword.get(opts, :tamper) == :gcm_tag do
        size = byte_size(encrypted_data)
        <<prefix::binary-size(^size - 1), last>> = encrypted_data
        prefix <> <<Bitwise.bxor(last, 1)>>
      else
        encrypted_data
      end

    transaction_id_hex = Base.encode16(transaction_id, case: :lower)
    application_data_hex = Base.encode16(application_data_hash, case: :lower)
    public_key_hash = public_key_hash(processing.cert_path)
    signed_content = data_key_bytes <> encrypted_data <> transaction_id <> application_data_hash
    signature = sign_content(fixtures, processing, signed_content, token_version)

    token = %{
      "version" => token_version,
      "data" => Base.encode64(encrypted_data),
      "signature" => Base.encode64(signature),
      "header" => %{
        "publicKeyHash" => public_key_hash,
        "transactionId" => transaction_id_hex,
        "applicationData" => application_data_hex,
        if(version == :ec, do: "ephemeralPublicKey", else: "wrappedKey") => header_key
      }
    }

    case Keyword.get(opts, :tamper) do
      :signature ->
        signature = Base.decode64!(token["signature"])
        <<prefix::binary-size(byte_size(^signature) - 1), last>> = signature
        put_in(token, ["signature"], Base.encode64(prefix <> <<Bitwise.bxor(last, 1)>>))

      :encrypted_data ->
        put_in(
          token,
          ["data"],
          Base.encode64(<<0>> <> binary_part(encrypted_data, 1, byte_size(encrypted_data) - 1))
        )

      _ ->
        token
    end
  end

  def trust_options(fixtures), do: [root_der: fixtures.root_der, root_pem: fixtures.root_pem]

  defp create_keypair(dir, name, :ec) do
    path = Path.join(dir, name <> ".key")
    run!(dir, ["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", path])
    %{key_path: path}
  end

  defp create_keypair(dir, name, :rsa) do
    path = Path.join(dir, name <> ".key")
    run!(dir, ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", path])
    %{key_path: path}
  end

  defp create_signed_cert(dir, name, key_path, config, section) do
    csr = name <> ".csr"
    cert = name <> ".pem"

    run!(dir, ["req", "-new", "-key", key_path, "-out", csr, "-subj", "/CN=#{name}"])

    run!(dir, [
      "x509",
      "-req",
      "-in",
      csr,
      "-CA",
      "intermediate.pem",
      "-CAkey",
      "intermediate.key",
      "-CAcreateserial",
      "-out",
      cert,
      "-days",
      "1000",
      "-sha256",
      "-extfile",
      config,
      "-extensions",
      section
    ])

    %{cert_path: Path.join(dir, cert), key_path: key_path}
  end

  defp sign_content(fixtures, processing, content, version) do
    File.write!(Path.join(fixtures.dir, "signed-content.bin"), content)
    signature_path = Path.join(fixtures.dir, "signature.der")

    run!(fixtures.dir, [
      "cms",
      "-sign",
      "-binary",
      "-in",
      "signed-content.bin",
      "-signer",
      processing.signer_cert,
      "-inkey",
      processing.signer_key,
      "-certfile",
      fixtures.intermediate_cert,
      "-outform",
      "DER",
      "-out",
      signature_path,
      "-md",
      "sha256",
      "-nosmimecap"
    ])

    signature = File.read!(signature_path)

    if version == "RSA_v1" do
      set_rsa_sha256_algorithm(signature)
    else
      signature
    end
  end

  defp set_rsa_sha256_algorithm(signature) do
    rsa_sha256_oid = {1, 2, 840, 113_549, 1, 1, 11}

    {:ContentInfo, content_type, signed_data} = :public_key.der_decode(:ContentInfo, signature)
    params = {:asn1_OPENTYPE, <<5, 0>>}

    signers =
      case elem(signed_data, 6) do
        {:siSet, [signer]} ->
          algorithm = {:DigestEncryptionAlgorithmIdentifier, rsa_sha256_oid, params}
          {:siSet, [put_elem(signer, 5, algorithm)]}

        [signer] ->
          algorithm = {:SignatureAlgorithmIdentifier, rsa_sha256_oid, params}
          [put_elem(signer, 5, algorithm)]
      end

    :public_key.der_encode(
      :ContentInfo,
      {:ContentInfo, content_type, put_elem(signed_data, 6, signers)}
    )
  end

  defp public_key_hash(cert_path) do
    cert = cert_path |> File.read!() |> :public_key.pem_decode() |> hd() |> elem(1)
    decoded = :public_key.der_decode(:Certificate, cert)
    {:SubjectPublicKeyInfo, _, _} = spki = CMS.certificate_public_key(decoded)

    :public_key.der_encode(:SubjectPublicKeyInfo, spki)
    |> then(&:crypto.hash(:sha256, &1))
    |> Base.encode64()
  end

  defp public_point(cert_path) do
    cert = cert_path |> File.read!() |> :public_key.pem_decode() |> hd() |> elem(1)

    {:Certificate, {:TBSCertificate, _, _, _, _, _, _, {:SubjectPublicKeyInfo, _, point}, _, _, _},
     _, _} =
      :public_key.der_decode(:Certificate, cert)

    point
  end

  defp private_key(key_path) do
    key_path |> File.read!() |> :public_key.pem_decode() |> hd() |> :public_key.pem_entry_decode()
  end

  defp derive_ec_key(shared, merchant_hash) do
    :crypto.hash(
      :sha256,
      <<1::32>> <> shared <> <<13>> <> "id-aes256-GCM" <> "Apple" <> merchant_hash
    )
  end

  defp cipher_for(:ec), do: :aes_256_gcm
  defp cipher_for(:rsa), do: :aes_128_gcm

  defp write!(dir, name, content), do: File.write!(Path.join(dir, name), content)

  defp run!(dir, args) do
    case System.cmd("openssl", args, cd: dir, stderr_to_stdout: true) do
      {_output, 0} -> :ok
      {output, status} -> raise "openssl failed (#{status}): #{output}"
    end
  end

  defp random_hex(size), do: :crypto.strong_rand_bytes(size) |> Base.encode16(case: :lower)
end
