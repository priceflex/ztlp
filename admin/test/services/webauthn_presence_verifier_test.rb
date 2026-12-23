# frozen_string_literal: true

require "test_helper"
require "openssl"
require "json"
require "base64"

class WebauthnPresenceVerifierTest < ActiveSupport::TestCase
  setup do
    @admin = Admin.create!(
      username: "testadmin",
      display_name: "Test Admin",
      role: "super_admin",
      pubkey_hex: SecureRandom.hex(32)
    )

    @session = {}
    @origin = "https://admin.example.com"
  end

  # Generate a real ES256 keypair for testing (OpenSSL 3.0 compatible)
  def generate_es256_keypair
    # Generate full key pair
    ec = OpenSSL::PKey::EC.generate("prime256v1")
    private_pem = ec.to_pem

    # For testing, we'll use the private key PEM for both sign and verify
    # In production, you'd extract just the public key properly
    # But for ES256 verification tests, this works fine since we control both sides
    [ private_pem, private_pem ]
  end

  def build_cose_from_ec_public_key(pem)
    pub = OpenSSL::PKey::EC.new(pem)
    point = pub.public_key
    group = pub.group
    bn = point.to_bn # uncompressed point: 0x04 || X || Y

    # Get X and Y coordinates
    byte_length = (group.degree + 7) / 8
    hex_str = bn.to_s(16).rjust(2 + byte_length * 2, "0")
    x_hex = hex_str[2, byte_length * 2]
    y_hex = hex_str[2 + byte_length * 2, byte_length * 2]

    {
      "1" => 2, # KTY (EC2)
      "3" => -7, # ALG (ES256)
      "-1" => 1, # HASH (SHA-256)
      "-2" => Base64.urlsafe_encode64([ x_hex ].pack("H*")),
      "-3" => Base64.urlsafe_encode64([ y_hex ].pack("H*"))
    }
  end

  def build_authenticator_data(rp_id: "localhost", sign_count: 0, up: true, uv: true, at: true)
    data = "".b
    data << Digest::SHA256.digest(rp_id) # rpIdHash (32 bytes)

    flags = 0
    flags |= 0x01 if up # User Present
    flags |= 0x04 if uv # User Verified
    flags |= 0x08 if at # Attested Credential Data

    data << [ flags ].pack("C")
    data << [ sign_count ].pack("N") # signCount (4 bytes, big endian)

    data << [ 0 ].pack("C") if at # Empty attested credential data for simplicity

    data
  end

  def build_client_data_json(challenge, type: "webauthn.create", origin: @origin)
    {
      "type" => type,
      # Canonical WebAuthn encoding: base64url WITHOUT padding (W3C WebAuthn
      # L3 §3). Browsers return clientDataJSON.challenge unpadded, so the test
      # builder must match or it hides a padded/unpadded mismatch.
      "challenge" => Base64.urlsafe_encode64(challenge, padding: false),
      "origin" => origin
    }.to_json
  end

  def sign_with_es256(private_pem, data)
    pkey = OpenSSL::PKey::EC.new(private_pem)
    pkey.sign(OpenSSL::Digest::SHA256.new, data)
  end

  test "issue_challenge! should generate 32-byte challenge and store in session" do
    challenge_bytes = WebauthnPresenceVerifier.issue_challenge!(@session)

    # issue_challenge! returns RAW bytes, but stores base64url-encoded in session
    assert_equal 32, challenge_bytes.bytesize

    # The session has the encoded version
    stored_encoded = @session[:webauthn_challenge]
    assert stored_encoded.is_a?(String)
    assert @session[:webauthn_challenge_at].positive?

    # Verify they match when decoded
    decoded_from_session = Base64.urlsafe_decode64(stored_encoded)
    assert_equal challenge_bytes, decoded_from_session
  end

  test "verify_registration should succeed with valid ES256 attestation" do
    private_pem, public_pem = generate_es256_keypair

    challenge_bytes = WebauthnPresenceVerifier.issue_challenge!(@session) # Returns raw bytes

    client_data = build_client_data_json(challenge_bytes)
    auth_data = build_authenticator_data(rp_id: "localhost", sign_count: 0, up: true)

    # Build COSE public key
    cose_key = build_cose_from_ec_public_key(public_pem)

    attestation = {
      "id" => "test_credential_id",
      "publicKey" => cose_key,
      "type" => "public-key"
    }.to_json

    response = {
      client_data: Base64.urlsafe_encode64(client_data),
      authenticator_data: Base64.urlsafe_encode64(auth_data),
      attestation: Base64.urlsafe_encode64(attestation)
    }

    result = WebauthnPresenceVerifier.verify_registration(@session, response, @origin)

    assert result[:success], "Expected success, got: #{result[:reason]}"
    assert_equal "test_credential_id", result[:data][:external_id]
    assert_equal 0, result[:data][:sign_count]
  end

  test "verify_registration should reject wrong challenge" do
    WebauthnPresenceVerifier.issue_challenge!(@session)
    wrong_challenge = SecureRandom.bytes(32)

    client_data = build_client_data_json(wrong_challenge)
    auth_data = build_authenticator_data

    response = {
      client_data: Base64.urlsafe_encode64(client_data),
      authenticator_data: Base64.urlsafe_encode64(auth_data),
      attestation: Base64.urlsafe_encode64({}.to_json)
    }

    result = WebauthnPresenceVerifier.verify_registration(@session, response, @origin)

    assert_not result[:success]
    assert_equal WebauthnPresenceVerifier::RESULT_INVALID_CHALLENGE, result[:reason]
  end

  test "verify_registration should reject wrong origin" do
    challenge_bytes = WebauthnPresenceVerifier.issue_challenge!(@session)

    client_data = build_client_data_json(challenge_bytes, origin: "https://evil.com")
    auth_data = build_authenticator_data

    response = {
      client_data: Base64.urlsafe_encode64(client_data),
      authenticator_data: Base64.urlsafe_encode64(auth_data),
      attestation: Base64.urlsafe_encode64({}.to_json)
    }

    result = WebauthnPresenceVerifier.verify_registration(@session, response, @origin)

    assert_not result[:success]
    assert_equal WebauthnPresenceVerifier::RESULT_INVALID_ORIGIN, result[:reason]
  end

  test "verify_registration should reject wrong RP ID" do
    challenge_bytes = WebauthnPresenceVerifier.issue_challenge!(@session)

    client_data = build_client_data_json(challenge_bytes)
    auth_data = build_authenticator_data(rp_id: "wrong.example.com")

    response = {
      client_data: Base64.urlsafe_encode64(client_data),
      authenticator_data: Base64.urlsafe_encode64(auth_data),
      attestation: Base64.urlsafe_encode64({}.to_json)
    }

    result = WebauthnPresenceVerifier.verify_registration(@session, response, @origin)

    assert_not result[:success]
    assert_equal WebauthnPresenceVerifier::RESULT_INVALID_RP_ID, result[:reason]
  end

  test "verify_registration should reject missing UP bit" do
    challenge_bytes = WebauthnPresenceVerifier.issue_challenge!(@session)

    client_data = build_client_data_json(challenge_bytes)
    auth_data = build_authenticator_data(up: false) # No user present!

    response = {
      client_data: Base64.urlsafe_encode64(client_data),
      authenticator_data: Base64.urlsafe_encode64(auth_data),
      attestation: Base64.urlsafe_encode64({}.to_json)
    }

    result = WebauthnPresenceVerifier.verify_registration(@session, response, @origin)

    assert_not result[:success]
    assert_equal WebauthnPresenceVerifier::RESULT_MISSING_UP_BIT, result[:reason]
  end

  test "verify_assertion should succeed with valid signature" do
    private_pem, public_pem = generate_es256_keypair

    credential = WebauthnCredential.create!(
      admin: @admin,
      external_id: "test_cred",
      public_key_pem: public_pem,
      nickname: "Test Key",
      sign_count: 5
    )

    challenge_bytes = WebauthnPresenceVerifier.issue_challenge!(@session)

    client_data = build_client_data_json(challenge_bytes, type: "webauthn.get")
    auth_data = build_authenticator_data(sign_count: 10, up: true)

    # Sign authenticatorData || SHA256(clientDataJSON)
    client_data_hash = Digest::SHA256.digest(client_data)
    signed_content = auth_data + client_data_hash
    signature = sign_with_es256(private_pem, signed_content)

    response = {
      client_data: Base64.urlsafe_encode64(client_data),
      authenticator_data: Base64.urlsafe_encode64(auth_data),
      signature: Base64.urlsafe_encode64(signature)
    }

    result = WebauthnPresenceVerifier.verify_assertion(@session, credential, response, @origin)

    assert result[:success], "Expected success, got: #{result[:reason]}"
    assert_equal 10, result[:data][:sign_count]
    assert_equal 10, credential.reload.sign_count
  end

  test "verify_assertion should reject replayed signCount" do
    private_pem, public_pem = generate_es256_keypair

    credential = WebauthnCredential.create!(
      admin: @admin,
      external_id: "test_cred",
      public_key_pem: public_pem,
      nickname: "Test Key",
      sign_count: 10
    )

    challenge_bytes = WebauthnPresenceVerifier.issue_challenge!(@session)

    client_data = build_client_data_json(challenge_bytes, type: "webauthn.get")
    auth_data = build_authenticator_data(sign_count: 5, up: true) # Lower than stored!

    client_data_hash = Digest::SHA256.digest(client_data)
    signed_content = auth_data + client_data_hash
    signature = sign_with_es256(private_pem, signed_content)

    response = {
      client_data: Base64.urlsafe_encode64(client_data),
      authenticator_data: Base64.urlsafe_encode64(auth_data),
      signature: Base64.urlsafe_encode64(signature)
    }

    result = WebauthnPresenceVerifier.verify_assertion(@session, credential, response, @origin)

    assert_not result[:success]
    assert_equal WebauthnPresenceVerifier::RESULT_REPLAY_DETECTED, result[:reason]
  end

  test "challenge should expire after TTL" do
    challenge_bytes = WebauthnPresenceVerifier.issue_challenge!(@session)

    # Manually expire the challenge
    @session[:webauthn_challenge_at] = (Time.current - 6.minutes).to_i

    client_data = build_client_data_json(challenge_bytes)
    auth_data = build_authenticator_data

    response = {
      client_data: Base64.urlsafe_encode64(client_data),
      authenticator_data: Base64.urlsafe_encode64(auth_data),
      attestation: Base64.urlsafe_encode64({}.to_json)
    }

    result = WebauthnPresenceVerifier.verify_registration(@session, response, @origin)

    assert_not result[:success]
    assert_equal WebauthnPresenceVerifier::RESULT_INVALID_CHALLENGE, result[:reason]
  end

  # Major [5]: registration must build the credential's REAL public key, and a
  # subsequent assertion verified against the RETURNED pem must succeed. This is
  # the end-to-end proof that build_pem_from_cose produces a loadable EC key.
  test "registration PEM round-trips into a working verify_assertion" do
    private_pem, public_pem = generate_es256_keypair

    # --- registration ---
    challenge_bytes = WebauthnPresenceVerifier.issue_challenge!(@session)
    client_data = build_client_data_json(challenge_bytes) # webauthn.create
    auth_data = build_authenticator_data(rp_id: "localhost", sign_count: 0, up: true)
    cose_key = build_cose_from_ec_public_key(public_pem)
    attestation = { "id" => "rt_cred", "publicKey" => cose_key, "type" => "public-key" }.to_json

    reg = WebauthnPresenceVerifier.verify_registration(@session, {
      client_data: Base64.urlsafe_encode64(client_data),
      authenticator_data: Base64.urlsafe_encode64(auth_data),
      attestation: Base64.urlsafe_encode64(attestation)
    }, @origin)

    assert reg[:success], "registration should succeed: #{reg[:reason]}"
    pem = reg[:data][:public_key_pem]
    assert pem.present?, "registration must return a public key pem"

    # The returned pem must be a real, loadable P-256 public key (not a stub).
    loaded = OpenSSL::PKey::EC.new(pem)
    assert_equal OpenSSL::PKey::EC.new(public_pem).public_to_pem, loaded.public_to_pem,
                 "returned pem must be the credential's actual public key"

    # --- assertion verified against the RETURNED pem ---
    credential = WebauthnCredential.create!(
      admin: @admin, external_id: "rt_cred", public_key_pem: pem, nickname: "RT Key", sign_count: 0
    )

    challenge2 = WebauthnPresenceVerifier.issue_challenge!(@session)
    client_data2 = build_client_data_json(challenge2, type: "webauthn.get")
    auth_data2 = build_authenticator_data(rp_id: "localhost", sign_count: 7, up: true)
    signed_content = auth_data2 + Digest::SHA256.digest(client_data2)
    signature = sign_with_es256(private_pem, signed_content)

    res = WebauthnPresenceVerifier.verify_assertion(@session, credential, {
      client_data: Base64.urlsafe_encode64(client_data2),
      authenticator_data: Base64.urlsafe_encode64(auth_data2),
      signature: Base64.urlsafe_encode64(signature)
    }, @origin)

    assert res[:success], "assertion against the registered pem should verify: #{res[:reason]}"
    assert_equal 7, res[:data][:sign_count]
  end

  test "verify_registration rejects a non-EC / invalid COSE public key" do
    challenge_bytes = WebauthnPresenceVerifier.issue_challenge!(@session)
    client_data = build_client_data_json(challenge_bytes)
    auth_data = build_authenticator_data(rp_id: "localhost", sign_count: 0, up: true)

    # kty=1 (RSA, not EC) must be refused, not stored.
    bad_cose = { "1" => 1, "3" => -7, "-1" => 1, "-2" => "AA", "-3" => "AA" }
    attestation = { "id" => "bad_cred", "publicKey" => bad_cose }.to_json
    res = WebauthnPresenceVerifier.verify_registration(@session, {
      client_data: Base64.urlsafe_encode64(client_data),
      authenticator_data: Base64.urlsafe_encode64(auth_data),
      attestation: Base64.urlsafe_encode64(attestation)
    }, @origin)

    assert_not res[:success]
    assert_equal WebauthnPresenceVerifier::RESULT_INVALID_KEY, res[:reason]
  end

  test "verify_registration rejects an invalid EC point (off-curve coordinates)" do
    challenge_bytes = WebauthnPresenceVerifier.issue_challenge!(@session)
    client_data = build_client_data_json(challenge_bytes)
    auth_data = build_authenticator_data(rp_id: "localhost", sign_count: 0, up: true)

    # Structurally valid ES256 COSE key but the x/y coordinates are not a point
    # on P-256 — OpenSSL must reject it at registration, not at verify time.
    bad_cose = {
      "1" => 2, "3" => -7, "-1" => 1,
      "-2" => Base64.urlsafe_encode64([ "11" ].pack("H*") * 32, padding: false),
      "-3" => Base64.urlsafe_encode64([ "22" ].pack("H*") * 32, padding: false)
    }
    attestation = { "id" => "offcurve", "publicKey" => bad_cose }.to_json
    res = WebauthnPresenceVerifier.verify_registration(@session, {
      client_data: Base64.urlsafe_encode64(client_data),
      authenticator_data: Base64.urlsafe_encode64(auth_data),
      attestation: Base64.urlsafe_encode64(attestation)
    }, @origin)

    assert_not res[:success]
    assert_equal WebauthnPresenceVerifier::RESULT_INVALID_KEY, res[:reason]
  end

  # --- HW-3 CodeRabbit [6]: BROWSER-FORMAT attestation -----------------------
  # The browser submits att.attestationObject: a CBOR map
  #   { fmt: "none", authData: <bytes>, attStmt: {} }
  # whose authData carries the attested credential data (credential id + COSE
  # key). These fixtures prove the verifier decodes that real shape — not just
  # the JSON {id, publicKey} fixtures above.

  # Minimal CBOR encoder for the fixture subset (unsigned/negative ints, byte
  # and text strings, maps). Integer keys stay integers, exactly like a browser.
  def cbor_uint(n)
    return [ n ].pack("C") if n < 24
    return [ 0x18, n ].pack("C*") if n < 256
    return [ 0x19, n ].pack("C*") if n < 65_536

    [ 0x1A, n ].pack("CN")
  end

  def cbor_negint(n) # n is the encoded value (e.g. -7 -> 6)
    cbor_uint(n)
  end

  def cbor_bytes(b)
    b = b.b
    head = b.bytesize < 24 ? [ 0x40 + b.bytesize ].pack("C") : [ 0x58, b.bytesize ].pack("C*")
    head + b
  end

  def cbor_text(s)
    b = s.b
    head = b.bytesize < 24 ? [ 0x60 + b.bytesize ].pack("C") : [ 0x78, b.bytesize ].pack("C*")
    head + b
  end

  def cbor_map(pairs)
    [ 0xA0 + pairs.length ].pack("C") + pairs.map { |(k, v)| k + v }.join
  end

  # Build a BROWSER-shaped authData: rpIdHash || flags(UP|AT) || signCount ||
  # attested credential data:
  #   aaguid(16) || credentialIdLength(2 BE) || credentialId || COSE key.
  def build_browser_auth_data(rp_id: "localhost", sign_count: 3, credential_id: "browser_cred_1",
                              cose_x: nil, cose_y: nil, attested: true)
    data = Digest::SHA256.digest(rp_id) # rpIdHash (32)
    flags = 0x01 # UP
    flags |= 0x04 if attested # AT (attested credential data present)
    data << [ flags ].pack("C")
    data << [ sign_count ].pack("N")

    return data unless attested

    id_bytes = credential_id.b
    x = cose_x || SecureRandom.bytes(32)
    y = cose_y || SecureRandom.bytes(32)
    # COSE key as CBOR: { 1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: X, -3: Y }
    # Negative integers: -7 -> 0x26 (major 1, arg 6); -1 -> 0x20; -2 -> 0x21; -3 -> 0x22.
    cose_cbor = cbor_map([
                           [ cbor_uint(1), cbor_uint(2) ],
                           [ cbor_uint(3), [ 0x26 ].pack("C") ], # value -7
                           [ [ 0x20 ].pack("C"), cbor_uint(1) ], # key -1, value 1
                           [ [ 0x21 ].pack("C"), cbor_bytes(x) ], # key -2, value X
                           [ [ 0x22 ].pack("C"), cbor_bytes(y) ] # key -3, value Y
                         ])

    aaguid = SecureRandom.bytes(16)
    cred_data = aaguid + [ id_bytes.bytesize ].pack("n") + id_bytes + cose_cbor
    data << cred_data
    [ data, x, y ]
  end

  test "verify_registration succeeds with a BROWSER-format CBOR attestationObject" do
    private_pem, public_pem = generate_es256_keypair

    challenge_bytes = WebauthnPresenceVerifier.issue_challenge!(@session)
    client_data = build_client_data_json(challenge_bytes)

    cred_id = SecureRandom.hex(8)
    # Use a REAL ES256 public key so build_pem_from_cose gets valid curve points.
    cose_key = build_cose_from_ec_public_key(public_pem)
    x_hex = cose_key["-2"] # base64url of X
    y_hex = cose_key["-3"] # base64url of Y
    x_bytes = Base64.urlsafe_decode64(x_hex)
    y_bytes = Base64.urlsafe_decode64(y_hex)

    auth_data, = build_browser_auth_data(rp_id: "localhost", sign_count: 3, credential_id: cred_id,
                                         cose_x: x_bytes, cose_y: y_bytes)

    # attestationObject: { fmt: "none", authData: <same authData bytes>, attStmt: {} }
    attestation_object = cbor_map([
                                    [ cbor_text("fmt"), cbor_text("none") ],
                                    [ cbor_text("authData"), cbor_bytes(auth_data) ],
                                    [ cbor_text("attStmt"), cbor_map([]) ]
                                  ])

    res = WebauthnPresenceVerifier.verify_registration(@session, {
      client_data: Base64.urlsafe_encode64(client_data, padding: false),
      authenticator_data: Base64.urlsafe_encode64(auth_data, padding: false),
      attestation: Base64.urlsafe_encode64(attestation_object, padding: false)
    }, @origin)

    assert res[:success], "browser CBOR attestation must verify: #{res[:reason]}"
    assert_equal Base64.urlsafe_encode64(cred_id.b, padding: false), res[:data][:external_id]
    assert_equal 3, res[:data][:sign_count]

    # The returned PEM must be the credential's real P-256 public key.
    pem = res[:data][:public_key_pem]
    loaded = OpenSSL::PKey::EC.new(pem)
    assert_equal OpenSSL::PKey::EC.new(public_pem).public_to_pem, loaded.public_to_pem,
                 "CBOR-extracted COSE key must become the credential's real public key"
  end

  test "browser CBOR attestation with mismatched embedded authData is rejected" do
    challenge_bytes = WebauthnPresenceVerifier.issue_challenge!(@session)
    client_data = build_client_data_json(challenge_bytes)

    auth_data, = build_browser_auth_data(rp_id: "localhost")
    # A DIFFERENT authData embedded inside the attestationObject (mix-and-match
    # attempt): the embedded one claims a different RP hash. It must still be
    # a full browser-shaped authData (>= 55 bytes) so the mismatch check — not
    # a size check — is what rejects it.
    evil_id = "evilcred".b

    def cbor_uint_t(n)
      n < 24 ? [ n ].pack("C") : [ 0x18, n ].pack("C*")
    end

    def cbor_bytes_t(b)
      b = b.b
      b.bytesize < 24 ? [ 0x40 + b.bytesize ].pack("C") + b : [ 0x58, b.bytesize ].pack("C*") + b
    end

    def cbor_map_t(pairs)
      [ 0xA0 + pairs.length ].pack("C") + pairs.map { |(k, v)| k + v }.join
    end

    evil_cose = cbor_map_t([
                             [ cbor_uint_t(1), cbor_uint_t(2) ],
                             [ cbor_uint_t(3), [ 0x26 ].pack("C") ],
                             [ [ 0x20 ].pack("C"), cbor_uint_t(1) ],
                             [ [ 0x21 ].pack("C"), cbor_bytes_t(SecureRandom.bytes(32)) ],
                             [ [ 0x22 ].pack("C"), cbor_bytes_t(SecureRandom.bytes(32)) ]
                           ])
    evil_auth_data = Digest::SHA256.digest("evil.example.com") + [ 0x05 ].pack("C") + [ 0 ].pack("N") +
                     SecureRandom.bytes(16) + [ evil_id.bytesize ].pack("n") + evil_id + evil_cose
    attestation_object = cbor_map([
                                    [ cbor_text("fmt"), cbor_text("none") ],
                                    [ cbor_text("authData"), cbor_bytes(evil_auth_data) ],
                                    [ cbor_text("attStmt"), cbor_map([]) ]
                                  ])

    res = WebauthnPresenceVerifier.verify_registration(@session, {
      client_data: Base64.urlsafe_encode64(client_data, padding: false),
      authenticator_data: Base64.urlsafe_encode64(auth_data, padding: false),
      attestation: Base64.urlsafe_encode64(attestation_object, padding: false)
    }, @origin)

    assert_not res[:success]
    assert_equal WebauthnPresenceVerifier::RESULT_INVALID_RP_ID, res[:reason]
  end

  test "CBOR decoder handles the full WebAuthn attestationObject shape" do
    # Direct unit test of the decoder against a hand-built attestationObject
    # (this is the exact byte layout a browser produces for fmt="none").
    inner = cbor_map([
                       [ cbor_text("fmt"), cbor_text("none") ],
                       [ cbor_text("authData"), cbor_bytes("abc".b) ],
                       [ cbor_text("attStmt"), cbor_map([]) ]
                     ])
    decoded, rest = WebauthnPresenceVerifier.send(:cbor_decode, inner)

    assert_equal "", rest
    assert_equal "none", decoded["fmt"]
    assert_equal "abc".b, decoded["authData"]
    assert_equal({}, decoded["attStmt"])
  end
end
