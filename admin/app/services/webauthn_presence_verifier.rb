# frozen_string_literal: true

require "openssl"
require "json"
require "base64"

# HW-3: WebAuthn presence verifier — handles challenge generation, registration,
# and assertion verification using ES256 (ECDSA P-256) signatures
class WebauthnPresenceVerifier
  CHALLENGE_TTL = 5.minutes
  RESULT_SUCCESS = :success
  RESULT_INVALID_CHALLENGE = :invalid_challenge
  RESULT_INVALID_ORIGIN = :invalid_origin
  RESULT_INVALID_RP_ID = :invalid_rp_id
  RESULT_MISSING_UP_BIT = :missing_up_bit
  RESULT_REPLAY_DETECTED = :replay_detected
  RESULT_INVALID_SIGNATURE = :invalid_signature
  RESULT_INVALID_KEY = :invalid_key

  # WebAuthn base64url encoding omits trailing padding (W3C WebAuthn L3 §3);
  # browsers return clientDataJSON.challenge unpadded, so the stored value must be too.
  def self.encode_b64url(bytes)
    Base64.urlsafe_encode64(bytes, padding: false)
  end

  def self.decode_b64url(value)
    Base64.urlsafe_decode64(value.to_s.tr("=", ""))
  end

  # Constant-time challenge comparison that tolerates the padded/unpadded
  # encoding difference: compare the DECODED 32 bytes, so a legitimate
  # assertion is never failed just because one side carried "=" padding.
  def self.challenge_matches?(stored, received)
    return false if stored.blank? || received.blank?

    ActiveSupport::SecurityUtils.secure_compare(stored, received) ||
      begin
        ActiveSupport::SecurityUtils.secure_compare(decode_b64url(stored), decode_b64url(received))
      rescue ArgumentError
        false
      end
  end

  def self.issue_challenge!(session)
    challenge = SecureRandom.bytes(32)
    session[:webauthn_challenge] = encode_b64url(challenge)
    session[:webauthn_challenge_at] = Time.current.to_i
    challenge
  end

  def self.verify_registration(session, response_data, expected_origin)
    stored_challenge = session[:webauthn_challenge]
    stored_at = session[:webauthn_challenge_at]

    return { success: false, reason: RESULT_INVALID_CHALLENGE } if stored_challenge.blank?

    # Check TTL (5 minutes)
    age = Time.current.to_i - stored_at.to_i
    return { success: false, reason: RESULT_INVALID_CHALLENGE } if age > CHALLENGE_TTL.to_i

    # Decode response
    client_data_b64 = response_data[:client_data]
    auth_data_b64 = response_data[:authenticator_data]
    attestation_b64 = response_data[:attestation]

    return { success: false, reason: RESULT_INVALID_CHALLENGE } if client_data_b64.blank?

    client_data_json = JSON.parse(decode_b64url(client_data_b64))

    # Verify challenge match (constant-time comparison; tolerant of padded
    # legacy session values, browsers always send unpadded base64url)
    received_challenge = client_data_json["challenge"]
    unless challenge_matches?(stored_challenge, received_challenge)
      return { success: false, reason: RESULT_INVALID_CHALLENGE }
    end

    # Verify type is webauthn.create
    return { success: false, reason: RESULT_INVALID_ORIGIN } unless client_data_json["type"] == "webauthn.create"

    # Verify origin matches exactly
    return { success: false, reason: RESULT_INVALID_ORIGIN } unless client_data_json["origin"] == expected_origin

    # Separate authenticator_data is optional when the browser sends a CBOR
    # attestationObject whose embedded authData carries rpIdHash/flags/signCount.
    # When provided, validate rpIdHash and UP bit immediately so error reasons
    # stay exact even if attestation is absent/invalid.
    explicit_auth_data = auth_data_b64.present? ? decode_b64url(auth_data_b64) : nil
    if explicit_auth_data
      return { success: false, reason: RESULT_INVALID_RP_ID } if explicit_auth_data.bytesize < 37
      return { success: false, reason: RESULT_INVALID_RP_ID } unless explicit_auth_data.byteslice(0, 32) == WebauthnCredential.rp_id_hash
      return { success: false, reason: RESULT_MISSING_UP_BIT } unless (explicit_auth_data.byteslice(32, 1).unpack1("C") & 0x01).positive?
    end

    # Extract the credential id and COSE public key from the attestation.
    # HW-3 CodeRabbit [6]: the browser sends att.attestationObject — a CBOR map
    # { fmt, authData, attStmt } (authData itself carries rpIdHash, flags,
    # signCount AND the credential id + COSE key in the attested credential
    # data). Test fixtures may still send the JSON {id, publicKey} form, so
    # decode both shapes.
    att_result = parse_attestation(attestation_b64, explicit_auth_data)
    return { success: false, reason: att_result[:reason] } unless att_result[:success]

    auth_data = explicit_auth_data || att_result[:embedded_auth_data]
    if explicit_auth_data.nil?
      return { success: false, reason: RESULT_INVALID_CHALLENGE } if auth_data.nil?
      return { success: false, reason: RESULT_INVALID_RP_ID } if auth_data.bytesize < 37
      return { success: false, reason: RESULT_INVALID_RP_ID } unless auth_data.byteslice(0, 32) == WebauthnCredential.rp_id_hash
      return { success: false, reason: RESULT_MISSING_UP_BIT } unless (auth_data.byteslice(32, 1).unpack1("C") & 0x01).positive?
    end

    credential_id = att_result[:data][:credential_id]
    public_key_cose = att_result[:data][:public_key_cose]
    return { success: false, reason: RESULT_INVALID_SIGNATURE } if public_key_cose.blank? || credential_id.blank?

    # Build and validate the credential's real public key (reject invalid,
    # non-EC or non-ES256 COSE keys instead of storing unvalidated input)
    begin
      public_key_pem = build_pem_from_cose(public_key_cose)
    rescue ArgumentError, OpenSSL::PKey::PKeyError, OpenSSL::PKey::ECError
      return { success: false, reason: RESULT_INVALID_KEY }
    end
    return { success: false, reason: RESULT_INVALID_KEY } if public_key_pem.blank?

    { success: true, data: {
      external_id: credential_id,
      public_key_pem: public_key_pem,
      sign_count: auth_data.byteslice(33, 4).unpack1("N")
    } }
  end

  def self.verify_assertion(session, credential, response_data, expected_origin)
    stored_challenge = session[:webauthn_challenge]
    stored_at = session[:webauthn_challenge_at]

    return { success: false, reason: RESULT_INVALID_CHALLENGE } if stored_challenge.blank?

    age = Time.current.to_i - stored_at.to_i
    return { success: false, reason: RESULT_INVALID_CHALLENGE } if age > CHALLENGE_TTL.to_i

    client_data_b64 = response_data[:client_data]
    auth_data_b64 = response_data[:authenticator_data]
    signature_b64 = response_data[:signature]

    return { success: false, reason: RESULT_INVALID_CHALLENGE } if client_data_b64.blank? || auth_data_b64.blank? || signature_b64.blank?

    client_data_json = JSON.parse(decode_b64url(client_data_b64))

    received_challenge = client_data_json["challenge"]
    unless challenge_matches?(stored_challenge, received_challenge)
      return { success: false, reason: RESULT_INVALID_CHALLENGE }
    end

    return { success: false, reason: RESULT_INVALID_ORIGIN } unless client_data_json["type"] == "webauthn.get"
    return { success: false, reason: RESULT_INVALID_ORIGIN } unless client_data_json["origin"] == expected_origin

    auth_data = decode_b64url(auth_data_b64)
    return { success: false, reason: RESULT_INVALID_RP_ID } if auth_data.bytesize < 37

    rp_id_hash = auth_data.byteslice(0, 32)
    expected_hash = WebauthnCredential.rp_id_hash
    return { success: false, reason: RESULT_INVALID_RP_ID } unless rp_id_hash == expected_hash

    flags = auth_data.byteslice(32, 1).unpack1("C")
    return { success: false, reason: RESULT_MISSING_UP_BIT } unless (flags & 0x01).positive?

    # Verify signature over authenticatorData || SHA256(clientDataJSON)
    # IMPORTANT: We hash the raw client_data bytes (before base64 encoding)
    client_data_raw = decode_b64url(client_data_b64)
    client_data_hash = Digest::SHA256.digest(client_data_raw)
    signed_content = auth_data + client_data_hash

    begin
      pkey = OpenSSL::PKey::EC.new(credential.public_key_pem)
      signature = decode_b64url(signature_b64)

      # ES256 uses ECDSA with SHA-256
      verified = pkey.verify("SHA256", signature, signed_content)
      return { success: false, reason: RESULT_INVALID_SIGNATURE } unless verified
    rescue OpenSSL::PKey::ECError => e
      Rails.logger.error("WebAuthn signature verification error: #{e.message}")
      return { success: false, reason: RESULT_INVALID_SIGNATURE }
    end

    # Check signCount monotonicity (cloned authenticator protection)
    new_sign_count = auth_data.byteslice(33, 4).unpack1("N")
    stored_sign_count = credential.sign_count

    # If stored count is non-zero, new count must be strictly greater
    if stored_sign_count.positive? && new_sign_count <= stored_sign_count
      return { success: false, reason: RESULT_REPLAY_DETECTED }
    end

    # Success — delete single-use challenge and update credential
    session.delete(:webauthn_challenge)
    session.delete(:webauthn_challenge_at)

    credential.update!(sign_count: new_sign_count, last_used_at: Time.current)

    { success: true, data: { sign_count: new_sign_count } }
  end

  private

  # --- Attestation parsing (HW-3 CodeRabbit [6]) -------------------------
  # The browser submits attestationObject: a CBOR map
  #   { fmt: <text>, authData: <bytes>, attStmt: <map> }
  # where the embedded authData carries the attested credential data:
  #   rpIdHash(32) || flags(1) || signCount(4) || [credentialIdLen(2 BE) ||
  #   credentialId || COSE public key (CBOR map)]
  # Test fixtures historically posted the JSON {id, publicKey} shape; both are
  # accepted. Returns { success:, data: { credential_id:, public_key_cose: } }
  # or { success: false, reason: }.
  # CBOR major types (RFC 8949 §3.1): raw values 0-5, compared against
  # (initial_byte >> 5) in cbor_value.
  CBOR_MAJOR_UINT = 0 # 0: unsigned integer
  CBOR_MAJOR_NEGINT = 1 # 1: negative integer
  CBOR_MAJOR_BYTES = 2 # 2: byte string
  CBOR_MAJOR_TEXT = 3 # 3: text string
  CBOR_MAJOR_ARRAY = 4 # 4: array
  CBOR_MAJOR_MAP = 5 # 5: map
  # Mask for testing whether an initial byte is a map (top 3 bits == 5).
  CBOR_MAP_MASK = 0xE0
  CBOR_MAP_INITIAL = 5 << 5 # 0xA0

  def self.parse_attestation(attestation_b64, auth_data)
    return { success: false, reason: RESULT_INVALID_SIGNATURE } if attestation_b64.blank?

    raw = begin
      decode_b64url(attestation_b64)
    rescue ArgumentError
      return { success: false, reason: RESULT_INVALID_SIGNATURE }
    end

    # 1) Browser format: a CBOR attestationObject { fmt, authData, attStmt }.
    #    The credential id + COSE public key ride in the EMBEDDED authData's
    #    attested credential data (see extract_attested_credential).
    if raw.bytesize.positive? && (raw.getbyte(0) & CBOR_MAP_MASK) == CBOR_MAP_INITIAL
      obj = begin
        decoded, = cbor_decode(raw)
        decoded
      rescue ArgumentError
        nil
      end
      embedded = obj.is_a?(Hash) && obj["authData"].is_a?(String) ? obj["authData"].b : nil
      return { success: false, reason: RESULT_INVALID_SIGNATURE } if embedded.nil? || embedded.bytesize < 55
      # When the browser also posted a separate authenticatorData, verify both
      # representations agree on rpIdHash/flags/signCount (anti-mix-and-match).
      if auth_data && embedded[0, 37] != auth_data[0, 37]
        return { success: false, reason: RESULT_INVALID_RP_ID }
      end

      res = extract_attested_credential(embedded)
      res[:embedded_auth_data] = embedded if res[:success]
      return res
    end

    # 2) Legacy JSON fixture format: {id, publicKey} (base64url/hex/numbers).
    begin
      attestation_obj = JSON.parse(raw)
    rescue JSON::ParserError
      return { success: false, reason: RESULT_INVALID_SIGNATURE }
    end
    credential_id = attestation_obj["id"]
    public_key_cose = attestation_obj["publicKey"]
    return { success: false, reason: RESULT_INVALID_SIGNATURE } if public_key_cose.blank? || credential_id.blank?

    { success: true, data: { credential_id: credential_id, public_key_cose: public_key_cose } }
  end

  # Pull credential id + COSE public key out of the attested credential data
  # at the tail of authData: rpIdHash(32) || flags(1) || signCount(4) ||
  # attestedCredentialData, where attestedCredentialData =
  # aaguid(16) || credentialIdLength(2 BE) || credentialId || COSE public key.
  # Returns credential_id as unpadded base64url (the same convention the JSON
  # fixture uses for external_id) so presence_verify can look it up.
  def self.extract_attested_credential(auth_data)
    cred = auth_data.byteslice(37..)
    return { success: false, reason: RESULT_INVALID_SIGNATURE } if cred.nil? || cred.bytesize < 18

    # Skip the 16-byte AAGUID; credentialIdLength(2 BE) || credentialId ||
    # COSE key follows. credentialIdLength counts ONLY the credential id.
    id_len = cred.byteslice(16, 2).unpack1("n")
    id_bytes = cred.byteslice(18, id_len)
    return { success: false, reason: RESULT_INVALID_SIGNATURE } if id_bytes.nil? || id_bytes.bytesize != id_len || id_bytes.empty?

    cose = cred.byteslice(18 + id_len..)
    return { success: false, reason: RESULT_INVALID_SIGNATURE } if cose.nil? || cose.empty?

    public_key_cose = begin
      decoded, rest = cbor_decode(cose)
      rest.empty? ? decoded : nil
    rescue ArgumentError
      nil
    end
    return { success: false, reason: RESULT_INVALID_SIGNATURE } unless public_key_cose.is_a?(Hash)

    { success: true, data: { credential_id: Base64.urlsafe_encode64(id_bytes, padding: false),
                             public_key_cose: public_key_cose } }
  end

  # Minimal CBOR decoder (RFC 8949 subset used by WebAuthn attestation objects:
  # unsigned/negative ints, byte/text strings, arrays, maps). Returns
  # [value, rest]; raises ArgumentError on malformed input. Integer map keys
  # (COSE parameter keys like 1/-7) are normalised to strings so the existing
  # build_pem_from_cose lookup keeps working.
  def self.cbor_decode(bytes)
    value, i = cbor_value(bytes, 0)
    [ value, bytes.byteslice(i..) || "" ]
  end

  def self.cbor_value(bytes, i)
    raise ArgumentError, "cbor: truncated head" if i >= bytes.bytesize

    ib = bytes.getbyte(i)
    i += 1
    major = ib >> 5 # top 3 bits: the CBOR major type (0..7)
    info = ib & 0x1F # low 5 bits: additional information

    arg = if info < 24
            info
    elsif info == 24
            raise ArgumentError, "cbor: truncated 1-byte arg" if i >= bytes.bytesize
            arg = bytes.getbyte(i)
            i += 1
            arg
    elsif info == 25
            raise ArgumentError, "cbor: truncated 2-byte arg" if i + 1 >= bytes.bytesize
            arg = bytes.byteslice(i, 2).unpack1("n")
            i += 2
            arg
    elsif info == 26
            raise ArgumentError, "cbor: truncated 4-byte arg" if i + 3 >= bytes.bytesize
            arg = bytes.byteslice(i, 4).unpack1("N")
            i += 4
            arg
    elsif info == 27
            raise ArgumentError, "cbor: truncated 8-byte arg" if i + 7 >= bytes.bytesize
            arg = bytes.byteslice(i, 8).unpack1("Q>")
            i += 8
            arg
    else
            raise ArgumentError, "cbor: unsupported additional info #{info}"
    end

    case major
    when CBOR_MAJOR_UINT
      [ arg, i ]
    when CBOR_MAJOR_NEGINT
      [ -1 - arg, i ]
    when CBOR_MAJOR_BYTES
      raise ArgumentError, "cbor: truncated byte string" if i + arg > bytes.bytesize
      [ bytes.byteslice(i, arg), i + arg ]
    when CBOR_MAJOR_TEXT
      raise ArgumentError, "cbor: truncated text string" if i + arg > bytes.bytesize
      [ bytes.byteslice(i, arg), i + arg ]
    when CBOR_MAJOR_ARRAY
      out = []
      arg.times do
        v, i = cbor_value(bytes, i)
        out << v
      end
      [ out, i ]
    when CBOR_MAJOR_MAP
      out = {}
      arg.times do
        k, i = cbor_value(bytes, i)
        v, i = cbor_value(bytes, i)
        out[k.is_a?(Integer) ? k.to_s : k] = v
      end
      [ out, i ]
    else
      raise ArgumentError, "cbor: unsupported major type #{major}"
    end
  end

  # COSE key (EC2/ES256) from a WebAuthn attestation: kty=2, alg=-7, crv=1,
  # x/y are 32-byte big-endian coordinates (may arrive as raw JSON numbers,
  # base64url strings or hex strings). Build the credential's REAL P-256
  # public key as a PEM (SubjectPublicKeyInfo DER) so verify_assertion can
  # load it; raise ArgumentError on anything that is not a valid ES256 key.
  #
  # The P-256 group is fixed, so the DER is assembled directly:
  #   SEQUENCE { SEQUENCE { OID ecPublicKey, OID prime256v1 }, BIT STRING point }
  # with point = 0x04 || X || Y (uncompressed, 65 bytes). OpenSSL refuses to
  # inject a public key into an existing EC key object ("pkeys are immutable
  # on OpenSSL 3.0"), so building the DER by hand is the portable route.
  EC_PUBLIC_KEY_OID = [ 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 ].pack("C*").freeze # 1.2.840.10045.2.1
  PRIME256V1_OID = [ 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 ].pack("C*").freeze # 1.2.840.10045.3.1.7

  def self.build_pem_from_cose(cose_map)
    cose_map = cose_map.each_with_object({}) { |(k, v), h| h[k.to_s] = v } unless cose_map.is_a?(Hash)
    raise ArgumentError, "COSE key must be a Hash" unless cose_map.is_a?(Hash)

    kty = cose_map["1"] || cose_map[:kty]
    alg = cose_map["3"] || cose_map[:alg]
    crv = cose_map["-1"] || cose_map[:crv]
    x = cose_map["-2"] || cose_map[:x]
    y = cose_map["-3"] || cose_map[:y]

    # kty 2 = EC; -7 = ES256; 1 = P-256. Any other curve/algorithm is refused.
    raise ArgumentError, "unsupported kty" unless kty.to_i == 2
    raise ArgumentError, "unsupported alg" unless alg.to_i == -7
    raise ArgumentError, "unsupported crv" unless crv.to_i == 1

    x_bytes = cose_to_bytes(x, 32)
    y_bytes = cose_to_bytes(y, 32)

    der = spki_der_for_p256([ "04" ].pack("H*") + x_bytes + y_bytes)
    pem = +"-----BEGIN PUBLIC KEY-----\n"
    pem << Base64.encode64(der)
    pem << "-----END PUBLIC KEY-----\n"
    # Load it back through OpenSSL so an invalid curve point raises here
    # instead of surfacing later at verification time.
    OpenSSL::PKey.read(pem)
    pem
  end

  # SubjectPublicKeyInfo DER for a P-256 public point (uncompressed 0x04||X||Y).
  def self.spki_der_for_p256(point_bytes)
    alg = der_seq(EC_PUBLIC_KEY_OID + PRIME256V1_OID)
    bit_string = der_tagged(0x03, [ "\x00".b ].pack("H*") + point_bytes)
    der_seq(alg + bit_string)
  end

  def self.der_seq(content)
    der_tagged(0x30, content)
  end

  def self.der_tagged(tag, content)
    len = content.bytesize
    length = if len < 128
               [ len ].pack("C")
    elsif len < 256
               [ 0x81, len ].pack("C*")
    else
               [ 0x82, (len >> 8) & 0xFF, len & 0xFF ].pack("C*")
    end
    [ tag ].pack("C") + length + content
  end

  # A COSE coordinate is either an integer (JSON number), an encoded string
  # (base64url, optionally padded, or hex), or RAW bytes exactly `length` long
  # (what a CBOR-decoded browser attestation yields for -2/-3). Returns
  # fixed-length bytes or raises.
  def self.cose_to_bytes(value, length)
    case value
    when Integer
      raise ArgumentError, "coordinate must be positive" if value.negative?

      bytes = [ value ].pack("Q>*").b
      raise ArgumentError, "coordinate out of range" if bytes.bytesize > length

      bytes.rjust(length, "\x00".b)
    when String
      # Raw bytes of exactly the right length (CBOR byte-string form).
      return value.b if value.b.bytesize == length && !value.match?(/\A\h+\z/)

      raw = if value.match?(/\A\h+\z/) && value.length.even?
              [ value ].pack("H*")
      else
              decode_b64url(value)
      end
      raise ArgumentError, "coordinate must be #{length} bytes" unless raw.bytesize == length

      raw.b
    else
      raise ArgumentError, "coordinate must be an integer or string"
    end
  end
end
