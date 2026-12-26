defmodule ZtlpNs.EnrollCrypto do
  @moduledoc """
  SEC-226 (SEC-73 + SEC-89): encrypted enrollment wire crypto for the
  0x26 ENCRYPTED_ENROLL / 0x27 ENCRYPTED_ENROLL_RESPONSE exchange.

  This is the Elixir twin of `proto/src/enroll_crypto.rs`. Both implementations
  derive the identical X25519 public key, shared secret, request/response keys,
  and seal/open the identical bytes — pinned by the fixed deterministic
  cross-language test vector in `ns/test/ztlp_ns/enroll_crypto_test.exs` (and
  its Rust twin in `proto/src/enroll_crypto.rs`).

  ## Why

  Device/gateway enrollment used to send the raw serialized one-time enrollment
  token over plaintext UDP (0x07 ENROLL). The token can embed the reusable relay
  registration secret, and an on-path attacker could steal the token or race
  their own ENROLL with their own key to claim a name (SEC-73 / SEC-89).

  0x26 wraps the EXACT 0x07 request body in an authenticated encrypted channel
  negotiated against the NS's Ed25519 registration key (the key operators pin in
  the token as `ns_key`, flag 0x10):

    * The client converts the NS Ed25519 public key to its Montgomery (X25519)
      form — the standard birational map `u = (1 + y) / (1 - y) mod p` — and
      performs an ephemeral X25519 ECDH against it.
    * The request key is
      `BLAKE2s("ztlp-enroll-0x26-req" || shared_secret || eph_pub || ns_pub)`,
      the nonce is client-chosen random, and the AAD binds
      `0x26 || eph_pub || ns_pub`.
    * The plaintext is byte-identical to the legacy 0x07 body, so the NS runs its
      existing token validation unchanged and replies with the exact 0x08 body
      re-sealed as 0x27 (response key
      `BLAKE2s("ztlp-enroll-0x27-resp" || shared_secret || eph_pub || ns_pub)`,
      AAD `0x27 || eph_pub || ns_pub`). The 0x27 packet carries no version byte:
      its second byte is the plaintext 0x08 status (0x00-0x07), which the opcode
      already distinguishes from every other NS response shape.

  Opcode choice: 0x09/0x0A are taken (0x09 = signed REGISTER, 0x0A =
  PEER_ENDPOINTS — see `ZtlpNs.Server.process_query/2`), and 0x24/0x25 are the
  gateway federation wire protocol. 0x26/0x27 are unused on the NS UDP wire
  protocol.

  ## Erlang `:crypto` gotchas (verified against OTP 26)

    * `:crypto.compute_key(:ecdh, peer_pub, own_scalar, :x25519)` — the arguments
      are `(peer_public, own_private)`; passing them in the "natural" order
      `(own_private, peer_public)` computes the WRONG secret. Verified against
      RFC 7748 §6.1.
    * `:crypto.compute_key/4` does NOT clamp its scalar argument. Both this
      module and the Rust twin pre-clamp before the call, so the shared secret
      matches dalek's `mul_clamped`.
    * `:crypto.crypto_one_time_aead(:chacha20_poly1305, key, nonce, data, aad,
      true)` returns `{ciphertext, tag}` (OutCryptoText first).

  Pure Erlang `:crypto` + modular arithmetic — no external dependencies.
  """

  require Bitwise
  import Bitwise, only: [&&&: 2, |||: 2, <<<: 2, bsr: 2, band: 2]

  @p (1 <<< 255) - 19

  @doc "Wire opcode of the encrypted enrollment request."
  @spec encrypted_enroll_opcode() :: 0x26
  def encrypted_enroll_opcode, do: 0x26

  @doc "Wire opcode of the encrypted enrollment response."
  @spec encrypted_enroll_response_opcode() :: 0x27
  def encrypted_enroll_response_opcode, do: 0x27

  @doc "The AEAD nonce length (ChaCha20-Poly1305 standard)."
  @spec nonce_len() :: 12
  def nonce_len, do: 12

  @doc "The AEAD tag length (ChaCha20-Poly1305 standard)."
  @spec tag_len() :: 16
  def tag_len, do: 16

  @req_label "ztlp-enroll-0x26-req"
  @resp_label "ztlp-enroll-0x27-resp"

  # ── Field arithmetic ────────────────────────────────────────────────────

  @doc """
  Inverse modulo p via Fermat's little theorem (`b^(p-2) mod p`). p is prime
  (2^255 - 19), so this is the modular multiplicative inverse.
  """
  @spec inv_mod(pos_integer(), pos_integer()) :: pos_integer()
  def inv_mod(b, m) when m > 1, do: pow_mod(rem(b, m), m - 2, m)

  defp pow_mod(_b, 0, _m), do: 1
  defp pow_mod(b, e, m), do: do_pow(rem(b, m), e, m, 1)

  defp do_pow(_b, 0, _m, acc), do: acc

  defp do_pow(b, e, m, acc) do
    acc2 = if band(e, 1) == 1, do: rem(acc * b, m), else: acc
    do_pow(rem(b * b, m), bsr(e, 1), m, acc2)
  end

  # ── Ed25519 -> X25519 conversions ───────────────────────────────────────

  @doc """
  Convert an Ed25519 public key (32 bytes, little-endian y with the sign in bit
  255) to the corresponding Montgomery-form X25519 public key using the
  birational map `u = (1 + y) / (1 - y) mod p` (RFC 7748 §4.1).

  Returns `{:ok, <<u::little-unsigned-256>>}` or `:error` for keys that do not
  decode to a curve point / map to the 2-torsion u = 0 point (no useful ECDH).
  """
  @spec ed25519_public_to_x25519(binary()) :: {:ok, binary()} | :error
  def ed25519_public_to_x25519(<<_::binary-size(32)>> = ed_pub) do
    <<y::little-unsigned-256>> = clear_top_bit(ed_pub)
    # y is a field element: reduce mod p (dalek's CompressedEdwardsY accepts
    # any 255-bit y and works modulo p; a raw y >= p is still a valid point).
    # Refuse the identity (y = 1 maps to u = 0, the 2-torsion point — refused
    # like a strict X25519 peer).
    y = rem(y, @p)

    cond do
      y == 1 -> :error
      true ->
        denom = rem(1 - y + @p, @p)
        if denom == 0 do
          :error
        else
          u = rem((1 + y) * inv_mod(denom, @p), @p)
          {:ok, <<u::little-unsigned-256>>}
        end
    end
  end

  def ed25519_public_to_x25519(_), do: :error

  @doc """
  Clamp a 32-byte X25519 scalar exactly as RFC 7748 / dalek's
  `MontgomeryPoint::mul_clamped` does: clear the top 3 bits of byte 0, clear
  bit 255 of byte 31, and set bit 254 of byte 31.

  Erlang's `:crypto.compute_key/4` does NOT clamp, so every scalar passed to it
  must be pre-clamped here.
  """
  @spec clamp_scalar(binary()) :: binary()
  def clamp_scalar(<<b0, middle::binary-size(30), last>>) do
    <<clamp_byte(b0), middle::binary, clamp_last(last)>>
  end

  defp clamp_byte(b), do: b &&& 248
  defp clamp_last(b), do: (b &&& 127) ||| 64

  @doc """
  Derive the X25519 scalar for an Ed25519 seed: `SHA-512(seed)[0..32]` clamped
  (the standard Ed25519 -> X25519 conversion, RFC 8032 §5.1.5).
  """
  @spec ed25519_seed_to_x25519_scalar(binary()) :: binary()
  def ed25519_seed_to_x25519_scalar(<<_::binary-size(32)>> = seed) do
    <<h::binary-size(64), _::binary>> = :crypto.hash(:sha512, seed)
    <<scalar::binary-size(32), _::binary>> = h
    clamp_scalar(scalar)
  end

  @doc """
  Derive the NS's Ed25519 public key from its 32-byte seed (RFC 8032). Used by
  the NS to recover its own public key for the AAD binder when opening a 0x26.
  """
  @spec ed25519_public_from_seed(binary()) :: binary()
  def ed25519_public_from_seed(<<_::binary-size(32)>> = seed) do
    {pub, _priv} = :crypto.generate_key(:eddsa, :ed25519, seed)
    pub
  end

  # ── X25519 ECDH ─────────────────────────────────────────────────────────

  @doc """
  X25519 ECDH: `own_scalar` (pre-clamped) times the peer's Montgomery public
  key. Erlang's `:crypto.compute_key(:ecdh, peer_pub, own_scalar, :x25519)`
  takes the arguments in `(peer_public, own_private)` order and does NOT clamp,
  hence the explicit `clamp_scalar/1` and the swapped argument order.
  """
  @spec x25519(binary(), binary()) :: binary()
  def x25519(own_scalar, peer_public) when byte_size(own_scalar) == 32 and byte_size(peer_public) == 32 do
    :crypto.compute_key(:ecdh, peer_public, clamp_scalar(own_scalar), :x25519)
  end

  @doc """
  Generate an ephemeral X25519 keypair from a 32-byte seed. Returns
  `{public, clamped_scalar}`. The scalar is pre-clamped so DH is a single call.
  """
  @spec generate_ephemeral_x25519(binary()) :: {binary(), binary()}
  def generate_ephemeral_x25519(<<_::binary-size(32)>> = seed) do
    {pub, _raw} = :crypto.generate_key(:ecdh, :x25519, seed)
    {pub, clamp_scalar(seed)}
  end

  # ── Key derivation ──────────────────────────────────────────────────────

  @doc """
  Derive the 0x26 request key:
  `BLAKE2s("ztlp-enroll-0x26-req" || shared_secret || eph_pub || ns_pub)`.
  """
  @spec request_key(binary(), binary(), binary()) :: binary()
  def request_key(shared_secret, eph_pub, ns_pub) do
    blake2s(@req_label <> shared_secret <> eph_pub <> ns_pub)
  end

  @doc """
  Derive the 0x27 response key:
  `BLAKE2s("ztlp-enroll-0x27-resp" || shared_secret || eph_pub || ns_pub)`.
  """
  @spec response_key(binary(), binary(), binary()) :: binary()
  def response_key(shared_secret, eph_pub, ns_pub) do
    blake2s(@resp_label <> shared_secret <> eph_pub <> ns_pub)
  end

  defp blake2s(input), do: :crypto.hash(:blake2s, input)

  @doc """
  AAD for the 0x26 request: `0x26 || eph_pub || ns_pub`.
  """
  @spec request_aad(binary(), binary()) :: binary()
  def request_aad(eph_pub, ns_pub), do: aad_for(encrypted_enroll_opcode(), eph_pub, ns_pub)

  @doc """
  AAD for the 0x27 response: `0x27 || eph_pub || ns_pub`.
  """
  @spec response_aad(binary(), binary()) :: binary()
  def response_aad(eph_pub, ns_pub), do: aad_for(encrypted_enroll_response_opcode(), eph_pub, ns_pub)

  defp aad_for(opcode, eph_pub, ns_pub) do
    <<opcode, eph_pub::binary-size(32), ns_pub::binary-size(32)>>
  end

  # ── Seal / open (server side; the NS uses these) ────────────────────────

  @doc """
  Open a 0x26 ENCRYPTED_ENROLL packet (server side) against the NS's own
  Ed25519 private seed. Returns `{:ok, plaintext_0x07_body}` or
  `{:error, reason}`.

  `packet` is the full wire packet `<<0x26, eph_pub::32, nonce::12,
  ciphertext, tag::16>>`.
  """
  @spec open_encrypted_enroll_request(binary(), binary()) :: {:ok, binary()} | {:error, atom()}
  def open_encrypted_enroll_request(
        <<0x26, eph_pub::binary-size(32), nonce::binary-size(12), rest::binary>>,
        ns_seed
      )
      when byte_size(ns_seed) == 32 do
    {ct, tag} = split_ct_tag(rest)

    ns_pub = ed25519_public_from_seed(ns_seed)

    with {:ok, _ns_x} <- ed25519_public_to_x25519(ns_pub),
         scalar <- ed25519_seed_to_x25519_scalar(ns_seed),
         shared <- x25519(scalar, eph_pub),
         key <- request_key(shared, eph_pub, ns_pub),
         aad <- request_aad(eph_pub, ns_pub) do
      case aead_open(key, nonce, ct, aad, tag) do
        {:ok, pt} -> {:ok, pt}
        {:error, reason} -> {:error, reason}
      end
    else
      :error -> {:error, :invalid_ns_key}
    end
  end

  def open_encrypted_enroll_request(_, _), do: {:error, :malformed_packet}

  @doc """
  Seal a 0x08 ENROLL response body (plaintext, `<<status::8, config::binary>>`)
  into a full 0x27 packet (server side). `eph_pub` is the client's ephemeral
  public key from the 0x26 request; `ns_seed` is the NS's own private seed;
  `ns_pub` is its public key (the AAD/key binder — the client pinned it in the
  token). `nonce` is 12 client-chosen random bytes (the NS reuses the request's
  nonce or generates a fresh one — the client only needs it to open the reply).

  Returns `{:ok, packet}` where packet is `<<0x27, nonce::12, ciphertext,
  tag::16>>`.
  """
  @spec seal_encrypted_enroll_response(binary(), binary(), binary(), binary(), binary()) ::
          {:ok, binary()} | {:error, atom()}
  def seal_encrypted_enroll_response(eph_pub, ns_pub, ns_seed, enroll_response_body, nonce)
      when byte_size(eph_pub) == 32 and byte_size(ns_pub) == 32 and byte_size(ns_seed) == 32 and
             byte_size(nonce) == 12 do
    scalar = ed25519_seed_to_x25519_scalar(ns_seed)
    shared = x25519(scalar, eph_pub)
    key = response_key(shared, eph_pub, ns_pub)
    aad = response_aad(eph_pub, ns_pub)

    case aead_seal(key, nonce, enroll_response_body, aad) do
      {:ok, ct, tag} ->
        {:ok, <<encrypted_enroll_response_opcode(), nonce::binary-size(12), ct::binary, tag::binary-size(16)>>}

      {:error, reason} ->
        {:error, reason}
    end
  end

  # ── AEAD helpers ────────────────────────────────────────────────────────

  defp aead_seal(key, nonce, plaintext, aad) do
    case :crypto.crypto_one_time_aead(:chacha20_poly1305, key, nonce, plaintext, aad, true) do
      {ct, tag} -> {:ok, ct, tag}
      _ -> {:error, :aead_failed}
    end
  rescue
    _ -> {:error, :aead_failed}
  end

  defp aead_open(key, nonce, ct, aad, tag) do
    case :crypto.crypto_one_time_aead(:chacha20_poly1305, key, nonce, ct, aad, tag, false) do
      pt when is_binary(pt) -> {:ok, pt}
      _ -> {:error, :decrypt_failed}
    end
  rescue
    _ -> {:error, :decrypt_failed}
  end

  # Split the trailing 16-byte tag off a ciphertext blob.
  defp split_ct_tag(blob) when byte_size(blob) > 16 do
    size = byte_size(blob) - 16
    <<ct::binary-size(size), tag::binary-size(16)>> = blob
    {ct, tag}
  end

  defp split_ct_tag(_), do: {<<>>, <<>>}

  # Clear the sign bit (bit 255) of an Ed25519 public key. The key is a
  # little-endian y-coordinate, so bit 255 is the high bit of the LAST byte
  # (byte 31), not the first. Clearing byte 0 would corrupt the low byte of y.
  defp clear_top_bit(<<rest::binary-size(31), b31>>), do: <<rest::binary, b31 &&& 0x7F>>
end