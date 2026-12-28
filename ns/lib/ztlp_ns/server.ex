defmodule ZtlpNs.Server do
  @moduledoc """
  UDP query server for ZTLP-NS with security hardening.

  Listens on a UDP port and responds to namespace queries. This is the
  network-facing interface to the record store.

  ## Security Features

  - **Rate limiting** — Per-IP token bucket via `ZtlpNs.RateLimiter`
  - **Packet size limits** — Max 8KB UDP packets, silent drop for oversized
  - **Registration authentication** — Ed25519 signature verification + zone auth
  - **Name validation** — DNS-compatible name format enforcement
  - **Amplification prevention** — Response size capped to request size for
    unauthenticated queries
  - **Worker pool** — `Task.Supervisor` with bounded concurrency
  - **Audit logging** — Structured logs for all security-relevant events
  - **Revocation checks** — NodeID checked against revocation table on registration

  ## Wire Protocol

  All messages are binary. The first byte is the message type:

  ### Query (client → server)
  ```
  <<0x01, name_len::16, name::binary-size(name_len), type_byte::8>>
  ```

  ### Response: Record Found (server → client)
  ```
  <<0x02, record_wire_format::binary>>
  ```

  ### Response: Not Found (server → client)
  ```
  <<0x03, name_len::16, name::binary-size(name_len), type_byte::8>>
  ```

  ### Response: Revoked (server → client)
  ```
  <<0x04, name_len::16, name::binary-size(name_len)>>
  ```

  ### Response: Invalid Query (server → client)
  ```
  <<0xFF>>
  ```

  ### Registration (client → server) — v2 with pubkey
  ```
  <<0x09, name_len::16, name::binary, type_byte::8, data_len::16, data::binary,
    sig_len::16, sig::binary, pubkey_len::16, pubkey::binary>>
  ```

  ## Type Bytes
  - 1 = KEY, 2 = SVC, 3 = RELAY, 4 = POLICY, 5 = REVOKE, 6 = BOOTSTRAP, 7 = OPERATOR
  """

  use GenServer
  require Logger

  alias ZtlpNs.{Audit, Crypto, EndpointAuth, EndpointStore, Enrollment, EnrollCrypto, NameValidator, Query, Record, RegistrationAuth, RegistrationError, Store, StructuredLog}

  # ── Public API ─────────────────────────────────────────────────────

  @spec start_link(any()) :: GenServer.on_start()
  def start_link(_args) do
    GenServer.start_link(__MODULE__, :ok, name: __MODULE__)
  end

  @doc "Get the port this server is listening on (useful when port is 0)."
  @spec port() :: non_neg_integer()
  def port do
    GenServer.call(__MODULE__, :get_port)
  end

  # ── GenServer callbacks ────────────────────────────────────────────

  @impl true
  def init(:ok) do
    # Persist or load the registration signing key on startup
    ensure_registration_key()
    log_registration_public_key()

    # FED-3: Create ETS counter for federated concurrency limit.
    # This prevents unreachable peers from exhausting the shared query worker pool.
    if :ets.whereis(:ztlp_ns_federated_concurrency) == :undefined do
      :ets.new(:ztlp_ns_federated_concurrency, [:named_table, :set, :public, write_concurrency: true])
    end
    :ets.insert(:ztlp_ns_federated_concurrency, {:count, 0})

    # Read port at runtime (not compile time) so config changes take effect
    listen_port = ZtlpNs.Config.port()

    # Open UDP socket in binary mode with active message delivery.
    {:ok, socket} = :gen_udp.open(listen_port, [:binary, {:active, true}])

    # Get the actual port (important when configured port is 0)
    {:ok, actual_port} = :inet.port(socket)

    {:ok, %{socket: socket, port: actual_port}}
  end

  @impl true
  def handle_call(:get_port, _from, state) do
    {:reply, state.port, state}
  end

  @impl true
  def handle_info({:udp, _socket, ip, port, data}, state) do
    max_packet = ZtlpNs.Config.max_packet_size()

    cond do
      # Packet size limit — silent drop for oversized packets
      byte_size(data) > max_packet ->
        StructuredLog.warn(:oversized_packet,
          source_ip: format_ip(ip),
          packet_size: byte_size(data),
          max_size: max_packet
        )

      true ->
        # Rate limit check
        case ZtlpNs.RateLimiter.check(ip) do
          :ok ->
            # Dispatch to worker pool for concurrent processing
            socket = state.socket
            request_size = byte_size(data)

            worker_fn = fn ->
              # A malformed/adversarial UDP packet must never crash the NS
              # Server. process_query/2 runs inline (when the QuerySupervisor
              # isn't started) or in a worker Task — either way an unhandled
              # exception here would either kill the Task or, worse, crash the
              # Server process itself (inline path). Wrap the whole handler in
              # a rescue so any bad packet is dropped silently (consistent with
              # the rate-limit / oversized-packet silent-drop policy).
              try do
                reply = process_query(data, {ip, port, socket})
                
                # SEC-226 silent-drop contract: an empty reply (<<>> from rejected
                # encrypted enroll packets) means DO NOT SEND a datagram. An empty
                # UDP packet is still a reply and would defeat the silent-drop
                # policy. Skip the send when the handler explicitly drops.
                if byte_size(reply) > 0 do
                  # Amplification prevention: for unauthenticated name queries
                  # (0x01), cap response size to request size. Pubkey queries
                  # (0x05) are exempt — they require knowledge of a valid
                  # 32-byte key and are not viable amplification vectors.
                  reply = maybe_truncate_reply(data, reply, request_size)
                  :gen_udp.send(socket, ip, port, reply)
                end
              rescue
                e ->
                  StructuredLog.debug(
                    :dropped_malformed_packet,
                    source_ip: format_ip(ip),
                    packet_size: byte_size(data),
                    error: Exception.message(e)
                  )
              end
            end

            # Use Task.Supervisor if started, otherwise run inline.
            # This handles test environments where the full supervision
            # tree isn't started (e.g., relay/gateway integration tests).
            case Process.whereis(ZtlpNs.QuerySupervisor) do
              nil -> worker_fn.()
              _pid -> Task.Supervisor.start_child(ZtlpNs.QuerySupervisor, worker_fn)
            end

          :rate_limited ->
            # Silent drop — don't send error response (would aid enumeration)
            StructuredLog.debug(:rate_limited, source_ip: format_ip(ip))
        end
    end

    {:noreply, state}
  end

  # ── Query Processing ───────────────────────────────────────────────

  # Standard query (0x01) — look up a record by name and type
  # Trailing bytes after the query are ignored (allows client padding for
  # amplification prevention compliance).
  defp process_query(<<0x01, name_len::16, name::binary-size(name_len), type_byte::8, _rest::binary>>, source) do
    type =
      try do
        Record.byte_to_type(type_byte)
      rescue
        _ -> :unknown
      end

    if type == :unknown do
      <<0xFF>>
    else
      # [SEC-167][CR-157][LOW] Namespace reads now require component authentication and enforce
      # the configured allowlist before serving records. Unauthenticated callers are rejected.
      case authenticate_component_for_query(source) do
        {:ok, _component_id} ->
          case Query.lookup(name, type) do
            {:ok, record} ->
              record_bin = Record.encode(record)
              <<0x02, record_bin::binary>>

            :not_found ->
              federated_result = with_concurrency_limit(fn ->
                ZtlpNs.Federation.resolve_federated(name, type)
              end)

              case federated_result do
                {:ok, federated_record} ->
                  record_bin = Record.encode(federated_record)
                  <<0x02, record_bin::binary>>

                {:error, :concurrency_limit} ->
                  <<0x03, name_len::16, name::binary, type_byte::8>>

                {:error, _} ->
                  <<0x03, name_len::16, name::binary, type_byte::8>>
              end

            {:error, :revoked} ->
              <<0x04, name_len::16, name::binary>>

            {:error, _reason} ->
              <<0x03, name_len::16, name::binary, type_byte::8>>
          end

        {:error, _reason} ->
          <<0x03, name_len::16, name::binary, type_byte::8>>
      end
    end
  end

  # Query by public key (0x05) — uses the maintained pubkey index for O(1)
  # lookup. A miss returns not-found immediately; there is deliberately no
  # full-table fallback scan (SEC-63) — the index is backfilled at Store
  # startup so every persisted KEY record is indexed before queries are served.
  # Trailing bytes after the query are ignored (client padding).
  #
  # [SEC-167][CR-158] Apply the same component allowlist read restriction as
  # 0x01 name queries. A caller outside the allowlist must not be able to
  # bypass the restriction by switching query type: 0x05 returns the same
  # KEY records that 0x01 serves.
  defp process_query(<<0x05, pk_hex_len::16, pk_hex::binary-size(pk_hex_len), _rest::binary>>, source) do
    # Enforce component auth for pubkey queries, same as name queries.
    case authenticate_component_for_query(source) do
      {:ok, _component_id} ->
        pk_hex_lower = String.downcase(pk_hex)

        case Store.lookup_by_pubkey(pk_hex_lower) do
          {:ok, record} ->
            if Record.verify(record) do
              record_bin = Record.encode(record)
              <<0x02, record_bin::binary>>
            else
              <<0x03, pk_hex_len::16, pk_hex::binary, 0x00::8>>
            end

          :not_found ->
            <<0x03, pk_hex_len::16, pk_hex::binary, 0x00::8>>

          {:error, :revoked} ->
            # Look up the name from the index to include in the response
            case :mnesia.dirty_read(:ztlp_ns_pubkey_index, pk_hex_lower) do
              [{_, _, name}] ->
                name_len = byte_size(name)
                <<0x04, name_len::16, name::binary>>

              [] ->
                <<0x04, pk_hex_len::16, pk_hex::binary>>
            end
        end

      {:error, _reason} ->
        # Component not allowed — return not-found (same as 0x01 rejection).
        <<0x03, pk_hex_len::16, pk_hex::binary, 0x00::8>>
    end
  end

  # PEER_ENDPOINTS query (0x0A) — return known endpoints for a NodeID
  #
  # Wire format (request, v2 — signed, see EndpointAuth / irt-rwzo):
  #   <<0x0A, requester_node_id::binary-16, target_node_id::binary-16,
  #     timestamp::64, sig::binary-64, pubkey::binary-32,
  #     reported_count::8, [<<addr_family::8, addr::binary, port::16>>]*>>
  #
  # Wire format (request, v1 — legacy unsigned, no endpoint tracking):
  #   <<0x0A, requester_node_id::binary-16, target_node_id::binary-16,
  #     reported_count::8, [<<addr_family::8, addr::binary, port::16>>]*>>
  #
  # Wire format (response):
  #   <<0x0A, endpoint_count::8, [<<addr_family::8, addr::binary-4or16, port::16>>]*>>
  #
  # Side effect: records requester's reported endpoints + learned (source) endpoint,
  # and sends PUNCH_NOTIFY to the target node if we know their address.
  #
  # [CWE-284 irt-rwzo] The v2 clause is tried first. It verifies an
  # Ed25519 signature over requester_node_id||timestamp before ANY
  # EndpointStore write happens, per ZtlpNs.EndpointAuth's
  # strict-if-registered / TOFU-otherwise policy (or unconditionally
  # when require_endpoint_auth? is disabled for dev/demo). A v1
  # (unsigned) request still gets a normal PEER_ENDPOINTS *response* —
  # reading endpoints was never the vulnerability, you already need to
  # know the target's node_id to ask — it just never gets tracked.
  defp process_query(<<0x0A, requester_node_id::binary-size(16),
                       target_node_id::binary-size(16),
                       timestamp::unsigned-big-64, sig::binary-size(64),
                       pubkey::binary-size(32), rest::binary>>, source) do
    case authorize_endpoint_claim(0x0A, requester_node_id, timestamp, sig, pubkey, rest) do
      :ok ->
        maybe_track_learned(requester_node_id, source)
        parse_and_track_reported(requester_node_id, rest)

      {:error, reason} ->
        StructuredLog.warn(:endpoint_claim_rejected,
          node_id: Base.encode16(requester_node_id, case: :lower),
          reason: reason
        )
    end

    endpoints = EndpointStore.get_endpoints(target_node_id)
    maybe_send_punch_notify(target_node_id, requester_node_id, source)
    encode_peer_endpoints_response(response_endpoints(endpoints))
  end

  defp process_query(<<0x0A, requester_node_id::binary-size(16),
                       target_node_id::binary-size(16), rest::binary>>, source) do
    # v1 (unsigned) request: answer normally, but do NOT track — see
    # module doc above and ZtlpNs.EndpointAuth for rationale. Silently
    # discard any reported-endpoints payload in `rest` (v1 senders may
    # still include it; a legacy build predates the auth requirement,
    # it isn't malicious, but we don't trust unauthenticated writes).
    _ = rest

    if ZtlpNs.Config.require_endpoint_auth?() do
      StructuredLog.warn(:endpoint_claim_rejected,
        node_id: Base.encode16(requester_node_id, case: :lower),
        reason: :unsigned_request
      )
    else
      maybe_track_learned(requester_node_id, source)
      parse_and_track_reported(requester_node_id, rest)
    end

    endpoints = EndpointStore.get_endpoints(target_node_id)
    maybe_send_punch_notify(target_node_id, requester_node_id, source)
    encode_peer_endpoints_response(response_endpoints(endpoints))
  end

  # PUNCH_REPORT (0x0C) — client reports its own endpoints (for refreshing)
  #
  # Wire format (v2 — signed, see EndpointAuth / irt-rwzo):
  #   <<0x0C, node_id::binary-16, timestamp::64, sig::binary-64,
  #     pubkey::binary-32, reported_count::8,
  #     [<<addr_family::8, addr::binary, port::16>>]*>>
  #
  # Wire format (v1 — legacy unsigned):
  #   <<0x0C, node_id::binary-16, reported_count::8,
  #     [<<addr_family::8, addr::binary, port::16>>]*>>
  #
  # [CWE-284 irt-rwzo] Unlike PEER_ENDPOINTS, PUNCH_REPORT has no useful
  # "answer without tracking" fallback — the entire point of this
  # message is the write. A v1 (unsigned) or auth-failed v2 request
  # still gets ACKed (backward-compat / don't leak auth-failure via
  # protocol-level silence an attacker could probe), but the endpoint
  # write is skipped.
  defp process_query(<<0x0C, node_id::binary-size(16), timestamp::unsigned-big-64,
                       sig::binary-size(64), pubkey::binary-size(32), rest::binary>>, source) do
    case authorize_endpoint_claim(0x0C, node_id, timestamp, sig, pubkey, rest) do
      :ok ->
        maybe_track_learned(node_id, source)
        parse_and_track_reported(node_id, rest)

      {:error, reason} ->
        StructuredLog.warn(:endpoint_claim_rejected,
          node_id: Base.encode16(node_id, case: :lower),
          reason: reason
        )
    end

    <<0x06>>  # ACK
  end

  defp process_query(<<0x0C, node_id::binary-size(16), rest::binary>>, source) do
    if ZtlpNs.Config.require_endpoint_auth?() do
      StructuredLog.warn(:endpoint_claim_rejected,
        node_id: Base.encode16(node_id, case: :lower),
        reason: :unsigned_request
      )
    else
      maybe_track_learned(node_id, source)
      parse_and_track_reported(node_id, rest)
    end

    <<0x06>>  # ACK
  end

  # LIST_RELAYS query (0x0D) — return registered relays, optionally scoped by zone.
  #
  # Wire format (request):
  #   <<0x0D, requester_node_id::binary-16, zone_len::8, zone::binary-zone_len>>
  #   - zone_len may be 0 to request relays across all zones (NS-policy capped)
  #
  # Wire format (response):
  #   <<0x0D, count::8, [<<addr_family::8, addr::binary-4or16, port::16,
  #                          region_len::8, region::binary-region_len>>]*>>
  #   - count is u8, max 32 relays per response
  #
  # R1: returns an empty list — the relay registration source will be wired in
  # R2 once the bench validates the wire format end-to-end.
  defp process_query(<<0x0D, _requester_node_id::binary-size(16), zone_len::8,
                       _zone::binary-size(zone_len)>>, _source) do
    relays = []
    encode_list_relays_response(relays)
  end

  # Admin query (0x13) — REMOVED in v0.35.1
  #
  # The legacy UDP admin path (list records / dump audit log) was
  # unauthenticated and publicly reachable on the same UDP socket that
  # serves name resolution (0.0.0.0:23096). It allowed anyone with
  # line-of-sight to the NS port to dump every record in the Store and
  # stream the audit log via 5–13 byte packets. PR #98 (NS admin tenant
  # isolation) added a gated HTTP replacement at /admin/records on port
  # 9103 with per-tenant HMAC + CIDR + zone-glob scoping, but did not
  # touch this UDP path. v0.35.1 removes the UDP path entirely.
  #
  # Migration: callers must move to the HTTP admin API.
  # - ztlp-cli admin {devices,ls,groups,audit} retargeted in proto/
  # - Bootstrap reconciliation uses ns_admin_client.rb (HTTP)
  #
  # 0x13 packets now fall through to the unknown-opcode catchall below
  # and receive <<0xff>>. The audit module records the dropped attempts.
  #
  # Refs: docs/operations/ns-admin-tenant-isolation.md
  # Refs: ns/test/ztlp_ns/admin_test.exs (regression pins)

  # Registration v2 (0x09) with pubkey — verify signature + zone auth
  defp process_query(
         <<0x09, name_len::16, name::binary-size(name_len), type_byte::8, data_len::16,
           data_bin::binary-size(data_len), sig_len::16, sig::binary-size(sig_len),
           pubkey_len::16, pubkey::binary-size(pubkey_len)>>,
         source
       ) do
    # Track the registrant's source address
    maybe_track_learned_from_registration(name, source)
    type =
      try do
        Record.byte_to_type(type_byte)
      rescue
        _ -> :unknown
      end

    if type == :unknown do
      StructuredLog.warn(:registration_rejected,
        name: name, reason: :unknown_type)
      RegistrationError.encode(:unknown_type)
    else
      handle_authenticated_registration(name, type, type_byte, data_bin, data_len, sig, pubkey)
    end
  end

  # Registration v1 (0x09) without pubkey — legacy format
  # Accepted in dev/demo mode (require_registration_auth=false),
  # rejected in production (default).
  defp process_query(
         <<0x09, name_len::16, name::binary-size(name_len), type_byte::8, data_len::16,
           data_bin::binary-size(data_len), sig_len::16, _sig::binary-size(sig_len)>>,
         _source
       ) do
    if ZtlpNs.Config.require_registration_auth?() do
      StructuredLog.warn(:registration_rejected,
        name: name, reason: :missing_pubkey)
      RegistrationError.encode(:missing_pubkey)
    else
      # Dev/demo mode: accept unsigned registrations
      type =
        try do
          Record.byte_to_type(type_byte)
        rescue
          _ -> :unknown
        end

      if type == :unknown do
        StructuredLog.warn(:registration_rejected,
          name: name, reason: :unknown_type)
        RegistrationError.encode(:unknown_type)
      else
        handle_unsigned_registration(name, type, data_bin)
      end
    end
  end

  # Enrollment (0x07) — device enrollment with token
  defp process_query(<<0x07, rest::binary>>, _source) do
    Enrollment.process_enroll(rest)
  end

  # ── Certificate Authority Queries (0x14) ───────────────────────────

  # 0x14 0x01 — Get CA root certificate (DER)
  # Request:  <<0x14, 0x01>>
  # Response: <<0x14, 0x01, 0x00, cert_len::32, cert_der::binary>>  (success)
  #           <<0x14, 0x01, 0x01>>                                   (CA not initialized)
  #
  # [SEC-168][CR-159][LOW] CA certificate retrieval responses are bounded and source-validated
  # before sending the larger payload. Unauthenticated UDP sources are rejected; legitimate
  # callers use the connection-oriented HTTP admin API for bulk certificate downloads.
  defp process_query(<<0x14, 0x01>>, source) do
    case validate_ca_query_source(source) do
      :ok ->
        case ZtlpNs.CertAuthority.get_root_cert_der() do
          {:ok, cert_der} ->
            Logger.info("[Server] CA root cert exported (#{byte_size(cert_der)} bytes)")
            <<0x14, 0x01, 0x00, byte_size(cert_der)::unsigned-big-32, cert_der::binary>>

          {:error, _} ->
            <<0x14, 0x01, 0x01>>
        end

      {:error, _reason} ->
        <<0x14, 0x01, 0x01>>
    end
  end

  # 0x14 0x02 — Get CA chain (intermediate + root) in PEM
  # Request:  <<0x14, 0x02>>
  # Response: <<0x14, 0x02, 0x00, chain_len::32, chain_pem::binary>>
  #           <<0x14, 0x02, 0x01>>
  #
  # [SEC-168][CR-159][LOW] CA chain retrieval responses are bounded and source-validated
  # before sending the larger payload. Unauthenticated UDP sources are rejected; legitimate
  # callers use the connection-oriented HTTP admin API for bulk certificate downloads.
  defp process_query(<<0x14, 0x02>>, source) do
    case validate_ca_query_source(source) do
      :ok ->
        case ZtlpNs.CertAuthority.get_chain_pem() do
          {:ok, chain_pem} ->
            <<0x14, 0x02, 0x00, byte_size(chain_pem)::unsigned-big-32, chain_pem::binary>>

          {:error, _} ->
            <<0x14, 0x02, 0x01>>
        end

      {:error, _reason} ->
        <<0x14, 0x02, 0x01>>
    end
  end

  # 0x14 0x03 — DISABLED: Plaintext private-key issuance over UDP.
  #
  # [SEC-5] This opcode is permanently disabled. It previously returned CA-signed
  # certificates along with RSA private key material over plaintext UDP. Even with
  # component-auth gating (Ed25519 signatures + allowlist), the fundamental design
  # flaw remains: private keys exposed on the wire to any authorized caller.
  #
  # Modern ZTLP deployments use short-lived, hardware-bound enrollment flows where
  # private keys are generated on-endpoint and never transmitted. This opcode is
  # retained for protocol compatibility but always refuses with 0x03.
  #
  # Request:  Any 0x14 0x03 packet (any format, any signature, any key)
  # Response: <<0x14, 0x03, 0x03>>  (unauthorized/unsupported — always)
  defp process_query(<<0x14, 0x03, _rest::binary>>, _source) do
    Logger.warning("[Server] Cert issuance request refused (SEC-5: plaintext key issuance disabled)")
    <<0x14, 0x03, 0x03>>
  end

  #  SEC-226 (SEC-73 + SEC-89): Encrypted enrollment (0x26) — the authenticated
  # encrypted twin of 0x07. The client wraps the EXACT 0x07 body in a
  # ChaCha20-Poly1305 envelope negotiated against this NS's Ed25519
  # registration key (ephemeral X25519 ECDH via the Ed25519->Montgomery
  # birational map). We decrypt, run the unchanged 0x07 enrollment logic, and
  # re-seal the 0x08 reply as 0x27. A packet that fails authentication is
  # dropped silently (no token is consumed, no oracle is given).
  #
  # Opcode note: 0x09 (signed REGISTER) and 0x0A (PEER_ENDPOINTS) are taken
  # above; 0x24/0x25 are the gateway federation wire protocol. 0x26/0x27 are
  # unused on this UDP wire protocol (see ZtlpNs.EnrollCrypto).
  defp process_query(<<0x26, _rest::binary>> = packet, _source) do
    case handle_encrypted_enroll(packet) do
      {:ok, response} -> response
      :drop -> <<>>  # Silent drop for rejected packets
    end
  end

  # Malformed query → invalid response
  defp process_query(_, _source), do: <<0xFF>>

  # ── Encrypted Enrollment Helpers (SEC-226) ─────────────────────────

  # Decrypt a 0x26 ENCRYPTED_ENROLL packet, run the legacy 0x07 enrollment on
  # the recovered body, and seal the 0x08 reply back as 0x27. Returns
  # {:ok, packet} with the full 0x27 wire packet, or :drop for a silent drop
  # (auth failure, missing key material, or unexpected enrollment shape). A
  # dropped request MUST produce no datagram — never an empty one.
  defp handle_encrypted_enroll(packet) do
    ns_seed = registration_seed()

    if ns_seed do
      ns_pub = EnrollCrypto.ed25519_public_from_seed(ns_seed)

      with {:ok, body} <- EnrollCrypto.open_encrypted_enroll_request(packet, ns_seed),
           {:ok, eph_pub} <- eph_pub_of(packet),
           {:ok, resp_body} <- enrollment_reply(body) do
        # CodeRabbit #4 (fresh response nonce): generate a NEW random nonce
        # per sealed response instead of reusing the request nonce. Enrollment
        # state can change the response body, and ChaCha20-Poly1305 requires
        # nonce uniqueness under one key even across distinct seal operations.
        # The response packet carries its nonce (the Rust reader reads it from
        # the packet), so a fresh nonce is fully compatible with clients.
        nonce = :crypto.strong_rand_bytes(12)

        case EnrollCrypto.seal_encrypted_enroll_response(eph_pub, ns_pub, ns_seed, resp_body, nonce) do
          {:ok, pkt} -> {:ok, pkt}
          {:error, _} -> :drop
        end
      else
        _ -> :drop
      end
    else
      :drop
    end
  end

  # Run the unchanged 0x07 enrollment logic on the recovered body. Only the
  # 0x08 success shape is re-sealed and returned; every other shape (or a
  # crash inside enrollment) is a silent drop.
  defp enrollment_reply(body) do
    case Enrollment.process_enroll(body) do
      <<0x08, _::binary>> = resp -> {:ok, resp}
      _ -> :drop
    end
  rescue
    _ -> :drop
  end

  # Extract the client's ephemeral public key (bytes 1..33) from a 0x26 packet.
  defp eph_pub_of(<<0x26, eph_pub::binary-size(32), _::binary>>), do: {:ok, eph_pub}
  defp eph_pub_of(_), do: :error

  # The NS's Ed25519 registration seed (32 bytes). The registration private key
  # in Application.env is OTP's 64-byte Ed25519 private key; its first 32 bytes
  # are the seed (RFC 8032). Returns nil when no key is configured.
  defp registration_seed do
    case Application.get_env(:ztlp_ns, :registration_private_key) do
      <<seed::binary-size(32), _::binary>> -> seed
      _ -> nil
    end
  end

  # ── Component Authentication for Namespace Queries ─────────────────
  #
  # [SEC-167][CR-157][LOW] When component authentication is enabled, namespace reads must be
  # authenticated before serving records. The current implementation uses a simple allowlist
  # check against the source IP; a production deployment would use signed challenges.
  defp authenticate_component_for_query({ip, _port, _socket}) do
    if ZtlpNs.Config.component_auth_enabled?() do
      case ZtlpNs.Config.component_allowlist() do
        allowlist when is_list(allowlist) ->
          if ip in allowlist do
            {:ok, :allowed_component}
          else
            {:error, :component_not_allowed}
          end

        _ ->
          # No allowlist configured: reject when auth is enabled
          {:error, :no_allowlist_configured}
      end
    else
      # Auth disabled: allow all
      {:ok, :unauthenticated}
    end
  end

  defp authenticate_component_for_query(nil), do: {:error, :no_source}

  # ── CA Query Source Validation ───────────────────────────────────────
  #
  # [SEC-168][CR-159][LOW] CA certificate and chain retrieval responses are larger than
  # requests and must not be sent to arbitrary UDP sources. Only callers from loopback or
  # private RFC1918 addresses are allowed; public Internet sources are rejected.
  defp validate_ca_query_source({{a, b, _c, _d}, _port, _socket}) do
    cond do
      a == 127 -> :ok
      a == 10 -> :ok
      a == 172 and b >= 16 and b <= 31 -> :ok
      a == 192 and b == 168 -> :ok
      true -> {:error, :source_not_allowed}
    end
  end

  defp validate_ca_query_source({_ip_tuple, _port, _socket}) do
    # IPv6 or other formats: reject for now
    {:error, :source_not_allowed}
  end

  defp validate_ca_query_source(nil), do: {:error, :no_source}
  # ── Authenticated Registration ─────────────────────────────────────

  defp handle_authenticated_registration(name, type, _type_byte, data_bin, _data_len, sig, pubkey) do
    # 1. Validate name format
    suffix = ZtlpNs.Config.name_suffix()

    with :ok <- reject_reserved_type(type),
         :ok <- NameValidator.validate_with_suffix(name, suffix),
         # 2. Decode CBOR data
         {:ok, data} <- decode_data(data_bin),
         # 2b. Validate record type-specific fields
         :ok <- validate_record_data(type, data),
         # 3. Verify Ed25519 signature over canonical form
         canonical <- RegistrationAuth.build_canonical(name, type, data_bin),
         :ok <- RegistrationAuth.verify_signature(canonical, sig, pubkey),
         # 4. Check zone authorization
         :ok <- RegistrationAuth.authorize(pubkey, name, type, data),
         # 4b. SEC-59: REVOKE registrations may only target identities inside
         # the signer's zone scope (pinned authority or delegation anchor)
         :ok <- authorize_revocation_targets(pubkey, name, type, data),
         # 5. Check key overwrite protection (DEVICE/USER records)
         :ok <- RegistrationAuth.check_key_overwrite(pubkey, name, type, data),
         # 6. Check NodeID revocation
         :ok <- RegistrationAuth.check_revocation(data),
         # 7. Check name revocation (revoked entities cannot re-register)
         :ok <- RegistrationAuth.check_name_revocation(name),
         # 8. Check rate limiting (max 1 registration per {name, type} per window)
         :ok <- rate_limit_unless_unchanged_checkin(name, type, pubkey, data) do
      # Build the record and sign with the NS registration key.
      # The registrant's identity was verified above (Ed25519 sig + zone auth).
      # The stored record needs a signature that matches Record.serialize()
      # for the Store's invariant (Record.verify must pass).
      # We store the registrant's pubkey as metadata in the data map.
      server_priv = get_registration_key()

      # KEY: TTL read -> write -> stale-serial retry runs under the same
      # per-name lock as the gateway reservation (ENROLL), so a refresh can
      # never write a finite TTL it read before a concurrent TTL 0 promotion.
      with_key_refresh_lock(name, type, fn ->
        # An enrolled device checking in (signed by its enrolled signing key,
        # tunnel key unchanged) gets the sliding one-year TTL; everything else
        # (gateway self-registration, new names) keeps the per-type default.
        # Decided BEFORE the insert, while the existing record is still there.
        enrolled_refresh? = RegistrationAuth.enrolled_refresh?(pubkey, name, type, data)

        ttl =
          if enrolled_refresh?,
            do: ZtlpNs.RecordDefaults.enrolled_device_ttl(),
            else: RegistrationAuth.refresh_ttl(name, type, default_ttl(type))

        # enrollment_ref is written only by the NS enrollment path: drop a client-sent value and
        # keep the one the NS wrote (Enrollment.enrollment_ref/1) when the same key re-registers,
        # so the admin panel can still find it after a check-in.
        stored_data =
          RegistrationAuth.scrub_enrollment_ref(name, type, data,
            enrolled_refresh?: enrolled_refresh?
          )

        now = System.system_time(:second)

        record = %Record{
          name: name,
          type: type,
          data: Map.put(stored_data, "registered_by", Base.encode16(pubkey, case: :lower)),
          created_at: now,
          ttl: ttl,
          serial: locked_serial(name, type, now),
          signature: nil,
          signer_public_key: nil
        }

        # Ownership is re-checked here, under the lock, before EVERY insert: the
        # check above ran unlocked, so ENROLL may have reserved the name since.
        insert = fn rec ->
          with :ok <- recheck_key_ownership(pubkey, name, type, data) do
            Store.insert(Record.sign(rec, server_priv))
          end
        end

        case insert.(record) do
          :ok ->
            StructuredLog.info(:registration_accepted,
              name: name,
              type: type,
              signer: Base.encode16(pubkey, case: :lower)
            )

            Audit.log(:registered, name, type, %{
              signer: Base.encode16(pubkey, case: :lower)
            })

            # If this is a revocation, log revocation events and clean up indexes
            if type == :revoke do
              handle_revocation_side_effects(stored_data, name)
            end

            <<0x06>>

          {:error, :stale_serial} ->
            # Bump serial and retry
            case insert.(%{record | serial: record.serial + 1}) do
              :ok ->
                StructuredLog.info(:registration_accepted,
                  name: name, type: type,
                  signer: Base.encode16(pubkey, case: :lower)
                )

                Audit.log(:updated, name, type, %{
                  signer: Base.encode16(pubkey, case: :lower),
                  note: "serial bumped"
                })

                # If this is a revocation, log revocation events and clean up indexes
                if type == :revoke do
                  handle_revocation_side_effects(stored_data, name)
                end

                <<0x06>>

              {:error, reason} ->
                StructuredLog.warn(:registration_rejected,
                  name: name, reason: reason)
                RegistrationError.encode(RegistrationError.from_internal(reason))
            end

          {:error, reason} ->
            StructuredLog.warn(:registration_rejected,
              name: name, reason: reason)
            RegistrationError.encode(RegistrationError.from_internal(reason))
        end
      end)
    else
      # Already refreshed inside the rate-limit window; nothing to write (see below).
      :unchanged_checkin ->
        <<0x06>>

      {:error, reason} ->
        StructuredLog.warn(:registration_rejected,
          name: name, reason: reason)
        RegistrationError.encode(RegistrationError.from_internal(reason))
    end
  end

  defp with_key_refresh_lock(name, :key, fun),
    do: ZtlpNs.Enrollment.with_reservation_lock(name, fun)

  defp with_key_refresh_lock(_name, _type, fun), do: fun.()

  # KEY writes run under the reservation lock (with_key_refresh_lock/3), so the
  # owner read here is the one the insert replaces. Re-run the same decision as
  # the unlocked path against it: a gateway reservation committed in between
  # makes another signer :unauthorized instead of being overwritten.
  defp recheck_key_ownership(pubkey, name, :key, data),
    do: RegistrationAuth.authorize(pubkey, name, :key, data)

  defp recheck_key_ownership(_pubkey, _name, _type, _data), do: :ok

  # KEY: a serial above the stored one (a promotion can leave it ahead of the
  # clock), read under the reservation lock. Fresh names and other types keep
  # the clock-based serial.
  defp locked_serial(name, :key, now) do
    case Store.lookup(name, :key) do
      {:ok, %Record{serial: stored}} when is_integer(stored) -> max(now, stored + 1)
      _ -> now
    end
  end

  defp locked_serial(_name, _type, now), do: now

  # An enrolled device's own check-in (signed by its enrolled key, tunnel key, node id and signing
  # key unchanged) that arrives inside the per-name rate-limit window is reported as accepted
  # without rewriting the record when a renewal COMMITTED inside the window. On Windows the
  # background service and the desktop app both check in, and refusing the second one made the
  # app show "Can't reach the name server". The limiter records attempts, not commits: if the
  # earlier write failed (e.g. store full) the retry is written instead of acknowledged, so a
  # failure stays visible to the agent. Every other too-soon registration is still refused.
  defp rate_limit_unless_unchanged_checkin(name, type, pubkey, data) do
    case RegistrationAuth.check_rate_limit(name, type, pubkey) do
      {:error, :rate_limited} = limited ->
        cond do
          not RegistrationAuth.enrolled_refresh?(pubkey, name, type, data) -> limited
          RegistrationAuth.pending_presence_upgrade?(name, type, data) -> :ok
          RegistrationAuth.recently_committed?(name, type) -> :unchanged_checkin
          true -> :ok
        end

      other ->
        other
    end
  end

  # ── Unsigned Registration (dev/demo mode) ───────────────────────────

  defp handle_unsigned_registration(name, type, data_bin) do
    suffix = ZtlpNs.Config.name_suffix()

    with :ok <- reject_reserved_type(type),
         :ok <- NameValidator.validate_with_suffix(name, suffix),
         {:ok, data} <- decode_data(data_bin) do
      server_priv = get_registration_key()

      record = %Record{
        name: name,
        type: type,
        data: Map.put(RegistrationAuth.scrub_enrollment_ref(name, type, data), "registered_unsigned", true),
        created_at: System.system_time(:second),
        ttl: default_ttl(type),
        serial: System.system_time(:second),
        signature: nil,
        signer_public_key: nil
      }

      signed_record = Record.sign(record, server_priv)

      case Store.insert(signed_record) do
        :ok ->
          StructuredLog.info(:registration_accepted,
            name: name, type: type, mode: :unsigned)

          Audit.log(:registered, name, type, %{mode: :unsigned})

          # If this is a revocation, log revocation events and clean up indexes
          if type == :revoke do
            handle_revocation_side_effects(data, name)
          end

          <<0x06>>

        {:error, :stale_serial} ->
          bumped = %{record | serial: record.serial + 1}
          bumped_signed = Record.sign(bumped, server_priv)

          case Store.insert(bumped_signed) do
            :ok ->
              StructuredLog.info(:registration_accepted,
                name: name, type: type, mode: :unsigned)

              Audit.log(:updated, name, type, %{mode: :unsigned, note: "serial bumped"})

              # If this is a revocation, log revocation events and clean up indexes
              if type == :revoke do
                handle_revocation_side_effects(data, name)
              end

              <<0x06>>

            {:error, reason} ->
              StructuredLog.warn(:registration_rejected,
                name: name, reason: reason, mode: :unsigned)
              RegistrationError.encode(RegistrationError.from_internal(reason))
          end

        {:error, reason} ->
          StructuredLog.warn(:registration_rejected,
            name: name, reason: reason, mode: :unsigned)
          RegistrationError.encode(RegistrationError.from_internal(reason))
      end
    else
      {:error, reason} ->
        StructuredLog.warn(:registration_rejected,
          name: name, reason: reason, mode: :unsigned)
        RegistrationError.encode(RegistrationError.from_internal(reason))
    end
  end

  # ── Amplification Prevention ───────────────────────────────────────

  # Amplification prevention for unauthenticated queries.
  #
  # ZTLP-NS is NOT an open resolver — it's a private namespace server that
  # should be firewalled. Unlike DNS, names are long (32+ byte hex NodeIDs),
  # so the typical amplification factor is modest (~5x, vs DNS's 50x+).
  #
  # We apply truncation only when the amplification factor exceeds a
  # reasonable threshold (8x), which catches abuse while allowing normal
  # record responses through. Rate limiting (applied before this) is the
  # primary defense against reflection attacks.
  #
  # 0x05 pubkey queries are fully exempt — they require knowledge of a
  # valid 32-byte key and cannot be used for reflection by random scanners.

  # Amplification-truncation threshold is now sourced from
  # ZtlpNs.Config.amplification_threshold/0 (configurable via
  # ZTLP_NS_AMPLIFICATION_THRESHOLD) instead of this compile-time constant.

  defp maybe_truncate_reply(<<0x01, _::binary>>, reply, request_size) do
    threshold = ZtlpNs.Config.amplification_threshold()

    if byte_size(reply) > request_size * threshold do
      truncate_reply(reply, request_size * threshold)
    else
      reply
    end
  end

  defp maybe_truncate_reply(<<0x05, _::binary>>, reply, _request_size), do: reply
  defp maybe_truncate_reply(_request, reply, _request_size), do: reply

  defp truncate_reply(<<0x02, _rest::binary>> = reply, max_size) do
    # Only truncate "found" (0x02) responses — not-found/revoked/error are already small.
    # Response format: <<0x02, 0x01, truncated_data::binary>>
    # 0x01 in second byte = truncated flag (client should retry over TCP)
    available = max(max_size - 2, 0)
    truncated_data = binary_part(reply, 1, min(available, byte_size(reply) - 1))
    <<0x02, 0x01, truncated_data::binary>>
  end

  defp truncate_reply(reply, _max_size), do: reply

  # ── Helpers ────────────────────────────────────────────────────────

  # FED-3: Bounded concurrency for federated lookups.
  # Uses an ETS counter to track in-flight federated queries and returns
  # {:error, :concurrency_limit} immediately if the limit is reached.
  # Default limit: 50 concurrent federated lookups (below QuerySupervisor's 100 workers).
  @federated_max_concurrency 50

  defp with_concurrency_limit(fun) do
    table = :ztlp_ns_federated_concurrency

    if :ets.whereis(table) == :undefined do
      fun.()
    else
      # Atomically increment first so concurrent callers cannot race past the cap.
      new_count = :ets.update_counter(table, :count, {2, 1}, {:count, 0})

      if new_count > @federated_max_concurrency do
        :ets.update_counter(table, :count, {2, -1}, {:count, 0})
        {:error, :concurrency_limit}
      else
        try do
          fun.()
        after
          :ets.update_counter(table, :count, {2, -1}, {:count, 0})
        end
      end
    end
  end

  # SEC-63: pubkey lookup is served entirely by the maintained pubkey
  # index (Store.lookup_by_pubkey/1) — a miss returns not-found in O(1).
  # The former full-table fallback scan was removed: it turned every
  # missing-key query into an O(n) walk of the whole record table.
  # Records that predate the index are covered by the startup backfill
  # in Store (backfill_pubkey_index/0), so the index is complete before
  # any query is served.

  # ── Revocation Side Effects ──────────────────────────────────────────

  # SEC-59: Process the audit/index side effects of an accepted REVOKE.
  # Zone-scope enforcement happens BEFORE the record is stored, in
  # RegistrationAuth.check_revocation_targets/3 (called from
  # handle_authenticated_registration); by the time we get here every
  # target has already been validated, so this only logs and cleans up.
  defp handle_revocation_side_effects(data, revoke_record_name) do
    revoked_ids = Map.get(data, "revoked_ids") || Map.get(data, :revoked_ids) || []
    reason = Map.get(data, "reason") || Map.get(data, :reason) || "unspecified"

    Enum.each(revoked_ids, fn id ->
      Audit.log(:revoked, id, :revoke, %{
        reason: reason,
        revocation_record: revoke_record_name
      })

      # Clean up device-owner index for revoked devices
      cleanup_device_index(id)

      # Clean up group membership index for revoked users
      cleanup_group_index(id)
    end)
  end

  # Remove a revoked device from the device-owner index
  defp cleanup_device_index(device_name) do
    try do
      existing = :mnesia.dirty_match_object({:ztlp_ns_device_index, :_, device_name})
      Enum.each(existing, fn entry -> :mnesia.dirty_delete_object(entry) end)
    rescue
      _ -> :ok
    catch
      :exit, _ -> :ok
    end
  end

  # Remove a revoked user from all group membership indexes
  defp cleanup_group_index(user_name) do
    try do
      existing = :mnesia.dirty_match_object({:ztlp_ns_group_index, user_name, :_})
      Enum.each(existing, fn entry -> :mnesia.dirty_delete_object(entry) end)
    rescue
      _ -> :ok
    catch
      :exit, _ -> :ok
    end
  end

  # Validate type-specific record data fields
  # OPERATOR records (0x07) are authored by the NS itself (NSSET: the
  # signed list of name servers clients may trust). Nobody may register
  # one, or a zone admin could get the NS to sign a forged server list.
  defp reject_reserved_type(:operator), do: {:error, :reserved_type}
  defp reject_reserved_type(_type), do: :ok

  # SEC-59: gate REVOKE registrations on the signer's zone scope. Only
  # :revoke records are affected; every other type passes through. Targets
  # outside the signer's authority (pinned ZTLP_NS_ZONE_AUTHORITY entry or
  # registered delegation anchor) reject the whole registration with
  # :unauthorized (<<0xFF, 0x05>> on the wire).
  defp authorize_revocation_targets(pubkey, _name, :revoke, data) do
    revoked_ids = Map.get(data, "revoked_ids") || Map.get(data, :revoked_ids) || []
    pubkey_hex = Base.encode16(pubkey, case: :lower)

    case RegistrationAuth.check_revocation_targets(pubkey_hex, revoked_ids) do
      :ok -> :ok
      {:error, _} -> {:error, :unauthorized}
    end
  end

  defp authorize_revocation_targets(_pubkey, _name, _type, _data), do: :ok

  defp validate_record_data(:device, data), do: Record.validate_device(data)
  defp validate_record_data(:user, data), do: Record.validate_user(data)
  defp validate_record_data(:group, data), do: Record.validate_group(data)
  defp validate_record_data(_type, _data), do: :ok

  defp decode_data(data_bin) do
    case ZtlpNs.Cbor.decode(data_bin) do
      {:ok, data} -> {:ok, data}
      {:error, _} -> {:error, :invalid_data}
    end
  end

  # Default TTL per record type. Delegates to ZtlpNs.RecordDefaults so the
  # enrollment path (ZtlpNs.Enrollment.register_device/5) cannot drift from
  # the canonical table — see record_defaults.ex for the v0.33.0 history.
  defp default_ttl(type), do: ZtlpNs.RecordDefaults.default_ttl(type)

  # NS-anchored gateway trust: operators embed this PUBLIC key in enrollment
  # tokens (`ztlp admin enroll --ns-key <hex>`); it is the fleet's trust root
  # for NS answers. Logging the public half is safe.
  defp log_registration_public_key do
    case Application.get_env(:ztlp_ns, :registration_private_key) do
      nil ->
        :ok

      priv ->
        pub = ZtlpNs.Crypto.public_key_from_private(priv)
        Logger.info("[ztlp-ns] NS registration public key: #{Base.encode16(pub, case: :lower)}")
    end
  end

  # Persist registration signing key on startup.
  # Loads from file if configured, generates and saves if not found.
  defp ensure_registration_key do
    case Application.get_env(:ztlp_ns, :registration_private_key) do
      nil ->
        case ZtlpNs.Config.identity_key_file() do
          nil ->
            # No file configured — generate ephemeral key
            {_pub, priv} = ZtlpNs.Crypto.generate_keypair()
            Application.put_env(:ztlp_ns, :registration_private_key, priv)

          path ->
            case ZtlpNs.ComponentAuth.load_identity_from_file(path) do
              {:ok, {_pub, priv}} ->
                Application.put_env(:ztlp_ns, :registration_private_key, priv)

              {:error, :not_found} ->
                # Generate and persist
                keypair = {_pub, priv} = ZtlpNs.Crypto.generate_keypair()
                ZtlpNs.ComponentAuth.save_identity_to_file(path, keypair)
                Application.put_env(:ztlp_ns, :registration_private_key, priv)

              {:error, _reason} ->
                {_pub, priv} = ZtlpNs.Crypto.generate_keypair()
                Application.put_env(:ztlp_ns, :registration_private_key, priv)
            end
        end

      _priv ->
        :ok
    end
  end

  # The registration signing key is the Ed25519 keypair NS uses to sign
  # every record it stores (see Record.sign/2 call sites above). Gateways
  # verify these signatures against a configured trust anchor
  # (ZTLP_GATEWAY_TRUST_ANCHORS) before accepting ANY NS record — so this
  # key MUST be stable across restarts, or every gateway's trust anchor
  # goes stale the moment NS restarts and picks a new random key.
  #
  # NOTE: the actual persistence logic lives in ensure_registration_key/0
  # above, called once from init/1 before any registrations can arrive.
  # It already handles the file-based persist/load cycle via
  # ZtlpNs.ComponentAuth + ZtlpNs.Config.identity_key_file/0 — see that
  # function's default-path fix in Config.identity_key_file/0 (defaults to
  # <ca_data_dir>/registration_signing.key instead of nil/ephemeral, so a
  # fresh deployment persists a stable key without any extra env var).
  #
  # This function is just a cache read — by the time any registration
  # handler calls it, ensure_registration_key/0 has already populated
  # Application.env, so the `nil` branch below should never actually run
  # in practice. It's kept only as a defensive fallback.
  defp get_registration_key do
    case Application.get_env(:ztlp_ns, :registration_private_key) do
      nil ->
        Logger.warning(
          "[NS] registration_private_key was not set by ensure_registration_key/0 " <>
            "at startup — generating an ephemeral fallback key. This should not " <>
            "happen in normal operation; check NS startup logs for errors."
        )
        {_pub, priv} = Crypto.generate_keypair()
        Application.put_env(:ztlp_ns, :registration_private_key, priv)
        priv

      priv ->
        priv
    end
  end

  defp format_ip(ip) when is_tuple(ip), do: :inet.ntoa(ip) |> to_string()
  defp format_ip(ip), do: inspect(ip)

  # ── Endpoint Tracking Helpers ──────────────────────────────────────

  # Track the observed source address (learned endpoint) if EndpointStore is running
  defp maybe_track_learned(node_id, {ip, port, _socket}) do
    if Process.whereis(ZtlpNs.EndpointStore) do
      EndpointStore.record_endpoint(node_id, ip, port, :learned)
    end
  end

  defp maybe_track_learned(_node_id, nil), do: :ok

  # [CWE-284 irt-rwzo] Verify a PEER_ENDPOINTS/PUNCH_REPORT sender's
  # signed claim to own `node_id` before any EndpointStore write.
  # Delegates to ZtlpNs.EndpointAuth (Ed25519 sig check + strict
  # registered-record-match / TOFU-pin ownership policy). When
  # require_endpoint_auth? is disabled (dev/demo), skip verification
  # entirely and trust the claim -- matches require_registration_auth?'s
  # existing escape hatch pattern.
  defp authorize_endpoint_claim(operation, node_id, timestamp, sig, pubkey, reported_addrs) do
    if ZtlpNs.Config.require_endpoint_auth?() do
      EndpointAuth.verify_and_bind(operation, node_id, timestamp, sig, pubkey, reported_addrs)
    else
      :ok
    end
  end

  # Track source address during registration (extract NodeID from the record name)
  defp maybe_track_learned_from_registration(_name, nil), do: :ok
  defp maybe_track_learned_from_registration(_name, _source), do: :ok

  # Parse reported endpoints from a PEER_ENDPOINTS or PUNCH_REPORT request
  # and store them in the EndpointStore.
  #
  # Wire format for reported addrs:
  #   <<count::8, [<<family::8, addr::binary-4or16, port::16>>]*>>
  defp parse_and_track_reported(node_id, <<count::8, rest::binary>>) do
    parse_reported_addrs(node_id, rest, count)
  end

  defp parse_and_track_reported(_node_id, _rest), do: :ok

  defp parse_reported_addrs(_node_id, _data, 0), do: :ok

  # IPv4
  defp parse_reported_addrs(node_id, <<4::8, a::8, b::8, c::8, d::8, port::16, rest::binary>>, count) when count > 0 do
    if Process.whereis(ZtlpNs.EndpointStore) do
      EndpointStore.record_endpoint(node_id, {a, b, c, d}, port, :reported)
    end

    parse_reported_addrs(node_id, rest, count - 1)
  end

  # IPv6
  defp parse_reported_addrs(node_id, <<6::8, addr::binary-size(16), port::16, rest::binary>>, count) when count > 0 do
    if Process.whereis(ZtlpNs.EndpointStore) do
      <<a::16, b::16, c::16, d::16, e::16, f::16, g::16, h::16>> = addr
      EndpointStore.record_endpoint(node_id, {a, b, c, d, e, f, g, h}, port, :reported)
    end

    parse_reported_addrs(node_id, rest, count - 1)
  end

  defp parse_reported_addrs(_node_id, _data, _count), do: :ok

  # Send PUNCH_NOTIFY (0x0B) to the target node with the requester's endpoints.
  #
  # This tells the target: "hey, this peer wants to connect to you,
  # here are their endpoints — start punching!"
  #
  # Wire format:
  #   <<0x0B, requester_node_id::binary-16, endpoint_count::8,
  #     [<<addr_family::8, addr::binary-4or16, port::16>>]*>>
  defp maybe_send_punch_notify(target_node_id, requester_node_id, {_requester_ip, _requester_port, socket}) do
    # Find target's most recent learned address to send the notification to
    case EndpointStore.get_endpoints(target_node_id) do
      [] ->
        :ok

      endpoints ->
        # Prefer learned addresses over reported for sending notifications
        target_addr = pick_best_notify_addr(endpoints)

        if target_addr do
          # Get requester's endpoints to include in the notification
          requester_endpoints = EndpointStore.get_endpoints(requester_node_id)
          pkt = encode_punch_notify(requester_node_id, requester_endpoints)

          {ip, port} = target_addr
          :gen_udp.send(socket, ip, port, pkt)
        end
    end
  end

  defp maybe_send_punch_notify(_target, _requester, nil), do: :ok

  def pick_best_notify_addr(endpoints) do
    # Prefer learned addresses (more likely to reach through NAT)
    learned = Enum.filter(endpoints, fn {type, _ip, _port} -> type == :learned end)

    case learned do
      [{_type, ip, port} | _] -> {ip, port}
      [] ->
        case endpoints do
          [{_type, ip, port} | _] -> {ip, port}
          [] -> nil
        end
    end
  end

  # Encode PUNCH_NOTIFY packet
  defp encode_punch_notify(requester_node_id, endpoints) do
    # Deduplicate by {ip, port}
    unique = endpoints
    |> Enum.map(fn {_type, ip, port} -> {ip, port} end)
    |> Enum.uniq()

    count = min(length(unique), 255)
    addrs_bin = encode_addr_list(Enum.take(unique, count))

    <<0x0B, requester_node_id::binary-size(16), count::8, addrs_bin::binary>>
  end

  # Filter the EndpointStore set down to what we OFFER a requester as
  # standalone dial candidates in a PEER_ENDPOINTS response.
  #
  # == Why :learned must not be offered as a dial candidate (v0.35.2)
  #
  # `:learned` is the UDP SOURCE address NS observed on a control-plane packet
  # (PEER_ENDPOINTS / PUNCH_REPORT) the node sent us. For a node behind NAT
  # that emits those packets from an EPHEMERAL socket (e.g. a relay-routed
  # gateway whose listener binds 0.0.0.0 and whose NS keepalive uses a throwaway
  # 0.0.0.0:0 socket), that source is a transient outbound NAT mapping — NOT an
  # inbound listener. Offered as a dial target it is a phantom: it only ever
  # times out, and worse, it crowds the genuinely reachable candidates (the
  # node's :reported listener address and the relay backstop) out of the
  # operator's bounded parallel-dial race. This is the KELLYMANCINO-PC failure
  # (2026-06-15): NS served [reported LAN, learned srflx]; both dead; connect
  # only recovered via the client's post-race relay fallback.
  #
  # The fix: prefer :reported (addresses the node DELIBERATELY advertised as
  # reachable). Only fall back to :learned when there is NO reported endpoint —
  # i.e. a symmetric-NAT peer for which the observed source is the only hint we
  # have, and coordinated simultaneous-open (PUNCH_NOTIFY, which still sees the
  # full set) is the intended path. This keeps hole punching working for the
  # cases that need srflx while ending the phantom-candidate poisoning for
  # relay-routed gateways.
  #
  # Gated by ZtlpNs.Config.peer_endpoints_prefer_reported?/0 (default true) so
  # the legacy "return everything" behavior can be restored at runtime if a
  # deployment depends on it.
  @spec response_endpoints([{EndpointStore.endpoint_type(), :inet.ip_address(), :inet.port_number()}]) ::
          [{EndpointStore.endpoint_type(), :inet.ip_address(), :inet.port_number()}]
  def response_endpoints(endpoints) do
    if ZtlpNs.Config.peer_endpoints_prefer_reported?() do
      reported = Enum.filter(endpoints, fn {type, _ip, _port} -> type == :reported end)

      case reported do
        [] -> endpoints
        _ -> reported
      end
    else
      endpoints
    end
  end

  # Encode PEER_ENDPOINTS response
  defp encode_peer_endpoints_response(endpoints) do
    unique = endpoints
    |> Enum.map(fn {_type, ip, port} -> {ip, port} end)
    |> Enum.uniq()

    count = min(length(unique), 255)
    addrs_bin = encode_addr_list(Enum.take(unique, count))

    <<0x0A, count::8, addrs_bin::binary>>
  end

  # Encode LIST_RELAYS (0x0D) response.
  #
  # Accepts a list of relay maps shaped like:
  #   %{addr: {ip_tuple, port}, region: binary}
  # where ip_tuple is either a 4-tuple (IPv4) or 8-tuple (IPv6).
  #
  # Caps the list at 32 entries (MAX_LIST_RELAYS_COUNT) per response.
  defp encode_list_relays_response(relays) when is_list(relays) do
    capped = Enum.take(relays, 32)
    count = length(capped)

    body =
      Enum.reduce(capped, <<>>, fn %{addr: {ip, port}, region: region}, acc ->
        addr_bin = encode_addr(ip, port)
        region_bin = if is_binary(region), do: region, else: to_string(region)
        region_len = byte_size(region_bin)
        acc <> addr_bin <> <<region_len::8, region_bin::binary>>
      end)

    <<0x0D, count::8, body::binary>>
  end

  defp encode_addr_list(addrs) do
    Enum.reduce(addrs, <<>>, fn {ip, port}, acc ->
      acc <> encode_addr(ip, port)
    end)
  end

  defp encode_addr({a, b, c, d}, port) do
    <<4::8, a::8, b::8, c::8, d::8, port::16>>
  end

  defp encode_addr({a, b, c, d, e, f, g, h}, port) do
    <<6::8, a::16, b::16, c::16, d::16, e::16, f::16, g::16, h::16, port::16>>
  end
end
