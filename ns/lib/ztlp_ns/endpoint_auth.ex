defmodule ZtlpNs.EndpointAuth do
  @moduledoc """
  Ed25519 authentication for PEER_ENDPOINTS (0x0A) and PUNCH_REPORT
  (0x0C) endpoint-tracking requests.

  ## Background (irt-rwzo)

  The 0x0A and 0x0C UDP handlers accept a `requester_node_id`/`node_id`
  directly from the packet with zero authentication. Any UDP sender can
  claim to BE any node_id, and `ZtlpNs.Server` will happily associate
  the sender's source address (and any endpoints it claims) with that
  node_id in `ZtlpNs.EndpointStore` -- poisoning where future
  PUNCH_NOTIFY coordination gets sent for that victim node_id
  (endpoint-store poisoning / hole-punch hijack; CWE-284).

  The Rust client side (`proto/src/punch.rs`) was already fixed to send
  an Ed25519 signature + timestamp + verifying key alongside every
  PEER_ENDPOINTS/PUNCH_REPORT request (see `encode_peer_endpoints_request`
  and `encode_punch_report`). This module implements the NS-side half:
  verifying that signature AND deciding when a pubkey is allowed to
  speak for a given node_id.

  ## Why signature verification alone is not enough

  A signature over `node_id || timestamp` proves the sender controls
  the *signing key they supplied in the packet* -- it does NOT prove
  that key is the LEGITIMATE key for that node_id. Nothing stops an
  attacker from generating a fresh throwaway Ed25519 key and
  self-signing a false claim about a victim's real node_id. The
  signature check is necessary (rules out passive/blind spoofing where
  the attacker doesn't even control a valid keypair) but not sufficient
  on its own.

  ## Policy: strict-if-registered, TOFU otherwise

  1. **If a KEY or DEVICE record already exists** binding this node_id
     to a registered public key (via the normal, already-authenticated
     0x09 registration path -- Ed25519-signed, zone-authorized), the
     claimed pubkey in this endpoint request MUST match the registered
     one exactly. Any mismatch is rejected -- this is the case that
     actually matters: it stops an attacker from hijacking a REAL,
     already-enrolled node's hole-punch coordination.

  2. **If no such record exists yet** (the node hasn't completed
     enrollment/registration, but wants to start NAT-punching in
     parallel -- a real, supported flow in this codebase), NS pins the
     first pubkey it sees for that node_id in a small in-memory table
     (Trust-On-First-Use, like SSH host keys). Subsequent claims for
     the same node_id must use the same pinned key; a mismatch is
     rejected. This doesn't cryptographically prove the FIRST claimant
     was legitimate, but it closes the practical race window and
     prevents a second attacker from later hijacking a
     pre-registration node's coordination out from under the real
     owner, without blocking the documented parallel enroll+punch flow.

  Pins are soft state (ETS, not Mnesia) -- they exist only to prevent
  mid-flight hijacking during a punch session, not as a durable trust
  anchor. They expire independently of any TTL here; a restart clears
  them, which is fine because a genuinely enrolled node re-pins itself
  (or better, graduates to the strict registered-record path) on its
  next request.
  """

  require Logger
  alias ZtlpNs.{Crypto, Record, Store}

  @pin_table :ztlp_ns_endpoint_auth_pins
  @replay_table :ztlp_ns_endpoint_auth_replay

  # How far the claimed timestamp may drift from NS's clock (replay
  # protection). Generous enough for real clock skew across a WAN
  # deployment, tight enough that a captured packet can't be replayed
  # hours/days later to re-poison a node_id's endpoint entry.
  @max_skew_seconds 120

  # Hard upper bound on replay-table entries. Time-based pruning removes
  # entries once their timestamp leaves the accepted window; this bound is
  # the backstop against pathological growth (invalid-claim floods, clock
  # anomalies) — see enforce_replay_size_bound/0.
  @replay_table_max_entries 100_000

  @doc """
  Initialize the pin table. Called once at application startup,
  mirroring `ZtlpNs.RegistrationAuth.init_rate_limit/0`. No-op if the
  table already exists (e.g. tests that restart components).
  """
  @spec init() :: :ok
  def init do
    if :ets.whereis(@pin_table) == :undefined do
      :ets.new(@pin_table, [:named_table, :set, :public, write_concurrency: true])
    end

    if :ets.whereis(@replay_table) == :undefined do
      :ets.new(@replay_table, [:named_table, :set, :public, write_concurrency: true])
    end

    :ok
  end

  @doc """
  Verify that `pubkey` is authorized to make endpoint claims for
  `node_id`, given a signature over `node_id || timestamp`.

  Returns `:ok` or `{:error, reason}` where reason is one of:
  `:stale_timestamp`, `:invalid_signature`, `:not_key_owner`,
  `:pubkey_mismatch`.
  """
  @spec verify_and_bind(0x0A | 0x0C, binary(), non_neg_integer(), binary(), binary(), binary()) ::
          :ok | {:error, atom()}
  def verify_and_bind(operation, node_id, timestamp, sig, pubkey, reported_wire)
      when operation in [0x0A, 0x0C] and is_binary(node_id) and byte_size(node_id) == 16 and
             is_integer(timestamp) and is_binary(sig) and is_binary(pubkey) and
             is_binary(reported_wire) do
    with :ok <- check_timestamp(timestamp),
         :ok <- check_signature(operation, node_id, timestamp, sig, pubkey, reported_wire),
         :ok <- check_ownership(node_id, pubkey),
         :ok <- check_replay(node_id, timestamp, operation) do
      :ok
    end
  end

  def verify_and_bind(_operation, _node_id, _timestamp, _sig, _pubkey, _reported_wire),
    do: {:error, :malformed}

  @doc """
  Clear all pins and replay state (used in tests).
  """
  @spec clear_pins() :: :ok
  def clear_pins do
    if :ets.whereis(@pin_table) != :undefined do
      :ets.delete_all_objects(@pin_table)
    end

    if :ets.whereis(@replay_table) != :undefined do
      :ets.delete_all_objects(@replay_table)
    end

    :ok
  end

  # ── Internal ───────────────────────────────────────────────────────

  defp check_timestamp(timestamp) do
    now = System.system_time(:second)

    if abs(now - timestamp) <= @max_skew_seconds do
      :ok
    else
      {:error, :stale_timestamp}
    end
  end

  defp check_signature(operation, node_id, timestamp, sig, pubkey, reported_wire) do
    # [SEC-165][CR-156][LOW] Bind the endpoint operation, node_id, timestamp, and all
    # reported addresses to the signed authorization.
    message = endpoint_action_message(operation, node_id, timestamp, reported_wire)

    if Crypto.verify(message, sig, pubkey) do
      :ok
    else
      {:error, :invalid_signature}
    end
  end

  # Strict path: a KEY/DEVICE record already binds this node_id to a
  # registered pubkey -- the claimed pubkey MUST match it exactly.
  #
  # TOFU path: no such record exists yet -- pin the first pubkey seen
  # for this node_id, or verify against an existing pin.
  defp check_ownership(node_id, pubkey) do
    case find_registered_pubkey(node_id) do
      {:ok, registered_pubkey} ->
        if registered_pubkey == pubkey do
          :ok
        else
          {:error, :not_key_owner}
        end

      :not_registered ->
        check_or_set_pin(node_id, pubkey)

      # A revoked node_id must never be routed to the TOFU pin path — that
      # would let a revoked node keep claiming endpoint ownership. Reject.
      {:error, :revoked} ->
        {:error, :not_key_owner}
    end
  end

  defp check_or_set_pin(node_id, pubkey) do
    case :ets.lookup(@pin_table, node_id) do
      [{^node_id, ^pubkey}] ->
        :ok

      [{^node_id, _other_pubkey}] ->
        {:error, :pubkey_mismatch}

      [] ->
        # First claim for this node_id -- pin it (TOFU).
        :ets.insert_new(@pin_table, {node_id, pubkey})
        # insert_new races benignly: if another request won the race
        # with a DIFFERENT pubkey, re-check rather than silently
        # trusting our own losing insert.
        case :ets.lookup(@pin_table, node_id) do
          [{^node_id, ^pubkey}] -> :ok
          [{^node_id, _other}] -> {:error, :pubkey_mismatch}
        end
    end
  end

  @doc false
  def endpoint_action_message(operation, node_id, timestamp, reported_wire)
      when operation in [0x0A, 0x0C] and is_binary(reported_wire) do
    # [SEC-165] Bind the endpoint operation, node_id, timestamp, and the complete
    # reported-address payload (wire format: count byte followed by entries) to the
    # signed authorization. The wire payload is signed verbatim so an observed
    # authorization cannot be reused to store different addresses.
    <<operation::8, node_id::binary-size(16), timestamp::unsigned-big-64,
      byte_size(reported_wire)::unsigned-big-16>> <> reported_wire
  end

  @doc false
  def check_replay(node_id, timestamp, operation) do
    # Include operation in the replay key so PEER_ENDPOINTS (0x0A) and
    # PUNCH_REPORT (0x0C) can legitimately occur in the same second without
    # the second request being rejected as a replay. Both operations share
    # the same timestamp granularity (whole seconds), but they are distinct
    # signed actions with different semantics (address updates vs punch reports).
    key = {node_id, timestamp, operation}

    case :ets.insert_new(@replay_table, {key, true}) do
      true -> :ok
      false -> {:error, :replay_detected}
    end
  end

  # ── Replay table pruning (SEC-165/SEC-166 CR-156/CR-158) ──────────
  #
  # Replay entries are keyed {node_id, timestamp}. Once the timestamp is
  # older than @max_skew_seconds it can never pass check_timestamp/1
  # again, so the entry is dead weight. This function removes those
  # stale entries. Called periodically by the Store's maintenance timer.

  @doc """
  Prune replay entries whose timestamps are outside the accepted skew window.

  Called periodically by the Store's maintenance timer. Returns the number
  of entries removed.
  """
  @spec prune_replay_entries() :: non_neg_integer()
  def prune_replay_entries do
    now = System.system_time(:second)
    cutoff = now - @max_skew_seconds

    if :ets.whereis(@replay_table) == :undefined do
      0
    else
      :ets.safe_fixtable(@replay_table, true)

      removed =
        try do
          # Match {{node_id, timestamp, operation}, _value} where timestamp < cutoff.
          :ets.select_delete(@replay_table, [
            {{{:'$1', :'$2', :'$3'}, :_}, [{:<, :'$2', cutoff}], [true]}
          ])
        after
          :ets.safe_fixtable(@replay_table, false)
        end

      removed + enforce_replay_size_bound()
    end
  end

  # Hard size bound on the replay table. If time-based pruning still leaves
  # more than @replay_table_max_entries entries, delete the oldest half by
  # timestamp. Those entries are outside (or near the edge of) the accepted
  # timestamp window and cannot be replayed anyway — dropping them trades a
  # theoretical same-second replay window for bounded memory (CR-156 review:
  # "expiry cleanup tied to the accepted timestamp window AND a size bound").
  defp enforce_replay_size_bound do
    size = :ets.info(@replay_table, :size)

    if size > @replay_table_max_entries do
      :ets.safe_fixtable(@replay_table, true)

      try do
        # Collect timestamps, find the median, delete everything older.
        timestamps =
          @replay_table
          |> :ets.tab2list()
          |> Enum.map(fn {{_node_id, ts, _operation}, _value} -> ts end)
          |> Enum.sort()

        delete_before = Enum.at(timestamps, div(length(timestamps), 2))

        :ets.select_delete(@replay_table, [
          {{{:'$1', :'$2', :'$3'}, :_}, [{:<, :'$2', delete_before}], [true]}
        ])
      after
        :ets.safe_fixtable(@replay_table, false)
      end
    else
      0
    end
  end

  defp find_registered_pubkey(node_id) do
    node_id_hex = Base.encode16(node_id, case: :lower)

    case Store.lookup_by_node_id(node_id_hex) do
      {:ok, _type, record} ->
        case record_pubkey_hex(record) do
          nil -> :not_registered
          pubkey_hex -> {:ok, decode_pubkey_hex(pubkey_hex)}
        end

      :not_found ->
        :not_registered

      # A revoked node_id should not be treated as "unregistered" (which
      # would open the TOFU pin path); reject the claim instead.
      {:error, :revoked} ->
        {:error, :revoked}
    end
  end

  defp record_pubkey_hex(%Record{data: data}) do
    Map.get(data, "public_key") || Map.get(data, :public_key)
  end

  defp decode_pubkey_hex(hex) do
    case Base.decode16(hex, case: :mixed) do
      {:ok, bin} -> bin
      :error -> <<>>
    end
  end
end
