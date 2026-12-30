defmodule ZtlpNs.RegistrationAuth do
  @moduledoc """
  Zone authorization logic for ZTLP-NS registrations.

  Verifies that a registration request is authorized:

  1. **Signature verification** — The registrant must provide an Ed25519
     signature over the canonical record form, verified against their pubkey.

  2. **Zone authorization** — The registrant's pubkey must be authorized
     for the target zone. Three paths:
     - Zone authority key (direct zone ownership)
     - Delegated key (signed by zone authority)
     - Self-registration (node updating its own KEY/SVC record)

  3. **Revocation check** — The NodeID in the record data must not be
     revoked.

  ## Security Rationale

  Without registration auth, anyone can register any name in any zone.
  This module enforces that only authorized keys can write to a zone,
  preventing namespace squatting and identity spoofing.
  """

  alias ZtlpNs.{Record, Store, Zone}

  @rate_limit_table :ztlp_ns_registration_rate_limit
  # 60 seconds. v0.33.0 dropped this from 3600s to 60s to break the
  # interaction with the device-record TTL: when both windows were equal
  # at 3600s, a Mac coming online ~50min after enrollment would have its
  # refresh REJECTED as rate-limited *while* its record was about to be
  # purged, leaving a dead zone where the device was unreachable by name
  # even though it was online and had a valid identity. 60s preserves the
  # anti-flood goal (no rapid churn) while letting legitimate half-TTL
  # refreshes succeed.
  @rate_limit_window 60

  @doc """
  Initialize the rate-limiting ETS table.

  Called once during application startup. If the table already exists
  (e.g., in tests that restart components), this is a no-op.
  """
  @spec init_rate_limit() :: :ok
  def init_rate_limit do
    if :ets.whereis(@rate_limit_table) == :undefined do
      :ets.new(@rate_limit_table, [:named_table, :set, :public, write_concurrency: true])
    end
    :ok
  end

  @doc """
  Check rate limiting for identity registration.

  Enforces max 1 registration per `{name, type}` per window to prevent
  key-rotation abuse and churn. Zone authorities (admins) bypass this limit.

  The key is `{name, type}` (2026-10-05), not bare `name`: a self-registering
  gateway publishes KEY then SVC for the same name back to back, and keying
  on name alone rejected the SVC (the dialable record) on every boot and
  heartbeat. KEY and SVC are different records; same-record churn is still
  limited.

  Returns `:ok` or `{:error, :rate_limited}`.
  """
  @spec check_rate_limit(String.t(), atom(), binary()) :: :ok | {:error, :rate_limited}
  def check_rate_limit(name, type, pubkey) when is_atom(type) do
    # Zone authorities bypass rate limiting. Keyed on the canonical name so a
    # case change ("A.zone" vs "a.zone") is the same record, as in the Store.
    name = canonical(name)
    pubkey_hex = Base.encode16(pubkey, case: :lower)
    case check_zone_authority(pubkey_hex, name) do
      :ok -> :ok
      {:error, _} -> do_check_rate_limit({name, type})
    end
  end

  @doc "Legacy 2-arity form; equivalent to `check_rate_limit(name, :key, pubkey)`."
  @spec check_rate_limit(String.t(), binary()) :: :ok | {:error, :rate_limited}
  def check_rate_limit(name, pubkey) when is_binary(pubkey) do
    check_rate_limit(name, :key, pubkey)
  end

  defp do_check_rate_limit(key) do
    # Verify the ETS table actually exists before using it
    case :ets.whereis(@rate_limit_table) do
      :undefined -> 
        # Create it dynamically if missing (helpful for tests that bypass app startup)
        try do
          init_rate_limit()
        rescue
          ArgumentError -> :ok
        end
      _ -> :ok
    end

    now = System.system_time(:second)

    case :ets.lookup(@rate_limit_table, key) do
      [{^key, last_registered_at}] ->
        if now - last_registered_at < @rate_limit_window do
          {:error, :rate_limited}
        else
          :ets.insert(@rate_limit_table, {key, now})
          :ok
        end

      [] ->
        :ets.insert(@rate_limit_table, {key, now})
        :ok
    end
  end

  @doc """
  Check if a name has been revoked before allowing re-registration.

  Revoked entities cannot re-register. Returns `:ok` or `{:error, :revoked}`.
  """
  @spec check_name_revocation(String.t()) :: :ok | {:error, :revoked}
  def check_name_revocation(name) do
    if Store.revoked?(name) do
      {:error, :revoked}
    else
      :ok
    end
  end

  @doc """
  Verify an Ed25519 signature over the canonical form of a record.

  The canonical form is: type_byte + name + type + data (CBOR encoded),
  matching the format produced by `Record.serialize/1` but without
  timestamps (since the registrant doesn't set those).

  For registration, the canonical form signed by the client is:
  `<<type_byte::8, name_len::16, name::binary, data_binary::binary>>`

  Returns `:ok` or `{:error, :invalid_signature}`.
  """
  @spec verify_signature(binary(), binary(), binary()) :: :ok | {:error, :invalid_signature}
  def verify_signature(canonical, signature, pubkey) do
    if ZtlpNs.Crypto.verify(canonical, signature, pubkey) do
      :ok
    else
      {:error, :invalid_signature}
    end
  end

  @doc """
  Build the canonical form that the registrant signs.

  This is the data portion of the registration message that the
  signature covers: type_byte + name + CBOR-encoded data.
  """
  @spec build_canonical(String.t(), atom(), binary()) :: binary()
  def build_canonical(name, type, data_bin) do
    type_byte = Record.type_to_byte(type)
    name_len = byte_size(name)
    <<type_byte::8, name_len::16, name::binary, data_bin::binary>>
  end

  @doc """
  Check if the registrant's pubkey is authorized for the target zone.

  Authorization paths (checked in order):
  1. **Zone authority** — pubkey matches a KEY record with `delegation: true`
     for the zone (or any parent zone up to root)
  2. **Self-registration** — for KEY/SVC records, the registrant's pubkey
     matches the `public_key` in the record data (node updating itself)

  Returns `:ok` or `{:error, reason}`.
  """
  @spec authorize(binary(), String.t(), atom(), map()) :: :ok | {:error, atom()}
  def authorize(pubkey, name, type, data) do
    pubkey_hex = Base.encode16(pubkey, case: :lower)
    # Names are case-insensitive: the Store keys records by the canonical
    # (lowercase) name, so authority pins, anchors and the zone hierarchy must
    # be compared in that form too. Otherwise "x.EXAMPLE.ZTLP" would miss a
    # pin on "example.ztlp", count as ungoverned under closed registration and
    # then be stored as "x.example.ztlp". The signature was already verified
    # over the original bytes by the caller.
    name = canonical(name)

    # Path 1: Check if pubkey is a zone authority (delegation key) for this zone
    case check_zone_authority(pubkey_hex, name) do
      :ok ->
        :ok

      {:error, :not_zone_authority} ->
        # Closed registration: who may CREATE names (see Config.closed_registration?/0)
        with :ok <- check_closed_registration(pubkey_hex, name, type, data) do
          # Path 2: Self-registration — node updating its own KEY or SVC record
          case check_self_registration(pubkey_hex, name, type, data) do
            :ok -> :ok
            {:error, _} -> {:error, :unauthorized}
          end
        end
    end
  end

  @doc """
  SEC-59: Authorize a REVOKE registration against the signer's zone scope.

  A revocation may only retire identities the signer is authoritative for —
  otherwise any validly-signed registration could revoke another zone's
  names. Each target id is checked in turn:

  - **Name targets** (containing a dot, possibly `user@host` form): the
    target must fall inside a zone the signer is authoritative for, either
    a pinned authority (`ZTLP_NS_ZONE_AUTHORITY=zone=hex,...`) or a
    registered delegation anchor (a KEY record with `delegation: true` in
    the target's zone hierarchy).
  - **NodeID targets** (no dot): resolved through the node_id index to the
    registered record, and the signer must be authoritative for that
    record's name. Unresolvable NodeIDs are rejected — they cannot be
    proven in-scope.
  """
  @spec check_revocation_targets(String.t(), [String.t()]) ::
          :ok | {:error, :revocation_target_outside_zone_scope}
  def check_revocation_targets(pubkey_hex, revoked_ids)
      when is_binary(pubkey_hex) and is_list(revoked_ids) do
    Enum.reduce_while(revoked_ids, :ok, fn id, :ok ->
      case revoke_target_in_scope?(pubkey_hex, id) do
        true -> {:cont, :ok}
        false -> {:halt, {:error, :revocation_target_outside_zone_scope}}
      end
    end)
  end

  @doc """
  SEC-60: May `pubkey_hex` (re)publish the relay record at `name`?

  Replacing an existing relay record requires owning the KEY record at that
  name (or being a zone authority for it); a fresh relay registration is
  allowed once the caller's signature has been verified.
  """
  @spec relay_registration_allowed?(String.t(), String.t()) :: boolean()
  def relay_registration_allowed?(pubkey_hex, name)
      when is_binary(pubkey_hex) and is_binary(name) do
    case check_self_registration(pubkey_hex, name, :relay, %{}) do
      :ok -> true
      {:error, _} -> false
    end
  end

  # Closed registration (opt-in). Owners refreshing their own records pass
  # through to the normal self-registration checks; creating a name in a
  # governed zone, or any delegation, needs an authority (path 1).
  defp check_closed_registration(pubkey_hex, name, type, data) do
    if ZtlpNs.Config.closed_registration?() do
      existing =
        case Store.lookup(name, type) do
          {:ok, record} -> record
          _ -> nil
        end

      cond do
        delegation?(data) and not delegation_owner?(existing, pubkey_hex) ->
          {:error, :unauthorized}

        existing == nil and type in [:key, :device, :user] and governed?(name) ->
          {:error, :unauthorized}

        true ->
          :ok
      end
    else
      :ok
    end
  end

  defp delegation?(data), do: (Map.get(data, "delegation") || Map.get(data, :delegation)) == true

  # Refreshing an existing delegation record you already own; never creating one
  # or promoting an ordinary record into one.
  defp delegation_owner?(nil, _pubkey_hex), do: false

  defp delegation_owner?(existing, pubkey_hex) do
    delegation?(existing.data) and record_public_key(existing.data) == pubkey_hex
  end

  defp record_public_key(data), do: Map.get(data, "public_key") || Map.get(data, :public_key)

  # A name is governed when it, or a zone above it, has a pinned authority or
  # an anchor record.
  defp governed?(name) do
    name = canonical(name)
    pinned = ZtlpNs.Config.zone_authorities()

    Enum.any?([name | zone_hierarchy(name)], fn zone ->
      Map.has_key?(pinned, zone) or
        case Store.lookup(zone, :key) do
          {:ok, record} -> delegation?(record.data)
          _ -> false
        end
    end)
  end

  @doc """
  TTL for a registration of `{name, type}`: a refresh never shortens the
  record's remaining life. Records the zone authority pre-registered with a
  permanent (0) or long TTL keep it when their owner refreshes them, so a
  gateway that was offline longer than the default TTL still owns its name.
  """
  @spec refresh_ttl(String.t(), atom(), non_neg_integer()) :: non_neg_integer()
  def refresh_ttl(name, type, default) do
    case Store.lookup(name, type) do
      {:ok, %{ttl: 0}} ->
        0

      {:ok, %{created_at: created_at, ttl: ttl}} ->
        max(default, created_at + ttl - System.system_time(:second))

      _ ->
        default
    end
  end

  @doc """
  Check key overwrite protection.

  For DEVICE and USER records, reject registration if the name already
  exists with a different public key — unless the registrant is a zone
  authority (admin with overwrite privileges).

  Returns `:ok` or `{:error, :key_overwrite_rejected}`.
  """
  @spec check_key_overwrite(binary(), String.t(), atom(), map()) :: :ok | {:error, :key_overwrite_rejected}
  def check_key_overwrite(pubkey, name, type, data) when type in [:device, :user] do
    pubkey_hex = Base.encode16(pubkey, case: :lower)
    new_pubkey = Map.get(data, "public_key") || Map.get(data, :public_key)

    case Store.lookup(name, type) do
      {:ok, existing_record} ->
        existing_pubkey = Map.get(existing_record.data, "public_key") || Map.get(existing_record.data, :public_key)

        if existing_pubkey == new_pubkey do
          # Same key — this is an update, allow it
          :ok
        else
          # Different key — check if registrant is a zone authority
          case check_zone_authority(pubkey_hex, name) do
            :ok -> :ok  # Zone admin can overwrite
            {:error, _} -> {:error, :key_overwrite_rejected}
          end
        end

      _ ->
        # No existing record — no overwrite concern
        :ok
    end
  end

  def check_key_overwrite(_pubkey, _name, _type, _data), do: :ok

  @doc """
  Is this KEY registration an ENROLLED device checking in?

  True only when a live KEY record for `name` already exists that was written
  by the ENROLL path with a `signing_public_key`, the registrant signed with
  exactly that key, and the new data keeps the record's tunnel key
  (`public_key`), `node_id` and `signing_public_key` unchanged. Such a
  check-in is authorized as self-registration and gets the enrolled-device
  TTL (`ZtlpNs.RecordDefaults.enrolled_device_ttl/0`), restarting the
  device's one-year window. A brand-new name never qualifies, so nobody can
  claim a fresh name for a year by adding a `signing_public_key` field.
  """
  @spec enrolled_refresh?(binary(), String.t(), atom(), map()) :: boolean()
  def enrolled_refresh?(pubkey, name, :key, data) when is_binary(pubkey) do
    pubkey_hex = Base.encode16(pubkey, case: :lower)

    case Store.lookup(name, :key) do
      {:ok, existing} -> enrolled_refresh_match?(existing, pubkey_hex, data)
      _ -> false
    end
  end

  def enrolled_refresh?(_pubkey, _name, _type, _data), do: false

  @doc """
  `data` as it may be stored by a signed (or unsigned) registration of `{name, type}`.

  `enrollment_ref` is written only by the NS enrollment path
  (`ZtlpNs.Enrollment`), so any value the registrant sent is dropped. A KEY
  re-registered for the SAME key (`public_key` unchanged: an enrolled
  device's check-in, a gateway refreshing its reservation) keeps the existing
  record's `enrollment_ref`, `assurance`, and `key_source`; the registrant never sends them, so without this a
  refresh would erase them. A record rewritten for a different key gets none.

  HW-11 (v0.43+): KEY records also strip ALL client-supplied `attestation_*` keys
  and, when `enrolled_refresh?: true`, carry forward the server-verified `attestation_*`
  fields (`attestation_verified`, `attestation_pending`, `attestation_serial`,
  `attestation_touch_policy`, `attestation_pin_policy`, `attestation_firmware`,
  `attestation_slot`, `attestation_leaf`, `attestation_intermediate`) from the
  existing record. Without this, an enrolled device's hourly signed check-in
  after a successful attestation upload would erase the verified evidence.
  """
  @spec scrub_enrollment_ref(String.t(), atom(), map(), keyword()) :: map()
  def scrub_enrollment_ref(name, type, data, opts \\ []) do
    enrolled_refresh? = Keyword.get(opts, :enrolled_refresh?, false)

    data =
      data
      |> Map.delete("enrollment_ref")
      |> Map.delete(:enrollment_ref)

    # Assurance and key_source scrubbing only applies to KEY records
    if type == :key do
      incoming_presence =
        Map.get(data, "presence_public_key") || Map.get(data, :presence_public_key)

      # HW-11: Strip all client-supplied attestation_* keys from the registrant's payload.
      data =
        data
        |> Map.delete("assurance")
        |> Map.delete(:assurance)
        |> Map.delete("key_source")
        |> Map.delete(:key_source)
        |> Map.delete("presence_public_key")
        |> Map.delete(:presence_public_key)
        |> strip_attestation_fields()

      with {:ok, existing} <- Store.lookup(name, :key),
           true <- same_field?(existing.data, data, "public_key") do
        data = maybe_preserve_field(data, existing.data, "enrollment_ref")
        data = maybe_preserve_field(data, existing.data, "assurance")
        data = maybe_preserve_field(data, existing.data, "key_source")

        # HW-11: When an enrolled device checks in, preserve all server-verified
        # attestation_* fields from the existing record.
        data =
          if enrolled_refresh? do
            preserve_attestation_fields(data, existing.data)
          else
            data
          end

        case Map.get(existing.data, "presence_public_key") do
          nil ->
            # Authenticated one-time upgrade path for existing hardware-enrolled
            # devices: ONLY allow installing the first presence_public_key when
            # the request was authenticated by the device's own enrolled Ed25519
            # signing key (`enrolled_refresh?: true`), the existing record is
            # hardware-backed, and the point lies on NIST P-256. Never allow
            # unsigned callers or zone registrars to bind a device's first key.
            if enrolled_refresh? and
                 hardware_assurance?(Map.get(existing.data, "assurance")) and
                 valid_p256_sec1_hex?(incoming_presence) do
              Map.put(data, "presence_public_key", String.downcase(incoming_presence))
            else
              data
            end

          existing_pk ->
            Map.put(data, "presence_public_key", existing_pk)
        end
      else
        _ -> data
      end
    else
      data
    end
  end

  # HW-11: Delete all attestation_* keys from a map (string or atom keys).
  defp strip_attestation_fields(data) do
    attestation_keys = ~w(attestation_verified attestation_pending attestation_serial
                          attestation_touch_policy attestation_pin_policy attestation_firmware
                          attestation_slot attestation_leaf attestation_intermediate)

    Enum.reduce(attestation_keys, data, fn key, acc ->
      acc
      |> Map.delete(key)
      |> Map.delete(String.to_atom(key))
    end)
  end

  # HW-11: Carry forward all server-verified attestation_* fields from existing to new data.
  defp preserve_attestation_fields(new_data, existing_data) do
    attestation_keys = ~w(attestation_verified attestation_pending attestation_serial
                          attestation_touch_policy attestation_pin_policy attestation_firmware
                          attestation_slot attestation_leaf attestation_intermediate)

    Enum.reduce(attestation_keys, new_data, fn key, acc ->
      case Map.get(existing_data, key) do
        nil -> acc
        value -> Map.put(acc, key, value)
      end
    end)
  end

  @hardware_assurances ~w(hardware tpm secure_enclave yubikey fido2 hardware-attested)
  @p256_p 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
  @p256_b 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B

  defp hardware_assurance?(ass) when is_binary(ass), do: ass in @hardware_assurances
  defp hardware_assurance?(_), do: false

  defp valid_p256_sec1_hex?(hex_str) when is_binary(hex_str) and byte_size(hex_str) == 130 do
    case Base.decode16(hex_str, case: :mixed) do
      {:ok, <<0x04, x_bin::binary-size(32), y_bin::binary-size(32)>>} ->
        x = :binary.decode_unsigned(x_bin, :big)
        y = :binary.decode_unsigned(y_bin, :big)

        if x > 0 and x < @p256_p and y > 0 and y < @p256_p do
          lhs = rem(y * y, @p256_p)
          rhs_raw = rem(x * x * x - 3 * x + @p256_b, @p256_p)
          rhs = if rhs_raw < 0, do: rhs_raw + @p256_p, else: rhs_raw
          lhs == rhs
        else
          false
        end

      _ ->
        false
    end
  end

  defp valid_p256_sec1_hex?(_), do: false

  defp maybe_preserve_field(data, existing_data, field_name) do
    case Map.get(existing_data, field_name) do
      nil -> data
      value -> Map.put(data, field_name, value)
    end
  end

  @doc """
  True when an existing hardware-backed `:key` record has no `presence_public_key`
  yet and the incoming check-in carries a valid P-256 SEC1 `presence_public_key`
  that should be persisted rather than skipped as an unchanged duplicate.
  """
  @spec pending_presence_upgrade?(String.t(), atom(), map()) :: boolean()
  def pending_presence_upgrade?(name, :key, data) when is_map(data) do
    incoming_presence =
      Map.get(data, "presence_public_key") || Map.get(data, :presence_public_key)

    with true <- valid_p256_sec1_hex?(incoming_presence),
         {:ok, existing} <- Store.lookup(name, :key),
         nil <- Map.get(existing.data, "presence_public_key") do
      hardware_assurance?(Map.get(existing.data, "assurance"))
    else
      _ -> false
    end
  end

  def pending_presence_upgrade?(_name, _type, _data), do: false

  @doc """
  Did a write of `{name, type}` commit inside the rate-limit window? Used to
  acknowledge a duplicate check-in without rewriting: the limiter records
  attempts, not commits, so it alone cannot tell a duplicate of a committed
  renewal from a retry after a failed write.
  """
  @spec recently_committed?(String.t(), atom()) :: boolean()
  def recently_committed?(name, type) do
    case Store.lookup(name, type) do
      {:ok, %{created_at: created_at}} ->
        System.system_time(:second) - created_at < @rate_limit_window

      _ ->
        false
    end
  end

  defp enrolled_refresh_match?(existing, pubkey_hex, data) do
    enrolled_signer = field(existing.data, "signing_public_key")

    is_binary(enrolled_signer) and
      String.downcase(enrolled_signer) == pubkey_hex and
      same_field?(existing.data, data, "signing_public_key") and
      same_field?(existing.data, data, "public_key") and
      same_field?(existing.data, data, "node_id")
  end

  defp field(map, key) do
    case Map.get(map, key) || Map.get(map, atom_key(key)) do
      v when is_binary(v) -> v
      _ -> nil
    end
  end

  defp atom_key("signing_public_key"), do: :signing_public_key
  defp atom_key("public_key"), do: :public_key
  defp atom_key("node_id"), do: :node_id

  defp same_field?(old, new, key) do
    a = field(old, key)
    b = field(new, key)
    is_binary(a) and is_binary(b) and String.downcase(a) == String.downcase(b)
  end

  @doc """
  Check if a NodeID from record data has been revoked.

  Extracts the node_id from the record data map and checks the
  revocation table. Returns `:ok` or `{:error, :revoked}`.
  """
  @spec check_revocation(map()) :: :ok | {:error, :revoked}
  def check_revocation(data) do
    node_id = Map.get(data, "node_id") || Map.get(data, :node_id)

    if node_id && Store.revoked?(node_id) do
      {:error, :revoked}
    else
      :ok
    end
  end

  # ── Private Helpers ────────────────────────────────────────────────

  # SEC-59: Is `target_id` inside a zone the signer of a REVOKE record is
  # authoritative for? Name targets (contain a dot) must fall under a zone
  # the signer owns; NodeID targets (no dot) must resolve to a record whose
  # name is in the signer's zone scope.
  defp revoke_target_in_scope?(pubkey_hex, target_id) when is_binary(target_id) do
    target = canonical(target_id)

    cond do
      # Identity target (user@host or host.zone): extract domain after '@' if present
      String.contains?(target, "@") ->
        # Extract domain part (everything after @) and check authority over it
        [_user, domain] = String.split(target, "@", parts: 2)
        signer_zone_scope?(pubkey_hex, domain)

      String.contains?(target, ".") ->
        signer_zone_scope?(pubkey_hex, target)

      # NodeID target (no dot): resolve via node_id index to registered record.
      # The index may return :revoked for already-revoked IDs; in that case we
      # still need to check if the signer has authority over the record's name.
      # Read the index directly to get the name even for revoked IDs.
      true ->
        case Store.lookup_by_node_id(target) do
          {:ok, _type, record} -> signer_zone_scope?(pubkey_hex, record.name)
          {:error, :revoked} ->
            # Already revoked — resolve the name from the index directly
            # (bypassing the revocation gate) to check signer authority.
            case resolve_revoked_node_id_name(target) do
              {:ok, name} -> signer_zone_scope?(pubkey_hex, name)
              :error -> false
            end
          _ -> false
        end
    end
  end

  defp revoke_target_in_scope?(_pubkey_hex, _target_id), do: false

  # Resolve a revoked NodeID to its registered record name by reading the
  # node_id index directly, bypassing the revocation gate in Store.lookup_by_node_id/1.
  # Used by check_revocation_targets to verify signer authority over already-revoked IDs.
  defp resolve_revoked_node_id_name(node_id_hex) do
    node_id_lower = String.downcase(node_id_hex)

    try do
      case :mnesia.dirty_read(:ztlp_ns_node_id_index, node_id_lower) do
        [{:ztlp_ns_node_id_index, _node_id, name}] -> {:ok, name}
        [] -> :error
      end
    rescue
      ArgumentError -> :error
    catch
      :exit, {:aborted, {:no_exists, _}} -> :error
    end
  end

  # Does the signer hold authority over `name`'s zone — either a pinned
  # authority (ZTLP_NS_ZONE_AUTHORITY) or a registered delegation anchor
  # (KEY record with delegation: true) in the name's zone hierarchy?
  defp signer_zone_scope?(pubkey_hex, name) do
    case check_zone_authority(pubkey_hex, name) do
      :ok -> true
      {:error, _} -> false
    end
  end

  # Check if pubkey_hex is a zone authority for the name's zone.
  # Walk up the zone hierarchy checking for delegation records.
  # Also checks the name itself (for cases like revoking alice@acme.ztlp where
  # the authority record is stored at acme.ztlp).
  defp check_zone_authority(pubkey_hex, name) do
    name = canonical(name)
    # Pinned authorities (ZTLP_NS_ZONE_AUTHORITY) own their zone and every name
    # under it, with or without an anchor record.
    pinned =
      Enum.any?(ZtlpNs.Config.zone_authorities(), fn {zone, key} ->
        key == pubkey_hex and (name == zone or String.ends_with?(name, "." <> zone))
      end)

    # Try each zone level from the name itself up to root.
    # Include the name itself so that a delegation record stored at "acme.ztlp"
    # can authorize actions on "acme.ztlp" (e.g., revoking alice@acme.ztlp).
    zone_names = [name | zone_hierarchy(name)]

    found =
      pinned or
      Enum.any?(zone_names, fn zone_name ->
        case Store.lookup(zone_name, :key) do
          {:ok, record} ->
            record_pubkey = Map.get(record.data, "public_key") || Map.get(record.data, :public_key)
            delegation = Map.get(record.data, "delegation") || Map.get(record.data, :delegation)
            record_pubkey == pubkey_hex and delegation == true

          _ ->
            false
        end
      end)

    if found, do: :ok, else: {:error, :not_zone_authority}
  end

  # Self-registration: for KEY records, the registrant must own an existing
  # KEY record at that name (updating their own key) or the record data
  # public_key must match the signing key for new registrations.
  #
  # When an existing KEY record is present, we verify against the stored
  # record — NOT against attacker-controlled data. This prevents an
  # attacker from overwriting a victim's KEY by signing with their own
  # key and setting data.public_key to match.
  defp check_self_registration(pubkey_hex, name, :key, data) do
    record_pubkey = Map.get(data, "public_key") || Map.get(data, :public_key)

    case Store.lookup(name, :key) do
      {:ok, existing} ->
        # Existing KEY record: registrant must own it (check against stored data)
        existing_pubkey = Map.get(existing.data, "public_key") || Map.get(existing.data, :public_key)

        cond do
          existing_pubkey == pubkey_hex -> :ok
          # Enrolled device checking in with its enrolled signing key.
          enrolled_refresh_match?(existing, pubkey_hex, data) -> :ok
          true -> {:error, :not_key_owner}
        end

      _ ->
        # No existing record (new registration): verify the data.public_key
        # matches the signing key — proves the registrant controls the key
        # they are registering.
        if record_pubkey == pubkey_hex do
          :ok
        else
          {:error, :not_self_registration}
        end
    end
  end

  defp check_self_registration(pubkey_hex, name, :svc, _data) do
    # For SVC records, check if the registrant owns the KEY record for this name
    case Store.lookup(name, :key) do
      {:ok, key_record} ->
        key_pubkey = Map.get(key_record.data, "public_key") || Map.get(key_record.data, :public_key)

        if key_pubkey == pubkey_hex do
          :ok
        else
          {:error, :not_key_owner}
        end

      _ ->
        {:error, :no_key_record}
    end
  end

  # SEC-60: Relay self-registration requires ownership validation
  # When replacing an existing relay record, verify the registrant owns the KEY record
  defp check_self_registration(pubkey_hex, name, :relay, _data) do
    # SEC-60: For existing relay records, verify the registrant owns the KEY record
    # or is the zone authority before allowing replacement
    case Store.lookup(name, :relay) do
      {:ok, _existing_relay} ->
        # Check if registrant owns the KEY record for this relay name
        case Store.lookup(name, :key) do
          {:ok, key_record} ->
            key_pubkey = Map.get(key_record.data, "public_key") || Map.get(key_record.data, :public_key)
            if key_pubkey == pubkey_hex do
              :ok
            else
              {:error, :not_key_owner}
            end
          _ ->
            {:error, :no_key_record}
        end
      _ ->
        # New relay registration: allow (signature already verified by caller)
        :ok
    end
  end

  # SEC-61: Device self-registration requires owner validation
  # When creating or updating a DEVICE record, the owner field can only be changed by zone authority
  defp check_self_registration(pubkey_hex, name, :device, data) do
    record_pubkey = Map.get(data, "public_key") || Map.get(data, :public_key)

    case Store.lookup(name, :device) do
      {:ok, existing} ->
        existing_pubkey = Map.get(existing.data, "public_key") || Map.get(existing.data, :public_key)

        if existing_pubkey == pubkey_hex do
          # SEC-61: Check if owner field is being CHANGED (not just present)
          requested_owner = Map.get(data, "owner") || Map.get(data, :owner)
          existing_owner = Map.get(existing.data, "owner") || Map.get(existing.data, :owner)
          
          # Only require authority if owner is being changed to a different value
          if requested_owner && existing_owner && requested_owner != existing_owner do
            # Owner field is being changed to a different value - require zone authority
            {:error, :zone_authority_required_for_owner_change}
          else
            :ok
          end
        else
          {:error, :not_key_owner}
        end

      _ ->
        # SEC-61: For new DEVICE records, allow owner field (it will be validated by caller)
        if record_pubkey == pubkey_hex do
          :ok
        else
          {:error, :not_self_registration}
        end
    end
  end

  # SEC-62: User self-registration requires role validation
  # Role field can only be changed by zone authority
  defp check_self_registration(pubkey_hex, name, :user, data) do
    record_pubkey = Map.get(data, "public_key") || Map.get(data, :public_key)

    case Store.lookup(name, :user) do
      {:ok, existing} ->
        existing_pubkey = Map.get(existing.data, "public_key") || Map.get(existing.data, :public_key)

        if existing_pubkey == pubkey_hex do
          # SEC-62: Check if role field is being CHANGED (not just present)
          requested_role = Map.get(data, "role") || Map.get(data, :role)
          existing_role = Map.get(existing.data, "role") || Map.get(existing.data, :role)
          
          # Only require authority if role is being changed to a different value
          if requested_role && existing_role && requested_role != existing_role do
            # Role field is being changed to a different value - require zone authority
            {:error, :zone_authority_required_for_role_change}
          else
            :ok
          end
        else
          {:error, :not_key_owner}
        end

      _ ->
        # SEC-62: For new USER records, allow role field (it will be validated by caller)
        if record_pubkey == pubkey_hex do
          :ok
        else
          {:error, :not_self_registration}
        end
    end
  end

  # GROUP records do NOT support self-registration.
  # Only zone signing key (zone authority) can create/modify groups.
  defp check_self_registration(_pubkey_hex, _name, :group, _data) do
    {:error, :zone_authority_required}
  end

  defp check_self_registration(_pubkey_hex, _name, _type, _data) do
    # Other record types require zone authority
    {:error, :zone_authority_required}
  end

  defp canonical(name), do: ZtlpNs.NameValidator.canonicalize(name)

  # Build the zone hierarchy for a name.
  # "node1.acme.example.ztlp" → ["acme.example.ztlp", "example.ztlp", "ztlp"]
  defp zone_hierarchy(name) do
    case Zone.parent_name(name) do
      nil -> [name]
      parent -> [parent | zone_hierarchy(parent)]
    end
  end
end
