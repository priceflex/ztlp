defmodule ZtlpNs.Query do
  @moduledoc """
  Query engine for ZTLP-NS — resolves names through the zone hierarchy.

  The query engine is the public interface for looking up records. It
  wraps the raw Store lookups with trust chain verification, ensuring
  that returned records form a valid chain of trust from a root anchor.

  ## Query Flow

  1. Look up the record in the Store
  2. If found, verify its signature
  3. Walk the zone delegation chain upward
  4. Verify each delegation is signed by the parent zone
  5. Check that the chain terminates at a trusted root anchor

  ## Simplified Mode

  For the prototype, we offer both:
  - `lookup/2` — simple lookup with signature verification (no chain walk)
  - `lookup_verified/2` — full trust chain verification

  The simple mode is useful for testing and for deployments where the
  store is trusted (e.g., the NS server itself).
  """

  alias ZtlpNs.{Record, Store, TrustAnchor}

  @doc """
  Simple lookup — returns the record if it exists and has a valid signature.

  Does NOT verify the full trust chain. Use `lookup_verified/2` for
  production-grade lookups.
  """
  @spec lookup(String.t(), Record.record_type()) ::
          {:ok, Record.t()} | :not_found | {:error, atom()}
  def lookup(name, type) do
    case Store.lookup(name, type) do
      {:ok, record} ->
        if Record.verify(record) do
          {:ok, record}
        else
          {:error, :invalid_signature}
        end

      other ->
        other
    end
  end

  @doc """
  Verified lookup — returns the record only if it has a valid trust chain
  all the way to a root anchor.

  ## Trust Chain Verification

  1. Verify the record's own signature
  2. Find the zone delegation for the record's zone
  3. Verify the delegation is signed by the parent zone's authority
  4. Repeat until we reach a trusted root anchor

  Returns `{:error, :untrusted_chain}` if the chain doesn't terminate
  at a known root anchor, `{:error, :delegation_expired}` if a delegation
  relied upon by the chain has expired, and `{:error, :delegation_revoked}`
  if a delegation relied upon by the chain has been revoked.
  """
  @spec lookup_verified(String.t(), Record.record_type()) ::
          {:ok, Record.t()} | :not_found | {:error, atom()}
  def lookup_verified(name, type) do
    case Store.lookup(name, type) do
      {:ok, record} ->
        if Record.verify(record) do
          # Walk the trust chain from the record's signer up to a root
          case verify_chain(record.signer_public_key, name) do
            :ok -> {:ok, record}
            {:error, reason} -> {:error, reason}
          end
        else
          {:error, :invalid_signature}
        end

      other ->
        other
    end
  end

  @doc """
  Resolve a name to all matching records (any type).

  Returns a list of `{type, record}` tuples for all records with the
  given name that have valid signatures.
  """
  @spec resolve_all(String.t()) :: [{Record.record_type(), Record.t()}]
  def resolve_all(name) do
    [:key, :svc, :relay, :policy, :revoke, :bootstrap, :device, :user, :group]
    |> Enum.reduce([], fn type, acc ->
      case lookup(name, type) do
        {:ok, record} -> [{type, record} | acc]
        _ -> acc
      end
    end)
    |> Enum.reverse()
  end

  # ── Trust Chain Verification ───────────────────────────────────────

  # Walk the delegation chain from a signer's public key up to a root anchor.
  # At each level, we look for a ZTLP_KEY delegation record for the zone
  # that's signed by the parent zone's authority.
  #
  # The chain terminates when:
  # - We reach a public key that's in the trust anchor table → :ok
  # - We can't find a delegation for the next zone → {:error, :untrusted_chain}
  # - We exceed the maximum chain depth (prevent loops) → {:error, :chain_too_deep}
  @spec verify_chain(binary(), String.t(), non_neg_integer()) :: :ok | {:error, atom()}
  defp verify_chain(public_key, name, depth \\ 0)

  defp verify_chain(_public_key, _name, depth) when depth > 10 do
    {:error, :chain_too_deep}
  end

  defp verify_chain(public_key, name, depth) do
    # Terminal condition: check if this key is a root anchor
    if TrustAnchor.trusted?(public_key) do
      :ok
    else
      # Look for a delegation record for this key
      # Walk through all :key records to find one whose public_key data
      # matches and was signed by a higher authority
      find_delegation(public_key, name, depth)
    end
  end

  # Search for a ZTLP_KEY delegation record that certifies this public key.
  # If found, recurse upward to verify the delegation's signer.
  #
  # SEC-14: a delegation is only honored while it is CURRENTLY valid.
  # Before following its signer we check:
  #   1. the delegation record has not expired (created_at + ttl), and
  #   2. neither the delegation's zone name nor the certified key has been
  #      revoked via any ZTLP_REVOKE record.
  # A retired delegation must not keep authenticating records that are
  # still live in the store — the chain is rejected instead.
  # SEC-57/58: Delegation namespace scope enforcement and cycle detection
  defp find_delegation(public_key, zone_name, depth) do
    pub_hex = Base.encode16(public_key, case: :lower)

    # Search the store for any :key record whose data contains this public key.
    # SEC-14 fix #2: Select the delegation for the queried zone before checking
    # expiry/revocation. Match the zone name with the delegation name.
    Store.list()
    |> Enum.find(fn {_name, type, record} ->
      type == :key and
        Map.get(record.data, :public_key) == pub_hex and
        Map.get(record.data, :delegation) == true and
        # Zone matching: delegation must be for the zone being queried
        delegation_for_zone?(record, zone_name) and
        Record.verify(record)
    end)
    |> case do
      {_name, _type, delegation} ->
        # SEC-58: Check for self-signed or cyclic delegation before continuing
        if delegation.signer_public_key == public_key do
          {:error, :untrusted_chain}
        else
          # SEC-14: validate the delegation's current lifecycle state before
          # its signer's authority is followed any further.
          cond do
            Record.expired?(delegation) ->
              {:error, :delegation_expired}

            delegation_revoked?(delegation) ->
              {:error, :delegation_revoked}

            true ->
              # SEC-57: Verify that the delegation's zone covers the queried name
              # The delegation must be for a zone that encompasses the queried name
              if delegation_for_zone?(delegation, zone_name) do
                # Found a valid delegation — continue up the chain
                # Pass depth + 1 to prevent infinite loops (SEC-58)
                verify_chain(delegation.signer_public_key, delegation.name, depth + 1)
              else
                # SEC-57: Delegation doesn't cover the queried zone
                {:error, :untrusted_chain}
              end
          end
        end

      nil ->
        {:error, :untrusted_chain}
    end
  end

  # Check if a delegation record covers the queried (record) name.
  #
  # A delegation certifies a zone apex: a delegation record named
  # "example.ztlp" with delegation: true binds the operator key for the
  # whole example.ztlp zone. A queried name (e.g. "node1.example.ztlp")
  # falls under that delegation when it equals the zone apex or is a
  # dotted sub-name of it.
  #
  # Zone matching BEFORE the expiry/revocation checks ensures an expired
  # or revoked delegation for one zone cannot reject a valid delegation
  # covering the queried zone when the same key is certified under both.
  defp delegation_for_zone?(record, zone_name) do
    zone_name == record.name or String.ends_with?(zone_name, "." <> record.name)
  end

  # SEC-14: has this delegation lost its authority?
  #
  # A delegation is revoked when either:
  #   - its own name (the child zone name it certifies) appears in any
  #     ZTLP_REVOKE record's revoked_ids, or
  #   - the public key it certifies appears in any ZTLP_REVOKE record's
  #     revoked_ids (key-level revocation, e.g. compromised authority key).
  #
  # Uses the store's revocation index, which is maintained for every
  # inserted ZTLP_REVOKE record (see Store, index_revocations/1).
  defp delegation_revoked?(delegation) do
    certified_key_hex = Map.get(delegation.data, :public_key) || ""

    Store.revoked?(delegation.name) or
      (certified_key_hex != "" and Store.revoked?(certified_key_hex))
  end
end
