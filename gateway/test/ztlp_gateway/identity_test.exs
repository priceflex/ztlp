defmodule ZtlpGateway.IdentityTest do
  use ExUnit.Case, async: false
  doctest ZtlpGateway.Identity

  # SEC-50 regression: cached identity must respect expiration and support
  # invalidation for revocation.  See sec_gw_security_fixes_test.exs for the
  # primary regression suite (register/3 TTL, invalidate/1, expiry enforcement).

  setup do
    # Ensure cache is initialized
    ZtlpGateway.Identity.init_cache()
    ZtlpGateway.Identity.clear()
    on_exit(fn -> ZtlpGateway.Identity.clear() end)
    :ok
  end

  test "register/2 stores identity in cache with default TTL" do
    pubkey = :binary.copy(<<0x11>>, 32)
    identity = "node1.example.ztlp"

    assert ZtlpGateway.Identity.register(pubkey, identity) == :ok
    assert {:ok, ^identity} = ZtlpGateway.Identity.resolve(pubkey)
  end

  test "register/3 stores identity with explicit TTL" do
    pubkey = :binary.copy(<<0x22>>, 32)
    identity = "node2.example.ztlp"

    assert ZtlpGateway.Identity.register(pubkey, identity, 120) == :ok
    assert {:ok, ^identity} = ZtlpGateway.Identity.resolve(pubkey)

    # ETS row must carry the expires_at timestamp (SEC-50 bounded lifetime)
    assert [{^pubkey, ^identity, expires_at}] =
             :ets.lookup(:ztlp_gateway_identity_cache, pubkey)

    assert expires_at > System.system_time(:second)
  end

  test "resolve/1 returns :unknown for unregistered key" do
    pubkey = :binary.copy(<<0x33>>, 32)
    assert ZtlpGateway.Identity.resolve(pubkey) == :unknown
  end

  test "SEC-50: resolve/1 rejects an expired cached binding" do
    pubkey = :binary.copy(<<0x44>>, 32)
    ZtlpGateway.Identity.register(pubkey, "node3.example.ztlp", 60)
    assert {:ok, "node3.example.ztlp"} = ZtlpGateway.Identity.resolve(pubkey)

    # Force the cached binding's expiration into the past. With bounded-lifetime
    # enforcement, the expired entry must NOT be returned as a cache hit;
    # resolve must fall through to NS (absent in this test) and report
    # :unknown instead of resurrecting stale (potentially revoked) state.
    now = System.system_time(:second)
    :ets.insert(:ztlp_gateway_identity_cache, {pubkey, "node3.example.ztlp", now - 10})

    assert :unknown = ZtlpGateway.Identity.resolve(pubkey)
  end

  test "SEC-50: invalidate/1 removes a cached binding (revocation hook)" do
    pubkey = :binary.copy(<<0x55>>, 32)

    assert ZtlpGateway.Identity.register(pubkey, "node4.example.ztlp", 60) == :ok
    assert {:ok, "node4.example.ztlp"} = ZtlpGateway.Identity.resolve(pubkey)

    # Revocation path: an operator/NS event must be able to drop the binding
    # so it can never again satisfy name-based access policy.
    assert ZtlpGateway.Identity.invalidate(pubkey) == :ok
    assert :unknown = ZtlpGateway.Identity.resolve(pubkey)
  end

  test "clear/0 invalidates all cached identities" do
    pubkey1 = :binary.copy(<<0x66>>, 32)
    pubkey2 = :binary.copy(<<0x77>>, 32)

    ZtlpGateway.Identity.register(pubkey1, "node5.example.ztlp")
    ZtlpGateway.Identity.register(pubkey2, "node6.example.ztlp")

    assert {:ok, "node5.example.ztlp"} = ZtlpGateway.Identity.resolve(pubkey1)
    assert {:ok, "node6.example.ztlp"} = ZtlpGateway.Identity.resolve(pubkey2)

    ZtlpGateway.Identity.clear()

    assert ZtlpGateway.Identity.resolve(pubkey1) == :unknown
    assert ZtlpGateway.Identity.resolve(pubkey2) == :unknown
  end

  test "resolve_or_hex/1 falls back to hex for unknown keys" do
    pubkey = :binary.copy(<<0x88>>, 32)
    hex_result = ZtlpGateway.Identity.resolve_or_hex(pubkey)

    assert hex_result =~ "unknown:"
    assert hex_result =~ Base.encode16(pubkey, case: :lower)
  end

  test "resolve_or_hex/1 returns identity for known keys" do
    pubkey = :binary.copy(<<0x99>>, 32)
    identity = "node7.example.ztlp"
    ZtlpGateway.Identity.register(pubkey, identity)

    assert ZtlpGateway.Identity.resolve_or_hex(pubkey) == identity
  end
end