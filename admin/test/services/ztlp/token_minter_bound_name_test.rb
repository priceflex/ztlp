# frozen_string_literal: true

require "test_helper"

# Gateway tokens (docs/PLAN-gateway-tokens.md section 1): flag 0x20 binds the token to ONE name,
# `[bn_len::16 bound_name]` right after the 0x10 NS-key field, inside the MAC. Without a bound name
# the token stays byte-identical to the older format.
class TokenMinterBoundNameTest < ActiveSupport::TestCase
  VECTOR_PATH = Rails.root.join("..", "proto", "tests", "fixtures", "enrollment_token_gateway_bound_name.hex")

  def zone(name: "trs.ztlp")
    Zone.new(name: name, ns_addr: "127.0.0.1:23096", relay_addrs: [ "127.0.0.1:23095" ], enrollment_secret_ct: "07" * 32)
  end

  test "a gateway token with every flag is byte-identical to the shared Rust/NS vector" do
    skip "proto fixture not present (admin-only checkout)" unless File.exist?(VECTOR_PATH)

    bin = Ztlp::TokenMinter.mint(zone, expires_at: 0, max_uses: 1, nonce: "\x5a".b * 16,
                                       gateway_addr: "127.0.0.1:23097",
                                       callback_url: "https://example.invalid/cb",
                                       relay_secret: "cd" * 32, ns_key_hex: "42" * 32,
                                       bound_name: "whoami.trs.ztlp")
    assert_equal File.read(VECTOR_PATH).strip, bin.unpack1("H*")
    assert_equal 0x3B, bin.getbyte(1)
  end

  test "without a bound name the token is byte-identical to the older format" do
    args = { expires_at: 1_800_000_000, nonce: "\x01".b * 16, ns_key_hex: "42" * 32 }
    old = Ztlp::TokenMinter.mint(zone, **args)
    assert_equal old, Ztlp::TokenMinter.mint(zone, **args, bound_name: nil)
    assert_equal 0, old.getbyte(1) & 0x20
  end

  test "parse reads the bound name back and the MAC covers it" do
    bin = Ztlp::TokenMinter.mint(zone, expires_at: 1_800_000_000, ns_key_hex: "42" * 32, bound_name: "www.trs.ztlp")
    t = Ztlp::TokenMinter.parse(bin)
    assert_equal "www.trs.ztlp", t[:bound_name]
    assert_equal "42" * 32, t[:ns_key_hex]
    assert_equal 0x30, t[:flags]
    secret = [ "07" * 32 ].pack("H*")
    assert Ztlp::TokenMinter.valid_mac?(bin, secret)

    tampered = bin.dup
    i = tampered.index("www.trs.ztlp")
    tampered.setbyte(i, "x".ord)
    refute Ztlp::TokenMinter.valid_mac?(tampered, secret), "changing the name must break the MAC"
  end

  test "a token without a bound name parses with bound_name nil" do
    assert_nil Ztlp::TokenMinter.parse(Ztlp::TokenMinter.mint(zone, expires_at: 1))[:bound_name]
  end

  test "the bound name must be a lowercase DNS name inside the token's zone" do
    [ "", "WWW.trs.ztlp", "www.other.ztlp", "trs.ztlp", "wwwtrs.ztlp", "-x.trs.ztlp", "a..trs.ztlp",
      "w w.trs.ztlp", "www.trs.ztlp.", "x\n.trs.ztlp", "#{'a' * 64}.trs.ztlp",
      "#{([ 'a' * 60 ] * 5).join('.')}.trs.ztlp" ].each do |bad|
      assert_raises(Ztlp::TokenMinter::InvalidField, bad.inspect) do
        Ztlp::TokenMinter.mint(zone, expires_at: 1, bound_name: bad)
      end
    end
    assert Ztlp::TokenMinter.mint(zone, expires_at: 1, bound_name: "a-1.b.trs.ztlp")
  end

  test "flag 0x20 is known to the parser and still nothing beyond 0x3B is emitted" do
    bin = Ztlp::TokenMinter.mint(zone, expires_at: 1, gateway_addr: "1.2.3.4:23097", callback_url: "https://x/cb",
                                       relay_secret: "r", ns_key_hex: "11" * 32, bound_name: "gw.trs.ztlp")
    assert_equal 0x3B, bin.getbyte(1)
    assert_equal 0x20, Ztlp::TokenMinter::FLAG_BOUND_NAME
    assert_equal 0x3B, Ztlp::TokenMinter::KNOWN_FLAGS
  end
end
