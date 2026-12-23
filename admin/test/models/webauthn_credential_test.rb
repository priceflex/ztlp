# frozen_string_literal: true

require "test_helper"

class WebauthnCredentialTest < ActiveSupport::TestCase
  setup do
    @admin = Admin.create!(
      username: "testadmin",
      display_name: "Test Admin",
      role: "super_admin",
      pubkey_hex: SecureRandom.hex(32)
    )
  end

  test "should require external_id" do
    cred = WebauthnCredential.new(
      admin: @admin,
      public_key_pem: "test_pem",
      nickname: "Test Key"
    )
    
    assert_not cred.valid?
    assert_includes cred.errors[:external_id], "can't be blank"
  end

  test "should require public_key_pem" do
    cred = WebauthnCredential.new(
      admin: @admin,
      external_id: "test_external_id",
      nickname: "Test Key"
    )
    
    assert_not cred.valid?
    assert_includes cred.errors[:public_key_pem], "can't be blank"
  end

  test "should require nickname" do
    cred = WebauthnCredential.new(
      admin: @admin,
      external_id: "test_external_id",
      public_key_pem: "test_pem"
    )
    
    assert_not cred.valid?
    assert_includes cred.errors[:nickname], "can't be blank"
  end

  test "should enforce unique external_id" do
    WebauthnCredential.create!(
      admin: @admin,
      external_id: "unique_id",
      public_key_pem: "pem1",
      nickname: "Key 1"
    )
    
    dup = WebauthnCredential.new(
      admin: @admin,
      external_id: "unique_id",
      public_key_pem: "pem2",
      nickname: "Key 2"
    )
    
    assert_not dup.valid?
    assert_includes dup.errors[:external_id], "has already been taken"
  end

  test "should allow multiple credentials per admin" do
    WebauthnCredential.create!(
      admin: @admin,
      external_id: "key1",
      public_key_pem: "pem1",
      nickname: "Primary Key"
    )
    
    WebauthnCredential.create!(
      admin: @admin,
      external_id: "key2",
      public_key_pem: "pem2",
      nickname: "Backup Key"
    )
    
    assert_equal 2, @admin.webauthn_credentials.count
  end

  test "should normalize external_id" do
    cred = WebauthnCredential.create!(
      admin: @admin,
      external_id: "  spaced_id  ",
      public_key_pem: "test_pem",
      nickname: "Test"
    )
    
    assert_equal "spaced_id", cred.external_id
  end

  test "rp_id_hash should return SHA256 of RP ID" do
    expected = Digest::SHA256.digest("localhost")
    assert_equal expected, WebauthnCredential.rp_id_hash
  end

  test "should have default sign_count of 0" do
    cred = WebauthnCredential.create!(
      admin: @admin,
      external_id: "test",
      public_key_pem: "pem",
      nickname: "Test"
    )
    
    assert_equal 0, cred.sign_count
  end

  test "recent scope should order by created_at descending" do
    old = WebauthnCredential.create!(
      admin: @admin,
      external_id: "old",
      public_key_pem: "pem",
      nickname: "Old"
    )
    
    sleep(0.1) # Ensure different timestamps
    
    new = WebauthnCredential.create!(
      admin: @admin,
      external_id: "new",
      public_key_pem: "pem",
      nickname: "New"
    )
    
    assert_equal [new, old], @admin.webauthn_credentials.recent.to_a
  end
end