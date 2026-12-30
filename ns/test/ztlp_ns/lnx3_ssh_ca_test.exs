defmodule ZtlpNs.SshCaTest do
  use ExUnit.Case, async: true

  alias ZtlpNs.SshCa

  describe "generate_ca_keypair/0" do
    test "generates valid 32-byte ed25519 keypair" do
      {ca_pub, ca_priv} = SshCa.generate_ca_keypair()
      assert byte_size(ca_pub) == 32
      assert byte_size(ca_priv) == 32
    end

    test "generates unique keypairs" do
      {pub1, priv1} = SshCa.generate_ca_keypair()
      {pub2, priv2} = SshCa.generate_ca_keypair()
      assert pub1 != pub2
      assert priv1 != priv2
    end
  end

  describe "format_ca_pubkey/2" do
    test "formats CA public key for TrustedUserCAKeys" do
      ca_pub =
        <<1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
          25, 26, 27, 28, 29, 30, 31, 32>>

      zone = "corp.example.com"

      result = SshCa.format_ca_pubkey(ca_pub, zone)
      assert result =~ "ssh-ed25519"
      assert result =~ "ztlp-ssh-ca@corp.example.com"
      assert result =~ Base.encode64(ca_pub)
    end
  end

  describe "mint_user_cert/6" do
    setup do
      {ca_pub, ca_priv} = SshCa.generate_ca_keypair()
      {user_pub, _user_priv} = SshCa.generate_ca_keypair()

      %{
        ca_pub: ca_pub,
        ca_priv: ca_priv,
        user_pub: user_pub,
        key_id: "alice",
        principals: ["alice", "ops"],
        now: 1_700_000_000
      }
    end

    test "mints valid certificate with default TTL", ctx do
      assert {:ok, cert_line, serial, valid_after, valid_before} =
               SshCa.mint_user_cert(
                 ctx.ca_pub,
                 ctx.ca_priv,
                 ctx.user_pub,
                 ctx.key_id,
                 ctx.principals,
                 now: ctx.now
               )

      assert is_binary(cert_line)
      assert cert_line =~ "ssh-ed25519-cert-v01@openssh.com"
      assert serial > 0
      assert valid_after == ctx.now
      assert valid_before == ctx.now + 600
    end

    test "mints certificate with custom TTL", ctx do
      {:ok, _cert_line, _serial, valid_after, valid_before} =
        SshCa.mint_user_cert(
          ctx.ca_pub,
          ctx.ca_priv,
          ctx.user_pub,
          ctx.key_id,
          ctx.principals,
          ttl_secs: 300,
          now: ctx.now
        )

      assert valid_before == valid_after + 300
    end

    test "rejects TTL below minimum", ctx do
      assert {:error, {:ttl_below_minimum, 30, 60}} =
               SshCa.mint_user_cert(
                 ctx.ca_pub,
                 ctx.ca_priv,
                 ctx.user_pub,
                 ctx.key_id,
                 ctx.principals,
                 ttl_secs: 30
               )
    end

    test "rejects TTL above maximum", ctx do
      assert {:error, {:ttl_above_maximum, 1000, 900}} =
               SshCa.mint_user_cert(
                 ctx.ca_pub,
                 ctx.ca_priv,
                 ctx.user_pub,
                 ctx.key_id,
                 ctx.principals,
                 ttl_secs: 1000
               )
    end

    test "rejects empty principals", ctx do
      assert {:error, :empty_principals} =
               SshCa.mint_user_cert(
                 ctx.ca_pub,
                 ctx.ca_priv,
                 ctx.user_pub,
                 ctx.key_id,
                 []
               )
    end

    test "rejects empty principal in list", ctx do
      assert {:error, :empty_principal_in_list} =
               SshCa.mint_user_cert(
                 ctx.ca_pub,
                 ctx.ca_priv,
                 ctx.user_pub,
                 ctx.key_id,
                 ["alice", ""]
               )
    end
  end

  describe "verify_user_cert/2" do
    setup do
      {ca_pub, ca_priv} = SshCa.generate_ca_keypair()
      {user_pub, _user_priv} = SshCa.generate_ca_keypair()

      {:ok, cert_line, _serial, _valid_after, _valid_before} =
        SshCa.mint_user_cert(
          ca_pub,
          ca_priv,
          user_pub,
          "alice",
          ["alice", "ops"],
          now: 1_700_000_000
        )

      %{ca_pub: ca_pub, cert_line: cert_line}
    end

    test "verifies valid certificate", ctx do
      assert {:ok, parsed} = SshCa.verify_user_cert(ctx.cert_line, ctx.ca_pub)
      assert parsed.key_id == "alice"
      assert "alice" in parsed.principals
      assert "ops" in parsed.principals
      assert parsed.valid_after == 1_700_000_000
      assert parsed.valid_before == 1_700_000_600
    end

    test "rejects certificate with wrong CA pubkey", ctx do
      {wrong_ca_pub, _wrong_ca_priv} = SshCa.generate_ca_keypair()

      assert {:error, :ca_pubkey_mismatch} =
               SshCa.verify_user_cert(ctx.cert_line, wrong_ca_pub)
    end

    test "rejects tampered certificate" do
      # Create a fake cert line with invalid base64
      assert {:error, :invalid_base64} =
               SshCa.verify_user_cert("ssh-ed25519-cert-v01@openssh.com not-base64", <<0::256>>)
    end

    test "rejects malformed cert line" do
      assert {:error, :invalid_cert_line_format} =
               SshCa.verify_user_cert("not-a-cert", <<0::256>>)
    end
  end

  describe "encode_request/1 and decode_request/1" do
    test "round-trips valid request" do
      req = %{
        zone: "example.ztlp",
        username: "alice",
        ttl_secs: 600,
        principals: ["alice", "ops"],
        client_ed25519_pubkey: <<0x42::256>>
      }

      assert {:ok, wire} = SshCa.encode_request(req)
      assert <<0x2A, _::binary>> = wire

      assert {:ok, decoded} = SshCa.decode_request(wire)
      assert decoded.zone == req.zone
      assert decoded.username == req.username
      assert decoded.ttl_secs == req.ttl_secs
      assert decoded.principals == req.principals
      assert decoded.client_ed25519_pubkey == req.client_ed25519_pubkey
    end

    test "rejects request with empty zone" do
      req = %{
        zone: "",
        username: "alice",
        ttl_secs: 600,
        principals: ["alice"],
        client_ed25519_pubkey: <<0::256>>
      }

      assert {:error, "zone cannot be empty"} = SshCa.encode_request(req)
    end

    test "rejects request with invalid TTL" do
      req = %{
        zone: "example.ztlp",
        username: "alice",
        ttl_secs: 30,
        principals: ["alice"],
        client_ed25519_pubkey: <<0::256>>
      }

      assert {:error, "ttl_secs outside bounds [60, 900]"} = SshCa.encode_request(req)
    end

    test "decode_request rejects wrong opcode" do
      assert {:error, "wrong opcode or empty packet"} =
               SshCa.decode_request(<<0x2B, 0, 0, 0>>)
    end
  end

  describe "encode_response/1 and decode_response/1" do
    test "round-trips valid response" do
      resp = %{
        cert_line: "ssh-ed25519-cert-v01@openssh.com AAAA test",
        serial: 12345,
        valid_after: 1_700_000_000,
        valid_before: 1_700_000_600
      }

      assert {:ok, wire} = SshCa.encode_response(resp)
      assert <<0x2B, _::binary>> = wire

      assert {:ok, decoded} = SshCa.decode_response(wire)
      assert decoded.cert_line == resp.cert_line
      assert decoded.serial == resp.serial
      assert decoded.valid_after == resp.valid_after
      assert decoded.valid_before == resp.valid_before
    end

    test "decode_response rejects wrong opcode" do
      assert {:error, "wrong opcode or empty packet"} =
               SshCa.decode_response(<<0x2A, 0, 0, 0>>)
    end

    test "decode_response rejects truncated packet" do
      assert {:error, "malformed response packet"} =
               SshCa.decode_response(<<0x2B, 0, 0, 0, 0::64>>)
    end
  end
end
