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

      # The base64 must be the OpenSSH authorized-key wire blob:
      # ssh_string("ssh-ed25519") <> ssh_string(ca_pub), NOT the bare key.
      expected_blob = <<11::32-big, "ssh-ed25519"::binary, 32::32-big, ca_pub::binary>>

      assert result == "ssh-ed25519 #{Base.encode64(expected_blob)} ztlp-ssh-ca@#{zone}"

      # Cross-check against a real ssh-keygen public key encoding: build the
      # same blob shape OpenSSH uses and confirm ssh-keygen -L-style parsing
      # would accept it (verified separately in the wire-format tests).
      assert ["ssh-ed25519", b64, "ztlp-ssh-ca@corp.example.com"] = String.split(result, " ")
      assert {:ok, ^expected_blob} = Base.decode64(b64)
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

      %{ca_pub: ca_pub, ca_priv: ca_priv, user_pub: user_pub, cert_line: cert_line}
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

    test "rejects cert with empty signature without raising", ctx do
      # Rebuild a cert whose trailing signature string is empty. parse_cert_blob
      # must return {:error, :invalid_signature} (validated inside the parse),
      # NOT raise or crash the verifier.
      {:ok, cert_line, _serial, _va, _vb} =
        SshCa.mint_user_cert(
          ctx.ca_pub,
          ctx.ca_priv,
          ctx.user_pub,
          "alice",
          ["alice"],
          now: 1_700_000_000
        )

      ["ssh-ed25519-cert-v01@openssh.com", b64 | _] = String.split(cert_line, " ")
      {:ok, blob} = Base.decode64(b64)

      # Replace the trailing signature string with an EMPTY one (u32 len 0).
      {body, _old_sig} = split_last_string(blob)
      tampered = body <> <<0::32-big>>
      tampered_b64 = Base.encode64(tampered)

      assert {:error, :invalid_signature} =
               SshCa.verify_user_cert(
                 "ssh-ed25519-cert-v01@openssh.com #{tampered_b64} alice",
                 ctx.ca_pub
               )
    end

    test "rejects cert with trailing bytes without raising", ctx do
      {:ok, cert_line, _serial, _va, _vb} =
        SshCa.mint_user_cert(
          ctx.ca_pub,
          ctx.ca_priv,
          ctx.user_pub,
          "alice",
          ["alice"],
          now: 1_700_000_000
        )

      ["ssh-ed25519-cert-v01@openssh.com", b64 | _] = String.split(cert_line, " ")
      {:ok, blob} = Base.decode64(b64)

      assert {:error, :trailing_data} =
               SshCa.verify_user_cert(
                 "ssh-ed25519-cert-v01@openssh.com #{Base.encode64(blob <> <<1, 2, 3, 4>>)} alice",
                 ctx.ca_pub
               )
    end

    test "rejects truncated cert blob without raising", ctx do
      {:ok, cert_line, _serial, _va, _vb} =
        SshCa.mint_user_cert(
          ctx.ca_pub,
          ctx.ca_priv,
          ctx.user_pub,
          "alice",
          ["alice"],
          now: 1_700_000_000
        )

      ["ssh-ed25519-cert-v01@openssh.com", b64 | _] = String.split(cert_line, " ")
      {:ok, blob} = Base.decode64(b64)

      # Chop off the last 10 bytes — the sig string is now truncated.
      truncated = binary_part(blob, 0, byte_size(blob) - 10)

      assert {:error, _reason} =
               SshCa.verify_user_cert(
                 "ssh-ed25519-cert-v01@openssh.com #{Base.encode64(truncated)} alice",
                 ctx.ca_pub
               )
    end
  end

  describe "OpenSSH PROTOCOL.certkeys v01 wire format" do
    setup do
      {ca_pub, ca_priv} = SshCa.generate_ca_keypair()
      {user_pub, _user_priv} = SshCa.generate_ca_keypair()

      %{ca_pub: ca_pub, ca_priv: ca_priv, user_pub: user_pub}
    end

    test "minted cert blob has the exact v01 field layout", ctx do
      {:ok, cert_line, _serial, _valid_after, _valid_before} =
        SshCa.mint_user_cert(
          ctx.ca_pub,
          ctx.ca_priv,
          ctx.user_pub,
          "alice",
          ["alice", "ops"],
          serial: 4242,
          ttl_secs: 300,
          now: 1_700_000_000
        )

      ["ssh-ed25519-cert-v01@openssh.com", b64, "alice"] = String.split(cert_line, " ")
      {:ok, blob} = Base.decode64(b64)

      # Walk the exact PROTOCOL.certkeys v01 layout field by field.
      # "ssh-ed25519-cert-v01@openssh.com" is 32 bytes.
      assert <<32::32-big, "ssh-ed25519-cert-v01@openssh.com"::binary, rest::binary>> = blob
      assert <<32::32-big, _nonce::binary-32, rest::binary>> = rest
      assert <<32::32-big, user_pub::binary-32, rest::binary>> = rest
      assert user_pub == ctx.user_pub
      assert <<4242::64-big, 1::32-big, rest::binary>> = rest
      assert <<5::32-big, "alice"::binary, rest::binary>> = rest

      # principals_blob = ssh_string("alice") <> ssh_string("ops")
      expected_principals = <<5::32-big, "alice"::binary, 3::32-big, "ops"::binary>>
      principals_len = byte_size(expected_principals)
      assert <<^principals_len::32-big, rest::binary>> = rest
      assert binary_part(rest, 0, principals_len) == expected_principals
      rest = binary_part(rest, principals_len, byte_size(rest) - principals_len)

      assert <<1_700_000_000::64-big, 1_700_000_300::64-big, rest::binary>> = rest
      assert <<0::32-big, rest::binary>> = rest

      # extensions_blob: sorted lexicographically, each name + empty value
      expected_ext =
        for name <- ["permit-port-forwarding", "permit-pty", "permit-user-rc"],
            into: <<>>,
            do: <<byte_size(name)::32-big, name::binary, 0::32-big>>

      ext_len = byte_size(expected_ext)
      assert <<^ext_len::32-big, rest::binary>> = rest
      assert binary_part(rest, 0, ext_len) == expected_ext
      rest = binary_part(rest, ext_len, byte_size(rest) - ext_len)
      assert <<0::32-big, rest::binary>> = rest

      # ca_key_blob = ssh_string("ssh-ed25519") <> ssh_string(ca_pub)
      expected_ca_blob = <<11::32-big, "ssh-ed25519"::binary, 32::32-big, ctx.ca_pub::binary>>
      ca_blob_len = byte_size(expected_ca_blob)
      assert <<^ca_blob_len::32-big, rest::binary>> = rest
      assert binary_part(rest, 0, ca_blob_len) == expected_ca_blob
      rest = binary_part(rest, ca_blob_len, byte_size(rest) - ca_blob_len)

      # Final field: ssh_string(sig_blob); sig_blob = ssh_string("ssh-ed25519") <> ssh_string(sig64)
      assert <<sig_outer_len::32-big, sig_rest::binary>> = rest
      assert <<11::32-big, "ssh-ed25519"::binary, 64::32-big, _sig::binary-64>> = sig_rest
      assert sig_outer_len == byte_size(sig_rest)
      assert byte_size(rest) == 4 + sig_outer_len
    end

    test "signed body is exactly the bytes before the trailing signature string", ctx do
      {:ok, cert_line, _serial, _va, _vb} =
        SshCa.mint_user_cert(
          ctx.ca_pub,
          ctx.ca_priv,
          ctx.user_pub,
          "alice",
          ["alice"],
          now: 1_700_000_000
        )

      ["ssh-ed25519-cert-v01@openssh.com", b64, _] = String.split(cert_line, " ")
      {:ok, blob} = Base.decode64(b64)
      {body, sig_blob} = split_last_string(blob)

      # Pull sig_64 out of sig_blob and verify the Ed25519 signature over
      # the recovered body — proves signed_body is byte-exact.
      <<11::32-big, "ssh-ed25519"::binary, 64::32-big, sig::binary-64>> = sig_blob
      assert ZtlpNs.Crypto.verify(body, sig, ctx.ca_pub)
    end

    test "minted cert parses with real ssh-keygen -L", ctx do
      # ssh-keygen resolves the calling uid via passwd; containers running as
      # an unmapped uid make ssh-keygen exit 255 before it parses anything
      # ("No user exists for uid"). Only run the real ssh-keygen when the
      # binary exists AND the uid maps (finding #5); the wire format is
      # asserted directly in the test above, so skipping here is never a
      # silent pass.
      {:ok, cert_line, _serial, _va, _vb} =
        SshCa.mint_user_cert(
          ctx.ca_pub,
          ctx.ca_priv,
          ctx.user_pub,
          "alice",
          ["alice", "ops"],
          now: 1_700_000_000
        )

      if System.find_executable("ssh-keygen") && uid_maps?() do
        tmp_dir =
          Path.join(
            System.tmp_dir!(),
            "lnx3_ssh_#{System.unique_integer([:positive, :monotonic])}_#{:rand.uniform(999_999)}"
          )

        File.mkdir_p!(tmp_dir)
        path = Path.join(tmp_dir, "cert-cert.pub")
        File.write!(path, cert_line <> "\n")

        try do
          {output, 0} =
            System.cmd("ssh-keygen", ["-L", "-f", path], stderr_to_stdout: true)

          # ssh-keygen must accept our cert as genuine OpenSSH format.
          assert output =~ "alice"
          assert output =~ "Serial: "
          assert output =~ "ssh-ed25519-cert-v01@openssh.com user certificate"
        after
          File.rm_rf!(tmp_dir)
        end
      else
        :ok
      end
    end
  end

  # Helper: split a cert blob into (body, last_ssh_string_payload).
  # The last field is ssh_string(sig_blob): u32 length FIRST, then payload.
  # sig_blob = ssh_string("ssh-ed25519") <> ssh_string(sig64) = 4+11+4+64 = 83.
  defp split_last_string(blob) do
    size = byte_size(blob)
    <<sig_len::32-big, sig_blob::binary-size(83)>> = binary_part(blob, size - 87, 87)
    ^sig_len = 83
    body = binary_part(blob, 0, size - 87)
    {body, sig_blob}
  end

  # True when the current uid maps to a passwd entry, so ssh-keygen can run.
  # On an unmapped uid ssh-keygen exits 255 with "No user exists for uid"
  # before parsing anything (finding #5).
  defp uid_maps? do
    case System.cmd("id", ["-un"], stderr_to_stdout: true) do
      {output, 0} -> String.trim(output) != ""
      _ -> false
    end
  rescue
    ErlangError -> false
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
