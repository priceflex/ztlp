defmodule ZtlpGateway.StructuredAuditTest do
  use ExUnit.Case, async: true

  alias ZtlpGateway.StructuredAudit

  describe "audit/3" do
    test "emits enroll event with schema_version 1" do
      event =
        StructuredAudit.build_event("enroll", "info",
          actor: "device-001@zone.ztlp",
          target: "cert-authority",
          outcome: "success"
        )

      assert event.schema_version == 1
      assert event.component == "gateway"
      assert event.event_type == "enroll"
      assert event.severity == "info"
      assert event.actor == "device-001@zone.ztlp"
      assert event.target == "cert-authority"
      assert event.outcome == "success"
    end

    test "emits auth_fail event with warn severity" do
      event =
        StructuredAudit.build_event("auth_fail", "warn",
          actor: "unknown@peer.ztlp",
          outcome: "rejected"
        )

      assert event.schema_version == 1
      assert event.event_type == "auth_fail"
      assert event.severity == "warn"
      assert event.actor == "unknown@peer.ztlp"
      assert event.outcome == "rejected"
    end

    test "emits policy_deny event" do
      event =
        StructuredAudit.build_event("policy_deny", "warn",
          actor: "client@node.ztlp",
          target: "restricted-service.ztlp",
          outcome: "denied"
        )

      assert event.schema_version == 1
      assert event.event_type == "policy_deny"
      assert event.target == "restricted-service.ztlp"
      assert event.outcome == "denied"
    end

    test "emits revoke event" do
      event =
        StructuredAudit.build_event("revoke", "info",
          actor: "admin@ns.ztlp",
          target: "device-001@zone.ztlp",
          outcome: "revoked"
        )

      assert event.schema_version == 1
      assert event.event_type == "revoke"
      assert event.actor == "admin@ns.ztlp"
      assert event.outcome == "revoked"
    end

    test "includes timestamp in ISO 8601 format" do
      event = StructuredAudit.build_event("test", "info")

      assert event.timestamp =~ ~r/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/
    end

    test "includes optional details map" do
      event =
        StructuredAudit.build_event("enroll", "info",
          details: %{method: "noise_xx", handshake_ms: 299}
        )

      assert event.details == %{method: "noise_xx", handshake_ms: 299}
    end
  end

  describe "validate_event/1" do
    test "validates valid event" do
      event = StructuredAudit.build_event("enroll", "info", actor: "user@example.ztlp")

      assert StructuredAudit.validate_event(event) == :ok
    end

    test "rejects invalid severity" do
      event = StructuredAudit.build_event("enroll", "invalid", [])

      assert {:error, "severity must be debug, info, warn, or error"} =
               StructuredAudit.validate_event(event)
    end

    test "rejects control chars in actor" do
      event = StructuredAudit.build_event("enroll", "info", actor: "user\nname")

      assert {:error, "actor contains control characters"} =
               StructuredAudit.validate_event(event)
    end

    test "rejects control chars in target" do
      event = StructuredAudit.build_event("enroll", "info", target: "target\r")

      assert {:error, "target contains control characters"} =
               StructuredAudit.validate_event(event)
    end

    test "rejects empty event_type" do
      event = StructuredAudit.build_event("", "info", [])

      assert {:error, "event_type must not be empty"} =
               StructuredAudit.validate_event(event)
    end
  end

  describe "encode_json/1" do
    test "encodes simple map" do
      event = %{
        schema_version: 1,
        component: "gateway",
        event_type: "enroll",
        severity: "info"
      }

      json = StructuredAudit.encode_json(event)

      assert json =~ ~s("schema_version":1)
      assert json =~ ~s("component":"gateway")
      assert json =~ ~s("event_type":"enroll")
      assert json =~ ~s("severity":"info")
    end

    test "encodes nested map" do
      event = %{
        details: %{method: "noise_xx", status: "ok"}
      }

      json = StructuredAudit.encode_json(event)

      # Map key order is non-deterministic, so check for presence of both keys
      assert json =~ ~s("details":{)
      assert json =~ ~s("method":"noise_xx")
      assert json =~ ~s("status":"ok")
      assert json =~ ~s(}})
    end

    test "escapes special characters in strings" do
      event = %{msg: "line1\nline2\ttab"}

      json = StructuredAudit.encode_json(event)

      assert json =~ ~S("line1\nline2\ttab")
    end

    test "encodes nil, booleans, numbers" do
      assert StructuredAudit.encode_json(nil) == "null"
      assert StructuredAudit.encode_json(true) == "true"
      assert StructuredAudit.encode_json(false) == "false"
      assert StructuredAudit.encode_json(42) == "42"
      assert StructuredAudit.encode_json(3.14) == "3.14"
    end

    test "encodes lists" do
      event = %{items: [1, 2, 3]}

      json = StructuredAudit.encode_json(event)

      assert json =~ "[1,2,3]"
    end
  end

  describe "emit_to_file/1" do
    @tag :tmp_dir
    test "writes JSON line to file when ZTLP_AUDIT_LOG_PATH is set", %{tmp_dir: tmp_dir} do
      log_path = Path.join(tmp_dir, "audit.log")
      System.put_env("ZTLP_AUDIT_LOG_PATH", log_path)

      event =
        StructuredAudit.build_event("enroll", "info",
          actor: "device-001@zone.ztlp",
          outcome: "success"
        )

      assert StructuredAudit.emit_to_file(event) == :ok

      content = File.read!(log_path)
      assert content =~ ~s("schema_version":1)
      assert content =~ ~s("event_type":"enroll")
      assert content =~ ~s("actor":"device-001@zone.ztlp")

      System.delete_env("ZTLP_AUDIT_LOG_PATH")
    end

    test "returns :ok when ZTLP_AUDIT_LOG_PATH is not set" do
      System.delete_env("ZTLP_AUDIT_LOG_PATH")

      event = StructuredAudit.build_event("test", "info")

      assert StructuredAudit.emit_to_file(event) == :ok
    end
  end

  describe "audit/3 end-to-end" do
    @tag :tmp_dir
    test "emits event to file and logger", %{tmp_dir: tmp_dir} do
      log_path = Path.join(tmp_dir, "audit.log")
      System.put_env("ZTLP_AUDIT_LOG_PATH", log_path)

      assert StructuredAudit.audit("enroll", "info",
               actor: "device-001@zone.ztlp",
               target: "cert-authority",
               outcome: "success",
               details: %{method: "noise_xx"}
             ) == :ok

      content = File.read!(log_path)
      assert content =~ ~s("schema_version":1)
      assert content =~ ~s("component":"gateway")
      assert content =~ ~s("event_type":"enroll")
      assert content =~ ~s("actor":"device-001@zone.ztlp")

      System.delete_env("ZTLP_AUDIT_LOG_PATH")
    end

    test "returns error on invalid event" do
      assert {:error, "severity must be debug, info, warn, or error"} =
               StructuredAudit.audit("test", "invalid")
    end
  end

  describe "regression tests for PR #230 review comments" do
    # Comment #1/#5 (PR #230 r8): Unicode names should not crash.
    # Tests assert :ok return value; the encoding itself is covered by the
    # <<c::utf8>> fix in escape_control_chars/1.
    test "accepts unicode actor names" do
      assert StructuredAudit.audit("enroll", "info", actor: "josé") == :ok
      assert StructuredAudit.audit("enroll", "info", actor: "Müller") == :ok
      assert StructuredAudit.audit("enroll", "info", actor: "日本語") == :ok
    end

    # Comment #5 (PR #230 r8): Assert that Unicode round-trips through JSON encoding.
    test "preserves unicode in encoded JSON" do
      event = StructuredAudit.build_event("enroll", "info", details: %{name: "josé"})
      json = StructuredAudit.encode_json(event)
      # The encoded JSON should contain the valid UTF-8 representation of "josé"
      assert json =~ ~s("name":"josé")
      # Verify it's valid UTF-8 (String.valid?/1 would raise if not)
      assert String.valid?(json)
    end

    # Comment #2/#6: Control characters should be escaped in JSON
    test "escapes control characters in details" do
      event = StructuredAudit.build_event("enroll", "info", details: %{message: <<0>>})

      json = StructuredAudit.encode_json(event)
      refute json =~ <<0>>
      assert json =~ "\\u0000"
    end

    # Comment #4 (PR #230 r8): File errors should not skip Logger.
    # Capture Logger output and assert it contains the audit event.
    @tag :tmp_dir
    test "attempts logger even when file write fails", %{tmp_dir: tmp_dir} do
      # Point to a path with a nonexistent directory component to force file write failure
      bad_path = Path.join([tmp_dir, "nonexistent_dir", "audit.log"])
      System.put_env("ZTLP_AUDIT_LOG_PATH", bad_path)

      # Capture Logger output to verify the event was logged even though the file write failed.
      # Per comment #4: both sinks are attempted independently; the Logger sink still records
      # the event, and the file error is surfaced afterward.
      log =
        ExUnit.CaptureLog.capture_log(fn ->
          result = StructuredAudit.audit("enroll", "info", actor: "test")
          assert {:error, msg} = result
          assert msg =~ "failed to write audit log"
        end)

      assert log =~ ~s("event_type":"enroll")
      assert log =~ ~s("actor":"test")

      System.delete_env("ZTLP_AUDIT_LOG_PATH")
    end

    # Comment #7 (PR #230 r8): Structs should not crash the map encoder.
    # Use an actual struct (without Enumerable) to prove the `not is_struct` guard works.
    test "handles structs in details without crashing" do
      # %URI{} is a struct without Enumerable implementation
      uri_struct = %URI{path: "/audit", scheme: "https"}
      event = StructuredAudit.build_event("enroll", "info", details: %{uri: uri_struct})

      # This should not raise; the struct should be encoded via the inspect/1 fallback
      assert StructuredAudit.encode_json(event) =~ "uri"
    end

    # Comment #8 (PR #230 r8): Reject non-string actor, target, outcome before sinks.
    test "rejects non-string actor, target, outcome" do
      event = StructuredAudit.build_event("enroll", "info", actor: 42)
      assert {:error, "actor must be a string or nil"} = StructuredAudit.validate_event(event)

      event = StructuredAudit.build_event("enroll", "info", target: 3.14)
      assert {:error, "target must be a string or nil"} = StructuredAudit.validate_event(event)

      event = StructuredAudit.build_event("enroll", "info", outcome: %{key: "value"})
      assert {:error, "outcome must be a string or nil"} = StructuredAudit.validate_event(event)
    end

    # Comment #4 (PR #230 r8): Reject invalid UTF-8 instead of raising.
    test "rejects invalid UTF-8 in actor, target, outcome, and details" do
      event = StructuredAudit.build_event("enroll", "info", actor: <<255, 254, 253>>)
      assert {:error, "actor must be valid UTF-8"} = StructuredAudit.validate_event(event)

      event = StructuredAudit.build_event("enroll", "info", target: <<128, 129>>)
      assert {:error, "target must be valid UTF-8"} = StructuredAudit.validate_event(event)

      event = StructuredAudit.build_event("enroll", "info", outcome: <<200, 201, 202>>)
      assert {:error, "outcome must be valid UTF-8"} = StructuredAudit.validate_event(event)

      event =
        StructuredAudit.build_event("enroll", "info", details: %{peer_id: <<255, 254, 253>>})

      assert {:error, "details must contain valid UTF-8"} = StructuredAudit.validate_event(event)
    end

    # Comment #1/#5: DEL and C1 control chars should be rejected
    test "rejects DEL and C1 control characters" do
      event = StructuredAudit.build_event("enroll", "info", actor: "user\x7Fname")
      assert {:error, "actor contains control characters"} = StructuredAudit.validate_event(event)

      event = StructuredAudit.build_event("enroll", "info", actor: "user\u0080name")
      assert {:error, "actor contains control characters"} = StructuredAudit.validate_event(event)
    end

    # Comment #1/#3 (PR #230 r11): Struct details must not crash audit/3.
    # The old test only called encode_json/1; validation runs before encoding,
    # so the crash path is through audit/3 -> validate_event -> valid_details?.
    test "audit/3 does not crash on structs in details" do
      uri_struct = %URI{path: "/audit", scheme: "https"}

      assert StructuredAudit.audit("enroll", "info", details: %{uri: uri_struct}) == :ok
    end

    test "validate_event accepts structs nested in details maps" do
      event =
        StructuredAudit.build_event("enroll", "info",
          details: %{
            uri: %URI{path: "/audit"},
            nested: %{inner: %Date{year: 2026, month: 12, day: 27}}
          }
        )

      assert StructuredAudit.validate_event(event) == :ok
    end

    # Comment #2 (PR #230 r11): event_type validation parity with Rust AuditEvent::validate.
    test "rejects event_type with invalid punctuation" do
      assert {:error, "event_type must be alphanumeric or _-"} =
               StructuredAudit.audit("enroll!", "info")

      assert {:error, "event_type must be alphanumeric or _-"} =
               StructuredAudit.audit("auth fail", "info")

      assert {:error, "event_type must be alphanumeric or _-"} =
               StructuredAudit.audit("policy@deny", "info")
    end

    test "rejects non-string event_type values" do
      assert {:error, "event_type must be alphanumeric or _-"} =
               StructuredAudit.audit(:enroll, "info")

      assert {:error, "event_type must be alphanumeric or _-"} =
               StructuredAudit.audit(42, "info")

      assert {:error, "event_type must be alphanumeric or _-"} =
               StructuredAudit.audit(%{}, "info")
    end

    test "accepts unicode letters and numbers in event_type" do
      # Unicode letters (Ll, Lo) and numbers (Nd, Nl, No) that Rust accepts
      assert StructuredAudit.audit("enroll_é", "info") == :ok
      assert StructuredAudit.audit("日本語", "info") == :ok
      assert StructuredAudit.audit("test_٠", "info") == :ok
      assert StructuredAudit.audit("test_Ⅰ", "info") == :ok
      assert StructuredAudit.audit("test_²", "info") == :ok
    end

    test "accepts valid ASCII event_type values" do
      assert StructuredAudit.audit("enroll", "info") == :ok
      assert StructuredAudit.audit("auth_fail", "info") == :ok
      assert StructuredAudit.audit("policy-deny", "info") == :ok
      assert StructuredAudit.audit("test_123", "info") == :ok
    end

    # Comment #4 (PR #230 r11): Reject details keys that collide after string conversion.
    test "rejects details keys that collide after string conversion" do
      # {1, 2} and "{1, 2}" both normalize to "{1, 2}" via inspect/1
      event =
        StructuredAudit.build_event("enroll", "info",
          details: %{{1, 2} => "tuple", "{1, 2}" => "text"}
        )

      assert {:error, "details contains keys that collide after string conversion"} =
               StructuredAudit.validate_event(event)

      assert {:error, "details contains keys that collide after string conversion"} =
               StructuredAudit.audit("enroll", "info",
                 details: %{{1, 2} => "tuple", "{1, 2}" => "text"}
               )
    end

    test "rejects atom and binary key collisions in details" do
      # :foo (atom) and "foo" (binary) both normalize to "foo"
      event =
        StructuredAudit.build_event("enroll", "info",
          details: [{:foo, "atom"}, {"foo", "binary"}] |> Map.new()
        )

      assert {:error, "details contains keys that collide after string conversion"} =
               StructuredAudit.validate_event(event)
    end

    test "accepts non-colliding heterogeneous keys" do
      # Atom, binary, integer, and tuple keys that normalize to distinct strings
      details = [{:foo, "atom"}, {"bar", "binary"}, {1, "int"}, {{1, 2}, "tuple"}] |> Map.new()
      event = StructuredAudit.build_event("enroll", "info", details: details)

      assert StructuredAudit.validate_event(event) == :ok
      assert StructuredAudit.audit("enroll", "info", details: details) == :ok
    end

    test "detects key collisions in nested details" do
      event =
        StructuredAudit.build_event("enroll", "info",
          details: %{outer: %{{1, 2} => "tuple", "{1, 2}" => "text"}}
        )

      assert {:error, "details contains keys that collide after string conversion"} =
               StructuredAudit.validate_event(event)
    end
  end
end
