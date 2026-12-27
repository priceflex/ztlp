defmodule ZtlpGateway.StructuredAuditTest do
  use ExUnit.Case, async: true

  alias ZtlpGateway.StructuredAudit

  describe "audit/3" do
    test "emits enroll event with schema_version 1" do
      event = StructuredAudit.build_event("enroll", "info",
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
      event = StructuredAudit.build_event("auth_fail", "warn",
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
      event = StructuredAudit.build_event("policy_deny", "warn",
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
      event = StructuredAudit.build_event("revoke", "info",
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
      event = StructuredAudit.build_event("enroll", "info",
        details: %{method: "noise_xx", handshake_ms: 299}
      )

      assert event.details == %{method: "noise_xx", handshake_ms: 299}
    end
  end

  describe "validate_event/1" do
    test "validates valid event" do
      event = StructuredAudit.build_event("enroll", "info",
        actor: "user@example.ztlp"
      )

      assert StructuredAudit.validate_event(event) == :ok
    end

    test "rejects invalid severity" do
      event = StructuredAudit.build_event("enroll", "invalid", [])

      assert {:error, "severity must be debug, info, warn, or error"} =
               StructuredAudit.validate_event(event)
    end

    test "rejects control chars in actor" do
      event = StructuredAudit.build_event("enroll", "info",
        actor: "user\nname"
      )

      assert {:error, "actor contains control characters"} =
               StructuredAudit.validate_event(event)
    end

    test "rejects control chars in target" do
      event = StructuredAudit.build_event("enroll", "info",
        target: "target\r"
      )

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

      event = StructuredAudit.build_event("enroll", "info",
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
end
