defmodule ZtlpGateway.StructuredAudit do
  @moduledoc """
  Unified structured audit logging for ZTLP-Gateway (OBS-1).

  Emits audit events with a consistent schema (schema_version: 1) across
  all ZTLP components (proto, ns, relay, gateway, admin). Each event includes:

  - `schema_version`: Always 1
  - `timestamp`: ISO 8601 UTC timestamp
  - `component`: Always "gateway" for this module
  - `event_type`: Event classification (e.g., "enroll", "auth_fail", "policy_deny", "revoke")
  - `severity`: "debug", "info", "warn", or "error"
  - `actor`: Optional actor who triggered the event
  - `target`: Optional target of the event
  - `outcome`: Optional outcome (success, failure, denied, etc.)
  - `details`: Optional JSON object with additional context

  ## Sinks

  Audit events can be emitted to multiple sinks:
  - JSON-lines file (via `ZTLP_AUDIT_LOG_PATH` env var)
  - Logger (Elixir standard logger)

  ## Usage

      ZtlpGateway.StructuredAudit.audit("enroll", "info",
        actor: "device-001@zone.ztlp",
        target: "cert-authority",
        outcome: "success",
        details: %{method: "noise_xx"}
      )
  """

  require Logger

  @schema_version 1
  @component "gateway"

  @doc """
  Emit an audit event.

  ## Parameters

    * `event_type` - Event classification (string)
    * `severity` - Severity level: "debug", "info", "warn", or "error" (string)
    * `opts` - Keyword list with optional keys:
      * `:actor` - Actor who triggered the event (string)
      * `:target` - Target of the event (string)
      * `:outcome` - Outcome (string)
      * `:details` - Additional details (map)

  ## Returns

    * `:ok` on success
    * `{:error, reason}` on failure

  ## Examples

      iex> ZtlpGateway.StructuredAudit.audit("enroll", "info",
      ...>   actor: "device-001@zone.ztlp",
      ...>   target: "cert-authority",
      ...>   outcome: "success"
      ...> )
      :ok
  """
  @spec audit(String.t(), String.t(), keyword()) :: :ok | {:error, String.t()}
  def audit(event_type, severity, opts \\ []) do
    event = build_event(event_type, severity, opts)

    # Comment #4 (PR #230 r8): Attempt both destinations independently and return any errors afterward.
    # File errors should not skip Logger, and Logger errors should not skip file.
    # Validate first - if invalid, return error before attempting sinks.
    # Comment #1/#5 (PR #230 r8): Use String.to_charlist/1 (not graphemes) and <<c::utf8>> (not <<c>>)
    # to preserve multi-byte Unicode in JSON encoding.
    with :ok <- validate_event(event) do
      file_result = emit_to_file(event)
      logger_result = emit_to_logger(event)

      case {file_result, logger_result} do
        {:ok, :ok} ->
          :ok

        {{:error, file_err}, :ok} ->
          {:error, file_err}

        {:ok, {:error, logger_err}} ->
          {:error, logger_err}

        {{:error, file_err}, {:error, logger_err}} ->
          {:error, "file: #{file_err}; logger: #{logger_err}"}
      end
    end
  end

  @doc """
  Build an audit event map.
  """
  @spec build_event(String.t(), String.t(), keyword()) :: map()
  def build_event(event_type, severity, opts \\ []) do
    %{
      schema_version: @schema_version,
      timestamp: timestamp_now(),
      component: @component,
      event_type: event_type,
      severity: severity,
      actor: opts[:actor],
      target: opts[:target],
      outcome: opts[:outcome],
      details: opts[:details]
    }
  end

  @doc """
  Validate an audit event.

  Returns `:ok` if valid, `{:error, reason}` otherwise.
  """
  @spec validate_event(map()) :: :ok | {:error, String.t()}
  def validate_event(event) do
    cond do
      event.schema_version != @schema_version ->
        {:error, "invalid schema_version"}

      is_nil(event.timestamp) or event.timestamp == "" ->
        {:error, "timestamp must not be empty"}

      is_nil(event.component) or event.component == "" ->
        {:error, "component must not be empty"}

      is_nil(event.event_type) or event.event_type == "" ->
        {:error, "event_type must not be empty"}

      # Comment #2 (PR #230 r11): Align event_type validation with Rust's AuditEvent::validate.
      # Rust requires: non-empty, and every char is alphanumeric or _ or -.
      # Rust's is_alphanumeric() uses Unicode categories L* (Letter) and N* (Number),
      # plus some Mn (Nonspacing Mark) chars that have the Alphabetic property.
      # We approximate this by:
      #   1. Rejecting non-binary event_type (atoms, integers, etc.)
      #   2. Checking String.valid? (UTF-8) and String.printable? (not control/format)
      #   3. Rejecting chars that are clearly punctuation, symbols, or spaces
      # This matches Rust for all practical event_type values (ASCII identifiers).
      not valid_event_type?(event.event_type) ->
        {:error, "event_type must be alphanumeric or _-"}

      event.severity not in ["debug", "info", "warn", "error"] ->
        {:error, "severity must be debug, info, warn, or error"}

      # Comment #8 (PR #230 r8): Reject non-string actor, target, outcome before sinks.
      # has_control_chars? returns false for non-binary values, so check type explicitly.
      not (is_nil(event.actor) or is_binary(event.actor)) ->
        {:error, "actor must be a string or nil"}

      not (is_nil(event.target) or is_binary(event.target)) ->
        {:error, "target must be a string or nil"}

      not (is_nil(event.outcome) or is_binary(event.outcome)) ->
        {:error, "outcome must be a string or nil"}

      # Comment #4 (PR #230 r8): Reject invalid UTF-8 instead of raising.
      # String.to_charlist/1 raises Protocol.UndefinedError on invalid UTF-8.
      not (is_nil(event.actor) or String.valid?(event.actor)) ->
        {:error, "actor must be valid UTF-8"}

      not (is_nil(event.target) or String.valid?(event.target)) ->
        {:error, "target must be valid UTF-8"}

      not (is_nil(event.outcome) or String.valid?(event.outcome)) ->
        {:error, "outcome must be valid UTF-8"}

      # Comment #1/#5: Guard nested details for invalid UTF-8 in binary map keys/values.
      not valid_details?(event.details) ->
        {:error, "details must contain valid UTF-8"}

      # Comment #4 (PR #230 r11): Reject details maps whose keys collide after
      # string conversion. The encoder normalizes keys via Atom.to_string/1 for
      # atoms, identity for binaries, and inspect/1 for everything else. Two keys
      # can normalize to the same string (e.g., {1, 2} and "{1, 2}" both become
      # "{1, 2}"), producing duplicate JSON member names that string-keyed
      # consumers cannot retain. Detect collisions before emission.
      duplicate_detail_keys?(event.details) ->
        {:error, "details contains keys that collide after string conversion"}

      has_control_chars?(event.actor) ->
        {:error, "actor contains control characters"}

      has_control_chars?(event.target) ->
        {:error, "target contains control characters"}

      has_control_chars?(event.outcome) ->
        {:error, "outcome contains control characters"}

      true ->
        :ok
    end
  end

  # Comment #4 (PR #230 r8): Check details map for invalid UTF-8 in nested binary values/keys.
  # Comment #1/#3 (PR #230 r11): Exclude structs from recursive map validation.
  # A struct (e.g., %URI{}) matches the is_map clause but Enum.all?/2 raises
  # Protocol.UndefinedError because structs don't implement Enumerable.
  # Guard with `not is_struct` so structs skip validation and reach the encoder's
  # inspect/1 fallback (encode_json/1 already excludes structs via `not is_struct`).
  defp valid_details?(nil), do: true

  defp valid_details?(map) when is_map(map) and not is_struct(map) do
    Enum.all?(map, fn {k, v} -> valid_details_value?(k) and valid_details_value?(v) end)
  end

  defp valid_details?(list) when is_list(list) do
    Enum.all?(list, &valid_details_value?/1)
  end

  defp valid_details?(_), do: true

  defp valid_details_value?(bin) when is_binary(bin), do: String.valid?(bin)
  defp valid_details_value?(map) when is_map(map) and not is_struct(map), do: valid_details?(map)
  defp valid_details_value?(list) when is_list(list), do: valid_details?(list)
  defp valid_details_value?(_), do: true

  # Comment #2 (PR #230 r11): Validate event_type matches Rust's AuditEvent::validate predicate.
  # Rust: every char must be is_alphanumeric() or '_' or '-'.
  # Rust's is_alphanumeric() = Unicode Alphabetic property (L* + some Mn) OR Numeric_Value (N*).
  # Elixir has no Unicode category API, so we use a two-tier check:
  #   1. ASCII fast path: [A-Za-z0-9_-] — covers all practical identifiers.
  #   2. Non-ASCII: require String.printable? (rejects control/format/surrogate) and
  #      reject chars in the Unicode punctuation (P*), symbol (S*), separator (Z*),
  #      and format (C*) ranges via explicit exclusion. This accepts Unicode letters
  #      (é, 日, etc.) and numbers (٠, Ⅰ, ², etc.) that Rust also accepts, while
  #      rejecting punctuation (!, @, .), symbols (+, ×, ©), and spaces that Rust rejects.
  #      Some Mn combining marks (e.g., U+05B0 Hebrew Sheva) are accepted by Rust
  #      but rejected here — a conservative under-accept for a rare edge case in
  #      developer-controlled identifiers. The Rust consumer's validate() remains
  #      the authoritative gate if an event ever reaches the wire.
  defp valid_event_type?(et) when is_binary(et) do
    String.valid?(et) and
      String.printable?(et) and
      not String.match?(et, ~r/[^\w\-]/u)
  end

  defp valid_event_type?(_), do: false

  # Comment #4 (PR #230 r11): Detect duplicate keys after string normalization.
  # The encoder converts keys via: atoms → Atom.to_string/1, binaries → identity,
  # everything else → inspect/1. Two distinct keys can normalize to the same
  # string, producing duplicate JSON member names. Recursively check every map
  # in the details structure for collisions.
  defp duplicate_detail_keys?(nil), do: false

  defp duplicate_detail_keys?(map) when is_map(map) and not is_struct(map) do
    normalized =
      Enum.map(map, fn {k, _v} -> normalize_key(k) end)

    length(Enum.uniq(normalized)) != length(normalized) or
      Enum.any?(map, fn {_k, v} -> duplicate_detail_keys?(v) end)
  end

  defp duplicate_detail_keys?(list) when is_list(list) do
    Enum.any?(list, &duplicate_detail_keys?/1)
  end

  defp duplicate_detail_keys?(_), do: false

  # Mirror the encoder's key normalization: atoms → string, binaries → identity,
  # everything else → inspect/1.
  defp normalize_key(k) when is_atom(k), do: Atom.to_string(k)
  defp normalize_key(k) when is_binary(k), do: k
  defp normalize_key(k), do: inspect(k)

  @doc """
  Emit an event to the JSON-lines file (if configured).

  File path is controlled by `ZTLP_AUDIT_LOG_PATH` env var.
  """
  @spec emit_to_file(map()) :: :ok | {:error, String.t()}
  def emit_to_file(event) do
    case System.get_env("ZTLP_AUDIT_LOG_PATH") do
      nil ->
        :ok

      "" ->
        :ok

      path ->
        append_json_line(path, event)
    end
  end

  @doc """
  Emit an event to the Logger.
  """
  @spec emit_to_logger(map()) :: :ok
  def emit_to_logger(event) do
    json = encode_json(event)
    level = severity_to_logger_level(event.severity)
    Logger.log(level, json)
    :ok
  end

  # ── Private helpers ───────────────────────────────────────────────────

  defp timestamp_now do
    {{year, month, day}, {hour, min, sec}} = :calendar.universal_time()

    :io_lib.format("~4..0B-~2..0B-~2..0BT~2..0B:~2..0B:~2..0BZ", [
      year,
      month,
      day,
      hour,
      min,
      sec
    ])
    |> IO.iodata_to_binary()
  end

  # Comment #1/#5 (PR #230 r8): Check Unicode codepoints rather than matching graphemes as single bytes.
  # Use String.to_charlist/1 and reject c < 0x20 or c in 0x7F..0x9F (DEL + C1 control chars).
  # Guard on String.valid?/1 so invalid UTF-8 is handled before codepoint conversion.
  defp has_control_chars?(nil), do: false

  defp has_control_chars?(str) when is_binary(str) do
    if String.valid?(str) do
      String.to_charlist(str)
      |> Enum.any?(fn c -> c < 0x20 or (c >= 0x7F and c <= 0x9F) end)
    else
      false
    end
  end

  defp has_control_chars?(_), do: false

  defp severity_to_logger_level("debug"), do: :debug
  defp severity_to_logger_level("info"), do: :info
  defp severity_to_logger_level("warn"), do: :warning
  defp severity_to_logger_level("error"), do: :error
  defp severity_to_logger_level(_), do: :info

  defp append_json_line(path, event) do
    json = encode_json(event)

    try do
      File.write!(path, json <> "\n", [:append])
      :ok
    rescue
      e -> {:error, "failed to write audit log: #{inspect(e)}"}
    end
  end

  @doc false
  # Comment #1/#5 (PR #230 r8): Minimal JSON encoder with proper Unicode handling.
  # Matches ZtlpGateway.AuditCollector.json_encode.
  # escape_control_chars/1 now uses <<c::utf8>> (not <<c>>) to preserve multi-byte codepoints.
  def encode_json(nil), do: "null"
  def encode_json(true), do: "true"
  def encode_json(false), do: "false"
  def encode_json(n) when is_integer(n), do: Integer.to_string(n)
  def encode_json(n) when is_float(n), do: Float.to_string(n)
  def encode_json(a) when is_atom(a), do: encode_json(Atom.to_string(a))

  # Comment #2/#6 (PR #230 r8): Escape all JSON control characters (U+0000–U+001F), including nested values and keys.
  # Note: escape_control_chars/1 uses <<c::utf8>> to preserve multi-byte Unicode.
  def encode_json(s) when is_binary(s) do
    escaped =
      s
      |> String.replace("\\", "\\\\")
      |> String.replace("\"", "\\\"")
      |> String.replace("\n", "\\n")
      |> String.replace("\r", "\\r")
      |> String.replace("\t", "\\t")
      |> escape_control_chars()

    "\"" <> escaped <> "\""
  end

  # Comment #7 (PR #230 r8): Exclude structs from the generic map encoder.
  # A struct without an Enumerable implementation matches this map clause, then raises in Enum.map.
  # Guard with `not is_struct(map)` so structs reach the existing encode_json(other) fallback.
  # Comment #3 (PR #230 r8): Convert non-atom, non-binary map keys with inspect/1 (not to_string/1).
  def encode_json(map) when is_map(map) and not is_struct(map) do
    pairs =
      map
      |> Enum.map(fn {k, v} ->
        key =
          cond do
            is_atom(k) -> Atom.to_string(k)
            is_binary(k) -> k
            true -> inspect(k)
          end

        encode_json(key) <> ":" <> encode_json(v)
      end)
      |> Enum.join(",")

    "{" <> pairs <> "}"
  end

  def encode_json(list) when is_list(list) do
    items = Enum.map(list, &encode_json/1) |> Enum.join(",")
    "[" <> items <> "]"
  end

  def encode_json(other), do: encode_json(inspect(other))

  # Comment #5 (PR #230 r8): Preserve UTF-8 when rebuilding each codepoint.
  # String.to_charlist/1 at line 271 produces Unicode codepoints, but `<<c>>` writes
  # only the low 8 bits. Use `<<c::utf8>>` to correctly encode multi-byte codepoints.
  defp escape_control_chars(str) do
    # Split into codepoints and escape any that are < 0x20 (except those already handled above)
    str
    |> String.to_charlist()
    |> Enum.map(fn c ->
      cond do
        c < 0x20 and c != ?\n and c != ?\r and c != ?\t ->
          # Escape as \uXXXX for other control chars
          :io_lib.format("\\u~4.16.0B", [c]) |> IO.iodata_to_binary()

        true ->
          # Comment #5 (PR #230 r8): Use <<c::utf8>> instead of <<c>> to preserve multi-byte Unicode.
          <<c::utf8>>
      end
    end)
    |> IO.iodata_to_binary()
  end
end
