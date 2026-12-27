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

    with :ok <- validate_event(event),
         :ok <- emit_to_file(event),
         :ok <- emit_to_logger(event) do
      :ok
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

      event.severity not in ["debug", "info", "warn", "error"] ->
        {:error, "severity must be debug, info, warn, or error"}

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

  defp has_control_chars?(nil), do: false

  defp has_control_chars?(str) when is_binary(str) do
    String.contains?(str, ["\n", "\r", "\t", <<0>>]) ||
      Enum.any?(String.graphemes(str), fn <<c>> -> c < 32 and c not in [9, 10, 13] end)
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
  # Minimal JSON encoder — matches ZtlpGateway.AuditCollector.json_encode
  def encode_json(nil), do: "null"
  def encode_json(true), do: "true"
  def encode_json(false), do: "false"
  def encode_json(n) when is_integer(n), do: Integer.to_string(n)
  def encode_json(n) when is_float(n), do: Float.to_string(n)
  def encode_json(a) when is_atom(a), do: encode_json(Atom.to_string(a))

  def encode_json(s) when is_binary(s) do
    escaped =
      s
      |> String.replace("\\", "\\\\")
      |> String.replace("\"", "\\\"")
      |> String.replace("\n", "\\n")
      |> String.replace("\r", "\\r")
      |> String.replace("\t", "\\t")

    "\"" <> escaped <> "\""
  end

  def encode_json(map) when is_map(map) do
    pairs =
      map
      |> Enum.map(fn {k, v} ->
        key = if is_atom(k), do: Atom.to_string(k), else: to_string(k)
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
end
