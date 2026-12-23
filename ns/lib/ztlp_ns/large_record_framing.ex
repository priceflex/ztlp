defmodule ZtlpNs.LargeRecordFraming do
  @moduledoc """
  NS large-record length-prefixed TCP framing helper (S11).
  
  Supports PQ-sized records (>1232 byte UDP MTU, up to 64 KiB) with:
  - 4-byte big-endian length prefix
  - Strict max-frame cap (65,536 bytes, DoS protection)
  - Incremental chunked decoding
  - Authenticated envelope check
  """

  @max_frame_size 65_536
  @header_size 4

  @doc """
  Encode a record with length prefix for TCP transmission.
  
  Returns `{:ok, binary}` with 4-byte big-endian length prefix followed by the record.
  Returns `{:error, :record_too_large}` if record exceeds 65,536 bytes.
  """
  @spec encode(binary()) :: {:ok, binary()} | {:error, atom()}
  def encode(record) when is_binary(record) do
    size = byte_size(record)
    
    if size > @max_frame_size do
      {:error, :record_too_large}
    else
      <<size::big-unsigned-32, record::binary>> = <<size::big-unsigned-32, record::binary>>
      {:ok, <<size::big-unsigned-32, record::binary>>}
    end
  end

  @doc """
  Decode a length-prefixed frame from a binary buffer.
  
  Returns:
  - `{:ok, record, rest}` - Successfully decoded record and remaining buffer
  - `{:error, :incomplete}` - Not enough data for a complete frame
  - `{:error, :frame_too_large}` - Frame exceeds maximum size
  - `{:error, :invalid_length}` - Invalid length prefix
  """
  @spec decode(binary()) ::
  {:ok, binary(), binary()}
  | {:error, :incomplete}
  | {:error, :frame_too_large}
  | {:error, :invalid_length}
def decode(buffer) when is_binary(buffer) do
    if byte_size(buffer) < @header_size do
      {:error, :incomplete}
    else
      <<size::big-unsigned-32, rest::binary>> = buffer

      cond do
        size > @max_frame_size ->
          {:error, :frame_too_large}

        byte_size(rest) < size ->
          {:error, :incomplete}

        true ->
          <<record::binary-size(size), remaining::binary>> = rest
          {:ok, record, remaining}
      end
    end
  end

  @doc """
  Incrementally decode multiple frames from a buffer.
  
  Returns `{:ok, records, remaining_buffer}` where records is a list of decoded records.
  Stops when buffer is incomplete or empty.
  """
  @spec decode_all(binary()) :: {:ok, [binary()], binary()}
  def decode_all(buffer) when is_binary(buffer) do
    do_decode_all(buffer, [])
  end

  defp do_decode_all(buffer, acc) do
    case decode(buffer) do
      {:ok, record, rest} ->
        do_decode_all(rest, [record | acc])
      {:error, :incomplete} ->
        {:ok, Enum.reverse(acc), buffer}
      {:error, reason} ->
        {:error, reason}
    end
  end

  @doc """
  Create a streaming decoder that processes chunks incrementally.
  
  Returns a function that takes a chunk and optional state, and returns 
  `{:ok, records, decoder_state}` or `{:error, reason}`.
  
  The decoder_state should be passed to subsequent calls to preserve buffered data
  between chunks.
  """
  @spec streaming_decoder() :: (binary(), binary() -> 
    {:ok, [binary()], binary()} | {:error, atom()})
  def streaming_decoder() do
    fn chunk, state ->
      streaming_decode_chunk(chunk, state)
    end
  end
  
  defp streaming_decode_chunk(chunk, state) do
    combined = state <> chunk
    
    case decode_all(combined) do
      {:ok, records, remaining} ->
        {:ok, records, remaining}
      {:error, reason} ->
        {:error, reason}
    end
  end

  @doc """
  Validate that a record fits within protocol limits.
  
  Returns `:ok` if valid, `{:error, reason}` otherwise.
  """
  @spec validate_record(binary()) :: :ok | {:error, atom()}
  def validate_record(record) when is_binary(record) do
    size = byte_size(record)
    
    cond do
      size == 0 ->
        {:error, :empty_record}
      size > @max_frame_size ->
        {:error, :record_too_large}
      true ->
        :ok
    end
  end

  @doc """
  Create an authenticated envelope with HMAC-SHA256.
  
  Takes a key and record, returns `{:ok, envelope}` where envelope is:
  32-byte HMAC ‖ 4-byte length ‖ record
  
  Returns `{:error, :record_too_large}` if record is too large.
  """
  @spec create_authenticated_envelope(binary(), binary()) :: 
    {:ok, binary()} | {:error, atom()}
  def create_authenticated_envelope(key, record) when is_binary(key) and is_binary(record) do
    case validate_record(record) do
      :ok ->
        hmac = :crypto.mac(:hmac, :sha256, key, record)
        {:ok, envelope} = encode(record)
        {:ok, hmac <> envelope}
      error ->
        error
    end
  end

  @doc """
  Verify and extract a record from an authenticated envelope.
  
  Takes a key and envelope, returns `{:ok, record}` if HMAC verifies,
  `{:error, :invalid_hmac}` if verification fails.
  """
  @spec verify_authenticated_envelope(binary(), binary()) :: 
    {:ok, binary()} | {:error, atom()}
  def verify_authenticated_envelope(key, envelope) when is_binary(key) and is_binary(envelope) do
    if byte_size(envelope) < 36 do
      {:error, :invalid_envelope}
    else
      <<hmac::binary-size(32), frame::binary>> = envelope
      
      case decode(frame) do
        {:ok, record, ""} ->
          expected_hmac = :crypto.mac(:hmac, :sha256, key, record)
          
          if hmac == expected_hmac do
            {:ok, record}
          else
            {:error, :invalid_hmac}
          end
        _ ->
          {:error, :invalid_frame}
      end
    end
  end

  @doc """
  Get the maximum frame size supported by this module.
  """
  @spec max_frame_size() :: pos_integer()
  def max_frame_size(), do: @max_frame_size

  @doc """
  Get the header size (length prefix size) in bytes.
  """
  @spec header_size() :: pos_integer()
  def header_size(), do: @header_size
end