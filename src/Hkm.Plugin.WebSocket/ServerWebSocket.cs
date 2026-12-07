using System;
using System.Buffers;
using System.Buffers.Binary;
using System.IO.Pipelines;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Hkm.Plugin.Transport.Api.Contracts;
using Hkm.Plugin.WebSocket.Api.Contracts;

namespace Hkm.Plugin.WebSocket;

/// <summary>
/// A WebSocket over a transport connection the HTTP handshake has handed over.
/// </summary>
/// <remarks>
/// <para>
/// CONTROL FRAMES ARE HANDLED INSIDE <see cref="ReceiveAsync"/> AND NEVER SURFACE. A
/// ping is answered with a pong, a pong is noted, and the caller sees neither — so a
/// consumer that only cares about messages does not have to implement the keep-alive
/// protocol correctly in order to stay connected. Getting this wrong is why some
/// WebSocket servers drop connections through a load balancer after a minute.
/// </para>
/// <para>
/// A CONTROL FRAME MAY ARRIVE BETWEEN FRAGMENTS of a message, which the spec requires
/// and which a naive reassembler breaks on: it reads a continuation, finds a ping,
/// and either treats the ping payload as message data or discards the partial
/// message. The fragment buffer is kept separate from the frame loop for exactly that
/// reason.
/// </para>
/// </remarks>
internal sealed class ServerWebSocket : IWebSocket
{
    private readonly IConnection _connection;
    private readonly WebSocketOptions _options;
    private readonly SemaphoreSlim _writeLock = new(1, 1);

    private ArrayBufferWriter<byte>? _fragments;
    private OpCode _fragmentOpCode = OpCode.Continuation;
    private bool _closeSent;
    private bool _closeReceived;
    private int _disposed;

    public ServerWebSocket(IConnection connection, WebSocketOptions options, string subProtocol)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(options);

        _connection = connection;
        _options = options;
        SubProtocol = subProtocol;
    }

    /// <inheritdoc />
    public bool IsOpen => !_closeSent && !_closeReceived && _disposed == 0;

    /// <inheritdoc />
    public string SubProtocol { get; }

    /// <inheritdoc />
    public async ValueTask<WebSocketMessage> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        while (true)
        {
            var result = await _connection.Input.ReadAsync(cancellationToken).ConfigureAwait(false);
            var buffer = result.Buffer;

            if (!WebSocketFrame.TryRead(buffer, _options.MaxFrameBytes, out var header, out var fault))
            {
                if (result.IsCompleted)
                {
                    _connection.Input.AdvanceTo(buffer.Start, buffer.End);
                    _closeReceived = true;
                    return Closed(WebSocketCloseCode.GoingAway, "The connection ended.");
                }

                _connection.Input.AdvanceTo(buffer.Start, buffer.End);
                continue;
            }

            if (fault != FrameFault.None)
            {
                var (code, reason) = WebSocketFrame.Describe(fault);
                _connection.Input.AdvanceTo(buffer.Start, buffer.End);
                await CloseAsync(code, reason, cancellationToken).ConfigureAwait(false);
                return Closed(code, reason);
            }

            var total = header.HeaderLength + header.PayloadLength;

            if (buffer.Length < total)
            {
                // The payload has not all arrived. Examine everything so the next read
                // waits for more, and consume nothing — the header is re-parsed, which
                // is a handful of byte reads and far simpler than carrying a
                // half-decoded frame across reads.
                if (result.IsCompleted)
                {
                    _connection.Input.AdvanceTo(buffer.Start, buffer.End);
                    _closeReceived = true;
                    return Closed(WebSocketCloseCode.ProtocolError, "The connection ended mid-frame.");
                }

                _connection.Input.AdvanceTo(buffer.Start, buffer.End);
                continue;
            }

            var payload = buffer.Slice(header.HeaderLength, header.PayloadLength);
            var bytes = payload.ToArray();
            WebSocketFrame.ApplyMask(bytes, header.MaskKey);

            _connection.Input.AdvanceTo(buffer.GetPosition(total));

            if (header.IsControl)
            {
                var control = await HandleControlAsync(header.OpCode, bytes, cancellationToken).ConfigureAwait(false);

                if (control is { } closed)
                {
                    return closed;
                }

                continue;
            }

            var message = Accumulate(header, bytes, out var reassemblyFault);

            if (reassemblyFault is { } problem)
            {
                await CloseAsync(problem.Code, problem.Reason, cancellationToken).ConfigureAwait(false);
                return Closed(problem.Code, problem.Reason);
            }

            if (message is { } complete)
            {
                return complete;
            }
        }
    }

    /// <summary>
    /// Reassemble fragments, enforcing both the fragmentation rules and the total
    /// size.
    /// </summary>
    private WebSocketMessage? Accumulate(
        FrameHeader header,
        byte[] bytes,
        out (WebSocketCloseCode Code, string Reason)? fault)
    {
        fault = null;

        if (header.OpCode == OpCode.Continuation)
        {
            if (_fragments is null)
            {
                // A continuation with nothing to continue. The peer's state machine and
                // ours disagree, so the payload cannot be trusted to be what it claims.
                fault = (WebSocketCloseCode.ProtocolError, "A continuation frame arrived with no message in progress.");
                return null;
            }
        }
        else if (_fragments is not null)
        {
            // A new data frame while a message is still open. Same disagreement, other
            // direction.
            fault = (WebSocketCloseCode.ProtocolError, "A new message started before the previous one finished.");
            return null;
        }

        if (header.Fin && _fragments is null)
        {
            // THE COMMON CASE: one unfragmented frame, handed over with no copy into a
            // reassembly buffer at all.
            return Complete(header.OpCode, bytes, out fault);
        }

        _fragments ??= new ArrayBufferWriter<byte>(Math.Min(bytes.Length * 2, _options.MaxMessageBytes));

        if (header.OpCode != OpCode.Continuation)
        {
            _fragmentOpCode = header.OpCode;
        }

        // THE TOTAL BOUND, which the per-frame bound cannot provide: a client may send
        // a message as unlimited 1-byte continuations, each legal on its own, and a
        // reassembler without this grows until the process dies.
        if (_fragments.WrittenCount + bytes.Length > _options.MaxMessageBytes)
        {
            _fragments = null;
            fault = (WebSocketCloseCode.MessageTooBig, "The reassembled message exceeds the limit.");
            return null;
        }

        _fragments.Write(bytes);

        if (!header.Fin)
        {
            return null;
        }

        var assembled = _fragments.WrittenMemory.ToArray();
        var opCode = _fragmentOpCode;
        _fragments = null;
        _fragmentOpCode = OpCode.Continuation;

        return Complete(opCode, assembled, out fault);
    }

    private WebSocketMessage? Complete(
        OpCode opCode,
        byte[] bytes,
        out (WebSocketCloseCode Code, string Reason)? fault)
    {
        fault = null;

        if (opCode == OpCode.Text && !IsValidUtf8(bytes))
        {
            // THE SPEC REQUIRES CLOSING ON INVALID UTF-8 IN A TEXT FRAME, with 1007,
            // and it is not pedantry: a decoder that substitutes U+FFFD turns two
            // different byte sequences into one string, which is how a validator and a
            // consumer are made to disagree about what the message said.
            fault = (WebSocketCloseCode.InvalidPayload, "A text frame was not valid UTF-8.");
            return null;
        }

        return new WebSocketMessage
        {
            Type = opCode == OpCode.Text ? WebSocketMessageType.Text : WebSocketMessageType.Binary,
            Payload = bytes,
            CloseReason = string.Empty,
        };
    }

    private async ValueTask<WebSocketMessage?> HandleControlAsync(
        OpCode opCode,
        byte[] payload,
        CancellationToken cancellationToken)
    {
        switch (opCode)
        {
            case OpCode.Ping:
                // ANSWERED HERE, NOT SURFACED. A consumer that only reads messages
                // stays connected without having to know the keep-alive protocol.
                await SendFrameAsync(OpCode.Pong, payload, cancellationToken).ConfigureAwait(false);
                return null;

            case OpCode.Pong:
                return null;

            case OpCode.Close:
                _closeReceived = true;

                var code = WebSocketCloseCode.Normal;
                var reason = string.Empty;

                if (payload.Length >= 2)
                {
                    code = (WebSocketCloseCode)BinaryPrimitives.ReadUInt16BigEndian(payload);

                    if (payload.Length > 2)
                    {
                        reason = Encoding.UTF8.GetString(payload, 2, payload.Length - 2);
                    }
                }

                // THE CLOSING HANDSHAKE IS COMPLETED, not ignored. Echoing the close
                // is what lets the peer know its close was received, so it can drop the
                // TCP connection cleanly instead of waiting for a timeout.
                if (!_closeSent)
                {
                    await SendCloseFrameAsync(code, string.Empty, cancellationToken).ConfigureAwait(false);
                }

                return Closed(code, reason);

            default:
                return null;
        }
    }

    private static WebSocketMessage Closed(WebSocketCloseCode code, string reason) => new()
    {
        Type = WebSocketMessageType.Close,
        Payload = ReadOnlyMemory<byte>.Empty,
        CloseCode = code,
        CloseReason = reason,
    };

    /// <inheritdoc />
    public ValueTask SendAsync(string text, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(text);
        return SendFrameAsync(OpCode.Text, Encoding.UTF8.GetBytes(text), cancellationToken);
    }

    /// <inheritdoc />
    public ValueTask SendAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default) =>
        SendFrameAsync(OpCode.Binary, payload, cancellationToken);

    private async ValueTask SendFrameAsync(OpCode opCode, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken)
    {
        if (_disposed != 0)
        {
            throw new ObjectDisposedException(nameof(ServerWebSocket));
        }

        // SERIALISED, because a frame is a header and then a payload and two
        // concurrent writers interleave them. The result is not two messages in the
        // wrong order — it is two corrupt messages, and the peer closes with a
        // protocol error that names nothing.
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);

        try
        {
            var writer = _connection.Output;
            var headerSpan = writer.GetSpan(10);
            var headerLength = WebSocketFrame.WriteHeader(headerSpan, opCode, payload.Length);
            writer.Advance(headerLength);

            if (!payload.IsEmpty)
            {
                writer.Write(payload.Span);
            }

            await writer.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask CloseAsync(
        WebSocketCloseCode code = WebSocketCloseCode.Normal,
        string reason = "",
        CancellationToken cancellationToken = default)
    {
        if (_closeSent || _disposed != 0)
        {
            return;
        }

        await SendCloseFrameAsync(code, reason, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask SendCloseFrameAsync(WebSocketCloseCode code, string reason, CancellationToken cancellationToken)
    {
        _closeSent = true;

        var reasonBytes = reason.Length == 0 ? Array.Empty<byte>() : Encoding.UTF8.GetBytes(reason);

        // A CLOSE IS A CONTROL FRAME, so its whole payload must fit in 125 bytes —
        // two for the code and 123 for the reason. A longer reason makes the frame
        // illegal, and the peer answers the close with a protocol error, so the reason
        // is truncated rather than allowed to break the close it is explaining.
        if (reasonBytes.Length > WebSocketFrame.MaxControlPayload - 2)
        {
            reasonBytes = reasonBytes[..(WebSocketFrame.MaxControlPayload - 2)];
        }

        var payload = new byte[2 + reasonBytes.Length];
        BinaryPrimitives.WriteUInt16BigEndian(payload, (ushort)code);
        reasonBytes.CopyTo(payload, 2);

        try
        {
            await SendFrameAsync(OpCode.Close, payload, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // The peer may already be gone, which is frequently why we are closing.
        }
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        if (!_closeSent)
        {
            await SendCloseFrameAsync(WebSocketCloseCode.GoingAway, "Server shutting down.", CancellationToken.None)
                .ConfigureAwait(false);
        }

        _writeLock.Dispose();
    }

    /// <summary>
    /// Is this valid UTF-8, with no substitution?
    /// </summary>
    /// <remarks>
    /// A THROWING DECODER, not <c>Encoding.UTF8.GetString</c>. The default decoder
    /// replaces an invalid sequence with U+FFFD and reports success, so a check
    /// written on top of it can never fail — see <see cref="Complete"/> for why the
    /// distinction matters.
    /// </remarks>
    private static bool IsValidUtf8(byte[] bytes)
    {
        if (bytes.Length == 0)
        {
            return true;
        }

        try
        {
            _ = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(bytes);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }
}
