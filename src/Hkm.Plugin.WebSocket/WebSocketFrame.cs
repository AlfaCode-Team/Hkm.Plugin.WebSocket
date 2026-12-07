using System;
using System.Buffers;
using System.Buffers.Binary;

namespace Hkm.Plugin.WebSocket;

/// <summary>The RFC 6455 opcodes.</summary>
internal enum OpCode : byte
{
    Continuation = 0x0,
    Text = 0x1,
    Binary = 0x2,
    Close = 0x8,
    Ping = 0x9,
    Pong = 0xA,
}

/// <summary>One frame's header, as parsed.</summary>
internal readonly struct FrameHeader
{
    public required bool Fin { get; init; }

    public required OpCode OpCode { get; init; }

    public required bool Masked { get; init; }

    public required long PayloadLength { get; init; }

    public required uint MaskKey { get; init; }

    /// <summary>How many bytes the header itself took.</summary>
    public required int HeaderLength { get; init; }

    public bool IsControl => ((byte)OpCode & 0x8) != 0;
}

/// <summary>Why a frame was rejected.</summary>
internal enum FrameFault
{
    None = 0,
    ReservedBitsSet,
    UnknownOpCode,
    NotMasked,
    FragmentedControlFrame,
    ControlFrameTooLong,
    PayloadTooLong,
    LengthNotMinimal,
}

/// <summary>
/// Reads and writes RFC 6455 frames.
/// </summary>
/// <remarks>
/// <para>
/// EVERY CHECK IN <see cref="TryRead"/> IS A SPEC REQUIREMENT WITH A SECURITY
/// CONSEQUENCE, and a codec that skips any of them is exploitable rather than merely
/// lenient:
/// </para>
/// <list type="bullet">
/// <item><description>
/// A CLIENT FRAME MUST BE MASKED. The mask exists so that a malicious page cannot
/// make a browser emit bytes it chose onto a socket that an intermediary might read
/// as a different protocol — the cache-poisoning attack the masking rule was added
/// for. Accepting an unmasked client frame removes that protection entirely.
/// </description></item>
/// <item><description>
/// THE LENGTH MUST BE MINIMALLY ENCODED. 126 bytes sent with the 8-byte length form
/// is how two implementations are made to disagree about where a frame ends, which
/// is frame smuggling through a proxy.
/// </description></item>
/// <item><description>
/// A CONTROL FRAME CANNOT BE FRAGMENTED OR EXCEED 125 BYTES. Both exist so that a
/// close or a ping can always be handled immediately, without buffering.
/// </description></item>
/// <item><description>
/// THE RESERVED BITS MUST BE CLEAR unless an extension negotiated them. This server
/// negotiates none, so a set bit means the peer believes something is in effect that
/// is not — and the payload will not be what the framing says.
/// </description></item>
/// </list>
/// </remarks>
internal static class WebSocketFrame
{
    public const int MaxControlPayload = 125;

    /// <summary>
    /// Try to read one frame header out of the buffer.
    /// </summary>
    public static bool TryRead(
        in ReadOnlySequence<byte> buffer,
        long maxFrameBytes,
        out FrameHeader header,
        out FrameFault fault)
    {
        header = default;
        fault = FrameFault.None;

        if (buffer.Length < 2)
        {
            return false;
        }

        Span<byte> prefix = stackalloc byte[14];
        var available = (int)Math.Min(buffer.Length, 14);
        buffer.Slice(0, available).CopyTo(prefix);

        var first = prefix[0];
        var second = prefix[1];

        var fin = (first & 0x80) != 0;
        var reserved = first & 0x70;
        var opCode = (OpCode)(first & 0x0F);
        var masked = (second & 0x80) != 0;
        long length = second & 0x7F;
        var offset = 2;

        if (reserved != 0)
        {
            fault = FrameFault.ReservedBitsSet;
            return true;
        }

        if (opCode is not (OpCode.Continuation or OpCode.Text or OpCode.Binary
            or OpCode.Close or OpCode.Ping or OpCode.Pong))
        {
            fault = FrameFault.UnknownOpCode;
            return true;
        }

        if (!masked)
        {
            // See the type's remarks. This is not pedantry: it is the reason masking
            // exists.
            fault = FrameFault.NotMasked;
            return true;
        }

        if (length == 126)
        {
            if (available < 4)
            {
                return false;
            }

            length = BinaryPrimitives.ReadUInt16BigEndian(prefix[2..4]);
            offset = 4;

            if (length < 126)
            {
                fault = FrameFault.LengthNotMinimal;
                return true;
            }
        }
        else if (length == 127)
        {
            if (available < 10)
            {
                return false;
            }

            var extended = BinaryPrimitives.ReadUInt64BigEndian(prefix[2..10]);

            // THE HIGH BIT MUST BE CLEAR: the spec says the 64-bit length is unsigned
            // with the most significant bit zero. Reading it into a signed long
            // without the check turns 0x8000... into a negative length, and every
            // bound below is then trivially satisfied.
            if (extended > long.MaxValue)
            {
                fault = FrameFault.PayloadTooLong;
                return true;
            }

            length = (long)extended;
            offset = 10;

            if (length <= ushort.MaxValue)
            {
                fault = FrameFault.LengthNotMinimal;
                return true;
            }
        }

        var opIsControl = ((byte)opCode & 0x8) != 0;

        if (opIsControl)
        {
            if (!fin)
            {
                fault = FrameFault.FragmentedControlFrame;
                return true;
            }

            if (length > MaxControlPayload)
            {
                fault = FrameFault.ControlFrameTooLong;
                return true;
            }
        }
        else if (length > maxFrameBytes)
        {
            // CHECKED ON THE DECLARED LENGTH, before a byte of payload is buffered.
            fault = FrameFault.PayloadTooLong;
            return true;
        }

        if (available < offset + 4)
        {
            return false;
        }

        var maskKey = BinaryPrimitives.ReadUInt32BigEndian(prefix[offset..(offset + 4)]);

        header = new FrameHeader
        {
            Fin = fin,
            OpCode = opCode,
            Masked = true,
            PayloadLength = length,
            MaskKey = maskKey,
            HeaderLength = offset + 4,
        };

        return true;
    }

    /// <summary>
    /// XOR a payload with its mask, in place.
    /// </summary>
    /// <remarks>
    /// Four bytes at a time where the alignment allows it. The mask is a 32-bit key
    /// applied cyclically, so unmasking is the hottest loop in the codec — every byte
    /// a client sends goes through it — and doing it a byte at a time is four times
    /// the work for the same result.
    /// </remarks>
    public static void ApplyMask(Span<byte> payload, uint maskKey, int alreadyProcessed = 0)
    {
        Span<byte> key = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(key, maskKey);

        var i = 0;

        // The cycle position carries across calls, so a payload unmasked in several
        // chunks stays aligned with the key. Getting this wrong corrupts everything
        // after the first chunk — and only for messages large enough to be split,
        // which is exactly the case a small test never reaches.
        var phase = alreadyProcessed & 3;

        if (phase == 0 && payload.Length >= 8)
        {
            var wide = System.Runtime.InteropServices.MemoryMarshal.Cast<byte, uint>(payload);
            var wideKey = System.Runtime.InteropServices.MemoryMarshal.Read<uint>(key);

            for (var w = 0; w < wide.Length; w++)
            {
                wide[w] ^= wideKey;
            }

            i = wide.Length * 4;
        }

        for (; i < payload.Length; i++)
        {
            payload[i] ^= key[(i + phase) & 3];
        }
    }

    /// <summary>
    /// Write a server frame header. Server frames are never masked.
    /// </summary>
    /// <returns>How many bytes were written.</returns>
    public static int WriteHeader(Span<byte> destination, OpCode opCode, long payloadLength, bool fin = true)
    {
        destination[0] = (byte)((fin ? 0x80 : 0x00) | (byte)opCode);

        if (payloadLength <= 125)
        {
            destination[1] = (byte)payloadLength;
            return 2;
        }

        if (payloadLength <= ushort.MaxValue)
        {
            destination[1] = 126;
            BinaryPrimitives.WriteUInt16BigEndian(destination[2..4], (ushort)payloadLength);
            return 4;
        }

        destination[1] = 127;
        BinaryPrimitives.WriteUInt64BigEndian(destination[2..10], (ulong)payloadLength);
        return 10;
    }

    /// <summary>The close code and status for a framing fault.</summary>
    public static (Api.Contracts.WebSocketCloseCode Code, string Reason) Describe(FrameFault fault) => fault switch
    {
        FrameFault.ReservedBitsSet => (Api.Contracts.WebSocketCloseCode.ProtocolError, "Reserved bits set with no extension negotiated."),
        FrameFault.UnknownOpCode => (Api.Contracts.WebSocketCloseCode.ProtocolError, "Unknown opcode."),
        FrameFault.NotMasked => (Api.Contracts.WebSocketCloseCode.ProtocolError, "A client frame must be masked."),
        FrameFault.FragmentedControlFrame => (Api.Contracts.WebSocketCloseCode.ProtocolError, "A control frame cannot be fragmented."),
        FrameFault.ControlFrameTooLong => (Api.Contracts.WebSocketCloseCode.ProtocolError, "A control frame payload cannot exceed 125 bytes."),
        FrameFault.LengthNotMinimal => (Api.Contracts.WebSocketCloseCode.ProtocolError, "The payload length is not minimally encoded."),
        FrameFault.PayloadTooLong => (Api.Contracts.WebSocketCloseCode.MessageTooBig, "The frame is larger than this server accepts."),
        _ => (Api.Contracts.WebSocketCloseCode.ProtocolError, "The frame could not be parsed."),
    };
}
