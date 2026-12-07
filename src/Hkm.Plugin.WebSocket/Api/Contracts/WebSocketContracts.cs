using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace Hkm.Plugin.WebSocket.Api.Contracts;

/// <summary>What a frame carries.</summary>
public enum WebSocketMessageType
{
    /// <summary>UTF-8 text. Validated as UTF-8 before it is handed over.</summary>
    Text = 1,

    /// <summary>Opaque bytes.</summary>
    Binary = 2,

    /// <summary>The peer is closing.</summary>
    Close = 8,
}

/// <summary>The RFC 6455 close codes this server sends.</summary>
public enum WebSocketCloseCode
{
    Normal = 1000,
    GoingAway = 1001,
    ProtocolError = 1002,
    UnsupportedData = 1003,
    InvalidPayload = 1007,
    PolicyViolation = 1008,
    MessageTooBig = 1009,
    InternalError = 1011,
}

/// <summary>One received message.</summary>
public readonly struct WebSocketMessage
{
    /// <summary>What it carries.</summary>
    public required WebSocketMessageType Type { get; init; }

    /// <summary>The payload. Empty for a close.</summary>
    public required ReadOnlyMemory<byte> Payload { get; init; }

    /// <summary>The payload decoded as UTF-8. Only meaningful for text.</summary>
    public string Text => System.Text.Encoding.UTF8.GetString(Payload.Span);

    /// <summary>The peer's close code, when this is a close.</summary>
    public WebSocketCloseCode? CloseCode { get; init; }

    /// <summary>The peer's close reason, when it sent one.</summary>
    public string CloseReason { get; init; }
}

/// <summary>An open WebSocket connection.</summary>
/// <remarks>
/// <para>
/// ONE READER AND ONE WRITER, AND THE INTERFACE DOES NOT ENFORCE IT. A WebSocket
/// message can be split across frames, so two concurrent writers interleave their
/// fragments and produce two corrupt messages rather than two messages — and the
/// peer has no way to tell. Serialise writes, or give each a channel.
/// </para>
/// <para>
/// A CLOSE IS A HANDSHAKE, not a disconnect: both sides send a close frame and then
/// the TCP connection goes. <see cref="CloseAsync"/> does its half and waits briefly
/// for the peer's — which is what lets the last message actually arrive instead of
/// being lost to a reset.
/// </para>
/// </remarks>
public interface IWebSocket : IAsyncDisposable
{
    /// <summary>Is the connection still usable?</summary>
    bool IsOpen { get; }

    /// <summary>The sub-protocol that was negotiated, or empty.</summary>
    string SubProtocol { get; }

    /// <summary>
    /// Receive the next complete message, reassembling fragments.
    /// </summary>
    /// <remarks>
    /// Returns a <see cref="WebSocketMessageType.Close"/> message when the peer
    /// closes, rather than throwing. A close is the normal end of a WebSocket and
    /// making it an exception means every consumer writes a catch block for the
    /// expected case.
    /// </remarks>
    ValueTask<WebSocketMessage> ReceiveAsync(CancellationToken cancellationToken = default);

    /// <summary>Send a UTF-8 text message.</summary>
    ValueTask SendAsync(string text, CancellationToken cancellationToken = default);

    /// <summary>Send a binary message.</summary>
    ValueTask SendAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default);

    /// <summary>Send a close frame and wait briefly for the peer's.</summary>
    ValueTask CloseAsync(
        WebSocketCloseCode code = WebSocketCloseCode.Normal,
        string reason = "",
        CancellationToken cancellationToken = default);
}

/// <summary>Limits and policy for a WebSocket connection.</summary>
public sealed class WebSocketOptions
{
    /// <summary>
    /// Largest reassembled message. Default 1 MB.
    /// </summary>
    /// <remarks>
    /// THE FRAGMENTATION ATTACK IS WHY THIS EXISTS SEPARATELY FROM THE FRAME LIMIT.
    /// A client may send a message as unlimited 1-byte continuation frames, each well
    /// under any frame limit, and a server that reassembles without a total bound
    /// grows a buffer until the process dies. The frame limit bounds one read; this
    /// bounds the sum.
    /// </remarks>
    public int MaxMessageBytes { get; set; } = 1024 * 1024;

    /// <summary>Largest single frame payload. Default 64 KB.</summary>
    public int MaxFrameBytes { get; set; } = 64 * 1024;

    /// <summary>
    /// How often to ping an idle connection. Default 30 seconds. Zero disables.
    /// </summary>
    /// <remarks>
    /// A WebSocket through a load balancer or a mobile network dies silently: no FIN
    /// arrives, and the server holds the connection until its own idle timeout. A ping
    /// is the only way to find out, and it is also what stops an intermediary from
    /// dropping an idle connection it believes is dead.
    /// </remarks>
    public TimeSpan PingInterval { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>How long to wait for a pong before closing. Default 10 seconds.</summary>
    public TimeSpan PongTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Origins allowed to open a socket. EMPTY MEANS ALLOW ANY.
    /// </summary>
    /// <remarks>
    /// <para>
    /// SET THIS. A WebSocket handshake is exempt from the same-origin policy and
    /// carries the user's cookies, so a page on any site can open an authenticated
    /// socket to this server from a logged-in visitor's browser — cross-site WebSocket
    /// hijacking, and the browser will not stop it. The <c>Origin</c> header is the
    /// only signal, and checking it is the server's job.
    /// </para>
    /// <para>
    /// Empty is permissive because a token-authenticated socket does not need it and
    /// a default of "same host" would silently break every legitimate cross-origin
    /// client. It is called out here rather than defaulted, because a wrong default
    /// either breaks working deployments or hides a real hole.
    /// </para>
    /// </remarks>
    public IList<string> AllowedOrigins { get; } = new List<string>();

    /// <summary>Sub-protocols this server speaks, in preference order.</summary>
    public IList<string> SubProtocols { get; } = new List<string>();
}
