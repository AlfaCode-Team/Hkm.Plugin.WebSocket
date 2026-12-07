using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Hkm.Plugin.Http.Api.Contracts;
using Hkm.Plugin.WebSocket.Api.Contracts;

namespace Hkm.Plugin.WebSocket;

/// <summary>Why an upgrade was refused.</summary>
public enum HandshakeFault
{
    None = 0,
    NotAnUpgrade,
    WrongMethod,
    WrongVersion,
    MissingKey,
    MalformedKey,
    OriginNotAllowed,
}

/// <summary>
/// The RFC 6455 opening handshake, server side.
/// </summary>
/// <remarks>
/// <para>
/// THE ORIGIN CHECK IS THE SECURITY-RELEVANT PART, and it is the one thing here that
/// a browser will not do for you. A WebSocket handshake is NOT subject to the
/// same-origin policy and DOES carry cookies, so without this check any web page a
/// logged-in user visits can open an authenticated socket to this server and read and
/// write as them — cross-site WebSocket hijacking. There is no preflight, no CORS
/// negotiation, and no browser-side refusal: the <c>Origin</c> header is the only
/// signal and the server is the only thing that can act on it.
/// </para>
/// <para>
/// THE ACCEPT KEY IS NOT AUTHENTICATION. Hashing the client's key with the fixed GUID
/// proves only that both ends speak WebSocket — it stops a cached HTTP response or a
/// confused proxy from being mistaken for a successful upgrade. It says nothing about
/// who the client is, and treating it as though it did is the mistake that makes the
/// origin check look optional.
/// </para>
/// </remarks>
public static class WebSocketHandshake
{
    /// <summary>The magic GUID from RFC 6455 §4.2.2.</summary>
    private const string MagicGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    /// <summary>Is this request asking to become a WebSocket?</summary>
    public static bool IsUpgradeRequest(IHttpRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        var upgrade = request.Headers["Upgrade"];
        var connection = request.Headers["Connection"];

        // BOTH HEADERS, AND Connection IS A COMMA LIST. Browsers send
        // "Connection: keep-alive, Upgrade", so an equality test against "Upgrade"
        // rejects every real browser — a bug that presents as "WebSockets do not work
        // in Chrome" with a handshake that looks correct in a unit test.
        return upgrade is not null
            && connection is not null
            && upgrade.Equals("websocket", StringComparison.OrdinalIgnoreCase)
            && connection.Contains("upgrade", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Validate the request and compute the response headers.
    /// </summary>
    public static bool TryAccept(
        IHttpRequest request,
        WebSocketOptions options,
        out string acceptKey,
        out string subProtocol,
        out HandshakeFault fault)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(options);

        acceptKey = string.Empty;
        subProtocol = string.Empty;
        fault = HandshakeFault.None;

        if (!IsUpgradeRequest(request))
        {
            fault = HandshakeFault.NotAnUpgrade;
            return false;
        }

        if (request.Method != "GET")
        {
            fault = HandshakeFault.WrongMethod;
            return false;
        }

        if (request.Headers["Sec-WebSocket-Version"] != "13")
        {
            // 13 is the only version RFC 6455 defines. The refusal must carry
            // Sec-WebSocket-Version: 13 so a client on an older draft knows what to
            // retry with — the caller writes that header.
            fault = HandshakeFault.WrongVersion;
            return false;
        }

        var key = request.Headers["Sec-WebSocket-Key"];

        if (string.IsNullOrEmpty(key))
        {
            fault = HandshakeFault.MissingKey;
            return false;
        }

        // THE KEY MUST BE 16 BASE64-ENCODED BYTES. The length check matters: a client
        // that is not really speaking WebSocket — a scanner, a misrouted request — is
        // refused here rather than being handed a socket.
        Span<byte> decoded = stackalloc byte[32];

        if (!Convert.TryFromBase64String(key, decoded, out var decodedLength) || decodedLength != 16)
        {
            fault = HandshakeFault.MalformedKey;
            return false;
        }

        if (!IsOriginAllowed(request.Headers["Origin"], options))
        {
            // See the type's remarks. This is the cross-site hijacking defence.
            fault = HandshakeFault.OriginNotAllowed;
            return false;
        }

        acceptKey = ComputeAccept(key);
        subProtocol = NegotiateSubProtocol(request.Headers["Sec-WebSocket-Protocol"], options);
        return true;
    }

    /// <summary>The <c>Sec-WebSocket-Accept</c> value for a client key.</summary>
    public static string ComputeAccept(string clientKey)
    {
        ArgumentNullException.ThrowIfNull(clientKey);

        var combined = Encoding.ASCII.GetBytes(clientKey + MagicGuid);

        // SHA-1 IS CORRECT HERE AND IS NOT A WEAKNESS. The spec mandates it, and the
        // value is a protocol handshake marker rather than a security token — nothing
        // is being authenticated, so SHA-1's collision weakness has nothing to act on.
        // Substituting a stronger hash would simply fail the handshake.
        return Convert.ToBase64String(SHA1.HashData(combined));
    }

    /// <summary>
    /// Is the <c>Origin</c> acceptable?
    /// </summary>
    /// <remarks>
    /// An ABSENT Origin is allowed: a non-browser client (a service, a CLI, a mobile
    /// app) does not send one, and those are not subject to the hijacking attack
    /// because nobody else controls what they send. The header is only meaningful
    /// because a browser always sends it and a page cannot forge it.
    /// </remarks>
    private static bool IsOriginAllowed(string? origin, WebSocketOptions options)
    {
        if (options.AllowedOrigins.Count == 0)
        {
            return true;
        }

        if (string.IsNullOrEmpty(origin))
        {
            return true;
        }

        foreach (var allowed in options.AllowedOrigins)
        {
            if (allowed == "*")
            {
                return true;
            }

            if (string.Equals(allowed, origin, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Pick a sub-protocol both sides speak, in the SERVER's preference order.
    /// </summary>
    /// <remarks>
    /// The server's order, not the client's, because the server is the one that knows
    /// which of its protocols is current. Returning a protocol the client did not
    /// offer is a protocol error and fails the connection, so only an intersection is
    /// ever returned.
    /// </remarks>
    private static string NegotiateSubProtocol(string? requested, WebSocketOptions options)
    {
        if (options.SubProtocols.Count == 0 || string.IsNullOrEmpty(requested))
        {
            return string.Empty;
        }

        var offered = requested.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);

        foreach (var mine in options.SubProtocols)
        {
            if (offered.Contains(mine, StringComparer.OrdinalIgnoreCase))
            {
                return mine;
            }
        }

        return string.Empty;
    }

    /// <summary>The status and sentence for a refused handshake.</summary>
    public static (int Status, string Message) Describe(HandshakeFault fault) => fault switch
    {
        HandshakeFault.NotAnUpgrade => (400, "This endpoint expects a WebSocket upgrade."),
        HandshakeFault.WrongMethod => (405, "A WebSocket handshake must be a GET."),
        HandshakeFault.WrongVersion => (426, "Only WebSocket version 13 is supported."),
        HandshakeFault.MissingKey => (400, "Sec-WebSocket-Key is required."),
        HandshakeFault.MalformedKey => (400, "Sec-WebSocket-Key must be 16 base64-encoded bytes."),

        // DELIBERATELY VAGUE. Naming the allowed origins would hand an attacker the
        // list of sites whose users are worth targeting.
        HandshakeFault.OriginNotAllowed => (403, "This origin may not open a WebSocket."),
        _ => (400, "The WebSocket handshake could not be completed."),
    };
}
