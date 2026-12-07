using System;
using System.Buffers;
using System.Collections.Generic;
using System.Threading.Tasks;
using AlfacodeTeam.ServicePlatform.Config;
using AlfacodeTeam.ServicePlatform.Container;
using AlfacodeTeam.ServicePlatform.Contracts;
using Hkm.Plugin.Http.Api.Contracts;
using Hkm.Plugin.WebSocket.Api.Contracts;

namespace Hkm.Plugin.WebSocket;

/// <summary>
/// <c>websocket.protocol</c> — the RFC 6455 handshake and frame codec.
/// </summary>
/// <remarks>
/// It requires <c>http.protocol</c> because a WebSocket starts life as an HTTP
/// request, and nothing else: it has no opinion about routing, does not know what a
/// kernel action is, and has no message broker in it. An application that wants
/// fan-out builds that on top.
/// </remarks>
public sealed class Module : ModuleBase
{
    /// <inheritdoc />
    public override string Solves => "websocket.protocol";

    /// <inheritdoc />
    public override IReadOnlyList<string> Requires => ["http.protocol"];

    /// <inheritdoc />
    public override IReadOnlyList<Type> Exposes => [typeof(WebSocketOptions)];

    /// <inheritdoc />
    public override void Register(ModuleContainer container)
    {
        ArgumentNullException.ThrowIfNull(container);

        container.Bind(_ => new WebSocketOptions(), shared: true);
    }
}

/// <summary>Reads <see cref="WebSocketOptions"/> from configuration.</summary>
public static class WebSocketConfiguration
{
    /// <summary>The options, from the compiled configuration.</summary>
    public static WebSocketOptions From(ConfigRepository config)
    {
        ArgumentNullException.ThrowIfNull(config);

        var options = new WebSocketOptions
        {
            MaxMessageBytes = config.Int("WEBSOCKET_MAX_MESSAGE_BYTES", 1024 * 1024),
            MaxFrameBytes = config.Int("WEBSOCKET_MAX_FRAME_BYTES", 64 * 1024),
            PingInterval = TimeSpan.FromSeconds(config.Int("WEBSOCKET_PING_SECONDS", 30)),
            PongTimeout = TimeSpan.FromSeconds(config.Int("WEBSOCKET_PONG_TIMEOUT_SECONDS", 10)),
        };

        var origins = config.Get("WEBSOCKET_ALLOWED_ORIGINS", string.Empty);

        if (origins.Length > 0)
        {
            foreach (var origin in origins.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            {
                options.AllowedOrigins.Add(origin);
            }
        }

        return options;
    }
}

/// <summary>What runs once a socket is open.</summary>
public delegate Task WebSocketHandler(IHttpContext context, IWebSocket socket);

/// <summary>
/// Upgrades a matching request to a WebSocket and runs a handler on it.
/// </summary>
/// <remarks>
/// <para>
/// IT TAKES THE CONNECTION OVER AND NEVER RETURNS IT. Once the 101 is written the
/// bytes on that socket are frames, not HTTP, so the HTTP connection loop must not
/// read from it again. That is why this writes the handshake response directly to the
/// connection's output rather than through <see cref="IHttpResponse"/> — the response
/// writer would frame it as a normal response, with a <c>Content-Length</c> or a
/// chunked body, and the client would be reading chunk headers as frame headers.
/// </para>
/// </remarks>
public sealed class WebSocketMiddleware : IHttpMiddleware
{
    private readonly string _path;
    private readonly WebSocketHandler _handler;
    private readonly WebSocketOptions _options;

    public WebSocketMiddleware(string path, WebSocketHandler handler, WebSocketOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(handler);

        _path = path;
        _handler = handler;
        _options = options ?? new WebSocketOptions();
    }

    /// <inheritdoc />
    /// <remarks>
    /// 15: after security, before routing. An upgrade is not a request a router can
    /// usefully dispatch — the response is not an HTTP response — so it is claimed
    /// before routing gets the chance.
    /// </remarks>
    public int Order => 15;

    /// <inheritdoc />
    public async Task InvokeAsync(IHttpContext context, HttpDelegate next)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(next);

        if (!string.Equals(context.Request.Path, _path, StringComparison.Ordinal)
            || !WebSocketHandshake.IsUpgradeRequest(context.Request))
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        if (!WebSocketHandshake.TryAccept(context.Request, _options, out var accept, out var subProtocol, out var fault))
        {
            var (status, message) = WebSocketHandshake.Describe(fault);

            context.Response.StatusCode = status;
            context.Response.ContentType = "text/plain; charset=utf-8";

            if (fault == HandshakeFault.WrongVersion)
            {
                // The refusal has to say which version IS supported, or a client on an
                // old draft has nothing to retry with.
                context.Response.Headers.Set("Sec-WebSocket-Version", "13");
            }

            await context.Response.WriteAsync(message + "\n", context.RequestAborted).ConfigureAwait(false);
            await context.Response.CompleteAsync(context.RequestAborted).ConfigureAwait(false);
            return;
        }

        // MARKED BEFORE THE 101 GOES OUT, so that even a fault while writing it leaves
        // the connection loop knowing not to put an HTTP response on this socket.
        context.Items[HttpContextKeys.ConnectionHijacked] = true;

        await WriteHandshakeAsync(context, accept, subProtocol).ConfigureAwait(false);

        var socket = new ServerWebSocket(context.Connection, _options, subProtocol);

        await using (socket.ConfigureAwait(false))
        {
            try
            {
                await _handler(context, socket).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // The connection went away. Normal.
            }
            catch (Exception)
            {
                // A handler fault closes the socket with 1011 and says nothing else:
                // the exception's text would go to the peer, and it names internals.
                await socket.CloseAsync(WebSocketCloseCode.InternalError, "Internal error.").ConfigureAwait(false);
                throw;
            }
        }

        // NOT Connection.Abort(). The HTTP loop already knows to stop — see the
        // ConnectionHijacked flag above — and an abort here would be a hard close that
        // discards the send buffer, throwing away the close frame written a moment
        // earlier and handing the peer a TCP reset in place of the close code that
        // explains why. The transport's own dispose completes the output and waits for
        // the send loop, which is what makes the close actually arrive.
    }

    private static async Task WriteHandshakeAsync(IHttpContext context, string accept, string subProtocol)
    {
        var builder = new System.Text.StringBuilder(160)
            .Append("HTTP/1.1 101 Switching Protocols\r\n")
            .Append("Upgrade: websocket\r\n")
            .Append("Connection: Upgrade\r\n")
            .Append("Sec-WebSocket-Accept: ").Append(accept).Append("\r\n");

        if (subProtocol.Length > 0)
        {
            builder.Append("Sec-WebSocket-Protocol: ").Append(subProtocol).Append("\r\n");
        }

        builder.Append("\r\n");

        var bytes = System.Text.Encoding.ASCII.GetBytes(builder.ToString());
        var writer = context.Connection.Output;
        writer.Write(bytes);
        await writer.FlushAsync(context.RequestAborted).ConfigureAwait(false);
    }
}
