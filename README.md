# Hkm.Plugin.WebSocket

The RFC 6455 upgrade handshake and frame codec, over a transport connection the HTTP plugin hands over.

A plugin for the [AlfacodeTeam Service Platform](https://github.com/AlfaCode-Team/AlfacodeTeam.ServicePlatform) — the Gated Demand Architecture kernel for .NET. Pure C#, Base Class Library only, no third-party dependencies.

```
dotnet add package Hkm.Plugin.WebSocket
```

## What it declares

`module.json` is the single source of truth the kernel reads at boot. This section is generated from it.

| | |
|---|---|
| **Solves** | `websocket.protocol` |
| **Requires** | `http.protocol` |
| **Exposes** | `IWebSocket`, `WebSocketOptions` |

### Configuration

Every one of these is declared in `module.json`. A key the module reads but does not declare fails the boot rather than reading as absent.

| Key | Type | Default |
|---|---|---|
| `WEBSOCKET_MAX_MESSAGE_BYTES` | int | `1048576` |
| `WEBSOCKET_MAX_FRAME_BYTES` | int | `65536` |
| `WEBSOCKET_PING_SECONDS` | int | `30` |
| `WEBSOCKET_PONG_TIMEOUT_SECONDS` | int | `10` |
| `WEBSOCKET_ALLOWED_ORIGINS` | string | `""` |

## Package dependencies

Pinned to an **exact** version, deliberately:

- [`Hkm.Plugin.Http`](https://github.com/AlfaCode-Team/Hkm.Plugin.Http)
- [`AlfacodeTeam.ServicePlatform.Kernel`](https://github.com/AlfaCode-Team/AlfacodeTeam.ServicePlatform)

The whole platform ships on one version number. A plugin references the kernel and sometimes a sibling, and .NET resolves those references at **build** time but binds them at **load** time: a signature that changed between two independently-versioned packages is not a compile error in the consuming application, it is a `MissingMethodException` the first time that code path runs. So every first-party reference here is written `[0.1.0]` — in brackets, meaning that version and no other — and the combination you restore is the combination that was built and tested together.

## Composing it

How the twelve plugins order themselves, what each security decision costs, and how to run them as a service are documented once for the whole set, in [the kernel repository](https://github.com/AlfaCode-Team/AlfacodeTeam.ServicePlatform/blob/main/plugins/README.md).

## Licence

MIT. See [LICENSE](LICENSE).
