# Agent and Browser WebSocket Write-Path Audit (2026-12-10)

## Scope

This is a source-level route inventory for the Agent and browser WebSocket code paths. It identifies mutation entry points that must be included in a future server-enforced PostgreSQL write barrier. It does not add a barrier, drain workers, or authorize migration.

## Browser WebSocket RPC forwarding

`handleBrowserEventsWebSocket` authenticates a one-time ticket, revalidates the administrator session for each RPC, decodes a typed message, and dispatches selected operations through `runBrowserHTTPHandler`. The WebSocket is therefore not a separate persistence implementation: it forwards operations into existing HTTP handlers.

Mutation-capable message types observed in the dispatcher include:

- `auth.password.change` → `handlePassword`
- `nodes.config-sync.retry` → `handleRetryNodeConfigSync`
- `agent.binding.generate` → `handleGenerateAgentToken`
- `agent.binding.revoke` → `handleDeleteAgent`
- `mihomo.template.publish` → `handlePublishMihomoTemplate`
- `mihomo.template.apply` → `handleApplyMihomoTemplate`
- `mihomo.template.rollback` → `handleRollbackNodeTemplate`
- `proxy.save` → `handleCreateProxy` or `handleUpdateProxy`
- `proxies.import` → import handler

Read-only RPCs such as overview, list, settings get, template get, and logs get should not be treated as write operations merely because they share the same WebSocket transport. Classification must follow the actual handler and Store call, not the message transport.

## Agent WebSocket Store mutation calls

The Agent WebSocket handler calls the following Store mutation methods in response to Agent-side messages or controller operations:

- `QueueAuthorizedAgentCommand`
- `QueueAgentSmartDNSReadCommand`
- `QueueAgentSmartDNSCommand`
- `UpdateSettings`
- `SaveNodeConfigIfUnchanged`
- `AckAgentCommandWithConfig`

The queue methods share the authorization-checked command insertion transaction. ACK processing persists command results/config state and must be included in the barrier coverage. Status/config request timestamps and generation state persisted through `UpdateSettings` are also database writes, even if they are operational metadata rather than end-user business records.

## HTTP Agent callback surfaces

The HTTP handler package also contains Agent callback operations such as command acknowledgement and binding deletion. They converge on Store methods including `AckAgentCommand`, `DeleteAgentBinding`, `UpdateSettings`, and node configuration persistence. Both HTTP and WebSocket paths must share the same guarded transaction API.

## Required barrier coverage

1. Guard Store transaction creation before any Agent or browser RPC can mutate state.
2. Ensure the barrier lock/generation is held through commit for command queueing, ACK, settings updates, node config saves, password changes, proxy/template mutations, and binding changes.
3. Ensure browser WebSocket forwarding cannot bypass the guarded HTTP/Store boundary.
4. Ensure Agent HTTP callbacks and Agent WebSocket messages use identical barrier semantics.
5. Include retries, duplicate ACKs, reconnect/replay, and command queue cleanup in the fault-injection matrix.
6. If barrier state cannot be read or locked, reject mutations (fail closed); read-only health/status paths may remain available according to explicit policy.

## Validation still required

- Enumerate every switch case in `handleBrowserEventsWebSocket` and classify its downstream handler as read-only, mutating, or mixed.
- Trace every Agent message type through its handler to exact Store transaction boundaries.
- Add integration tests that freeze writes while browser RPCs, Agent ACKs, command queues, and reconnect retries are active.
- Verify that no handler writes directly through a raw DB handle outside the guarded API.

## Explicit non-claims

This document is an audit inventory only. It does not implement the barrier, distributed lock, active-work drain, final sync, unique-writer cutover, or reverse-sync recovery.
