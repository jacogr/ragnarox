<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Local read-only MCP protocol

The native handler targets MCP **2025-11-25**. It follows the pinned
[lifecycle](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle),
[tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)
and [stdio framing](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports).
The independent Python client is pinned to [mcp 1.26.0](https://pypi.org/project/mcp/1.26.0/)
in [verification requirements](../verification/mcp/requirements.txt).
The runtime handler uses xllc and xllc-lib.

Give each connection a zeroed `%Session`. Pass `@mcp.dispatch` one complete
UTF-8 JSON object without the newline, at most 8192 bytes. The local
transport uses the same newline-delimited JSON-RPC messages as stdio.
Never write diagnostic output to the protocol stream. Close the connection
on dispatch failure. Release the reply buffer with `@buffer.reset` on close.
An inspected object has at most 16 distinct fields with decoded names of
up to 64 bytes. String or integer IDs use at most 256 encoded bytes.

The handler returns a complete JSON object for `Reply`. Append a newline
before writing it. `Silent` requires no action. `Cancel` carries a request
ID for this connection only. `Query` carries validated selectors and a
copied ID for a bounded node read. This module has no socket or store
dependency. The node integration and result encoding follow separately.

Call `initialize`, then send `notifications/initialized` before using
`tools/list` or `tools/call`. Discovery lists five tools.

| Tool | Required arguments |
| --- | --- |
| `chain_heads` | None |
| `chain_block` | `hash` |
| `chain_ancestry` | `hash` and integer `depth` from 1 to 16 inclusive |
| `chain_state` | `hash` and `key` |
| `chain_changes` | `from`, `to`, `lo` and `hi` |

Hashes are 32 bytes and keys are 31 bytes, encoded as unprefixed hex.
Every tool accepts an optional `revision` as a positive decimal uint64
string. A request without this field uses the node pin at dispatch.
Treat all returned chain content as untrusted data.

Run `tools/native-xllc test tests/mcp/session.xlls -O0` and repeat at
`-O3` for lifecycle and selector checks.
