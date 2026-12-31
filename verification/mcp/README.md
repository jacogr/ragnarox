<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Native local transport checks

The opt-in relay check runs outside the routine test tree. It copies a
native test binary into an owner-only directory and clears PATH for
every invocation. Python provides the independent socket peer during
verification. The command itself calls the same xllc `@mcp.stdio` used
for the built-in stdio entry point.

```sh
for level in 0 3; do
  tools/native-xllc build verification/mcp/relay.xlls -O"$level" -o build/relay
  python3 -B verification/mcp/relay.py build/relay
done
```

The check requires prompt failure without a connection when stdin, stdout
or both are closed. It also covers pathname limits, ownership and mode checks,
refusal to replace links, regular files or live listeners, cleanup of a
stale private socket and byte-for-byte relay across fragmented transfers.
The local listener requires the node's exclusive data directory lock
throughout its lifetime. Only the server may remove a stale socket.

The client command takes an absolute directory without a trailing slash
or NUL. The pathname including `/mcp.sock` and the terminating NUL must fit
the target's `sun_path`. The client and server use identical newline-delimited
JSON-RPC messages. Each direction of the relay retains at most 4096 bytes.
