# How Box accepts inbound connections

Ingress lets callers reach a server that the agent runs, such as an HTTP, MCP, or A2A server. Box
listens for callers in its trusted process, outside every sandbox, and relays each caller's TCP
connection to the agent's port. Ingress is optional and experimental: a box has none unless
`[experimental-features]` sets `ingress = true` and `[agent]` declares `[[agent.ingress]]` entries.

Ingress is a relay, not an access control. Box does not authenticate a caller, and no policy
decision covers one. The host that runs the box decides who can reach `listen`. On macOS, callers
can also reach the agent's port without the relay.

| Ingress | What it does |
|---|---|
| Accepts | A TCP connection on each `listen` address. |
| Relays | The caller's bytes to the agent's `workload_port`, and the agent's bytes back, until both sides close. |
| Reads | With `protocol = "http"` only: each HTTP/1.1 request and response head as it passes, to name each request with an invocation id. See [HTTP mode](#http-mode). |
| Removes | With a `withhold` list only: the named headers from each request head, before the agent reads it. See [withheld headers](#withheld-headers). |
| Does not | Authenticate or authorize a caller, end TLS, change any other byte, log a caller's identity, or pass on a caller's address. |
| Changes | Nothing about what the agent can reach. The agent stays in its sandbox, and policy still decides everything it does. |

## What the host must provide

Box and the host share the work. Box carries bytes to the agent. The host decides who may send them.

| Box does | The host must do |
|---|---|
| Binds each `listen` address before the agent starts, and refuses a setting it cannot honour. | Make `listen` reachable only by callers it trusts: an authenticating front such as AgentCore Runtime, a reverse proxy that checks identity, a firewall, or a loopback address on a host where it trusts every local user. |
| Relays each caller to the agent's port, up to a limit that Box sets from its open-file limit. A further caller waits until one closes. | Rate-limit and authorize callers, if the agent needs it. |
| Keeps the agent in its sandbox while it serves callers. | Expect Box to admit every caller that reaches `listen`. Box does not refuse one. |
| On macOS, lets the agent listen only on its `workload_port`s. | On macOS, accept that local processes can reach the agent directly, or not run an agent server there. See [Who can reach the agent](#who-can-reach-the-agent). |

A `listen` of `0.0.0.0` accepts a caller from any address that can reach the host on that port.
Use it only when something in front of the host authenticates callers.

A `listen` of `127.0.0.1` keeps out other machines, but it admits every local process of every
user, a page in a local browser within the browser's rules, and on Linux a tool or local MCP server
with `network.contain_egress = false`. So a loopback `listen` is an access control only on a host
with one trusted user.

The agent's server sees each caller's connection come from `127.0.0.1`. Box sends no PROXY header
and no forwarded address. So the server must not trust a caller because of its address. The bytes
pass unchanged, so an HTTP server can check the `Host` and `Origin` headers. That check is the
defence against DNS rebinding when `listen` is a loopback address.

## How a caller reaches the agent

For each caller, Box accepts the connection on `listen`, opens a new connection to the agent's
`workload_port` on `127.0.0.1`, and copies bytes both ways. Any protocol over TCP works, and the
agent's code does not change. How Box opens the second connection depends on the operating system.

```mermaid
flowchart LR
  C["Caller"] -->|"TCP to listen"| L
  subgraph T["Box's trusted process"]
    L["Ingress listener"] -->|"accepted caller"| R["Relay"]
  end
  subgraph S["Agent's sandbox"]
    A["Agent's server on workload_port"]
  end
  R -->|"new connection per caller"| A
```

### Linux

The agent runs in its own network namespace, which holds only a loopback. Nothing outside the
sandbox can connect to the agent's port, not even Box's trusted process. For each caller, Box asks
the sandbox's PID 1, which is Box's own code and not the agent's, for a TCP socket. PID 1 creates
the socket in the sandbox's network and passes it back unconnected. The trusted process connects it
to `127.0.0.1:workload_port`, with a timeout, and joins it with the caller's connection. The relay
is the only way in.

### macOS

macOS has no network namespaces, so the agent shares the Mac's network. Box adds a Seatbelt rule
that lets the agent listen on each `workload_port` and on no other port. The relay connects to
`127.0.0.1:workload_port` on the Mac's loopback. Seatbelt limits which port the agent listens on,
not who connects to it, so the relay is the supported way in but not the only one.

<a id="http-mode"></a>

## HTTP mode

An entry with `protocol = "http"` relays the same bytes in the same order, and also reads them. The
relay copies each direction in its own loop: it reads a chunk, hands it to an HTTP/1.1 reader, and
then writes it. The reader never holds a byte back and never waits, so the relay's pace is the pace
of the two sockets. `TCP_NODELAY` stays on both sockets. An entry that withholds headers is the one
exception: it holds each request head until it is whole ([withheld headers](#withheld-headers)).

The reader follows each direction in order. On the caller's side it reads a request head, then the
body by `Content-Length` or chunked coding, then the next head, so keep-alive requests are each
read. On the agent's side it matches the final response to the open request, skips interim `1xx`
responses, and reads the body by length, by chunked coding, or until the agent closes, to find
where the response ends. A `HEAD` request, a `204`, and a `304` have no body. We read a connection
one request at a time: agent runtimes send one request per connection at a time, and matching
pipelined responses would add state for no caller we serve.

The reader is strict, because a request it frames differently from the agent's server would name
the wrong request. It reads heads and chunk sizes with `httparse` and its strict defaults: a method
and a header name must be tokens, a value must hold no control character but a tab, a folded line
is refused, and the version must be `HTTP/1.1` or `HTTP/1.0`. The reader adds what `httparse`
allows: every line must end with CRLF, a request target must be visible ASCII, a status must be at
least 100, a response head may not start with an empty line, and a chunk-size line must start with
a hex digit. Anything else stops the reading, and the bytes still pass.

### Invocation ids

When the reader has a request head, before the relay writes the head's last byte to the agent, it
mints an id and opens it in the run's one registry of open invocations. The id is `inv-`, twelve
hex digits of milliseconds since the epoch, and sixteen of a keyed hash of a counter, with a key the
standard library draws from the operating system. The id closes when both the request and its
response are read in full, or when the connection closes.

As each decision is recorded, Box reads the registry. When exactly one invocation is open, the
record carries `strands.box.invocation.id`. When several are open, the record names none: the
stamp states what was open, not what caused the decision, and with several open it could only
guess. A decision that no request caused, such as one a background task makes while one request is
open, is still stamped with that request.

The stamp is a hint, and the agent controls its timing. An agent can answer request A at once,
wait for request B, and only then do A's work, which is stamped with B. An agent can also keep
stamping off by holding an unread connection open (below). The stamp never decides anything and
names no caller as the cause of a call. The agent's own telemetry cannot name an invocation,
because the receiver strips every `strands.box.` attribute from an agent payload. Only the relay
opens an invocation in a run.

### Where the reading stops

The reader stops, and the rest of the connection is relayed as bytes alone, when:

| Event | Why |
|---|---|
| A `101` answers a request with `Upgrade`, or a `2xx` answers `CONNECT` | The bytes that follow belong to another protocol, which may carry requests of its own, such as HTTP/2 after `h2c` or HTTP inside a tunnel. |
| An upgrade or `CONNECT` request is answered without one | The reader does not follow a refused upgrade. |
| A request arrives before the open one was answered | The reader reads one request at a time. |
| A final response answers an `Expect: 100-continue` request before any of its body arrived | The caller may send its next request in place of the body (RFC 9110), and no byte says which it did. |
| A head is not HTTP/1.1 as the reader reads it, is over 64 KiB, or holds more than 128 headers | The bytes cannot be read as this reader reads them. |
| A body is framed by both `Transfer-Encoding` and `Content-Length`, by two different lengths, or by a request coding other than chunked last | The agent's server and the reader could read the body differently, so the reader does not guess. |
| A response arrives with no request waiting | The two directions no longer match. |

Such a connection is unread: it can still carry requests the reader does not see. After an
accepted switch the request that asked for it closes at the switch, and its `ingress.close` frame
names the reason; otherwise the request open at that point closes with the connection. While any
unread connection lives, the registry names no invocation for any connection, and no decision in
the box carries one. Each unread connection writes an `ingress_unread` control record when it
becomes unread and an `ingress_unread_closed` record when it closes, so a decision without an id
can be told apart from one made while stamping was off. The first such connection, and then each
power of two, also prints `B0705`.

### The tap

An extension granted `ingress` that sends `ingress/tap` receives a copy of what the reader read:
each request head, each request body chunk without its coding, each final response head, and each
close. The response body is not copied; an extension that needs a model's answer reads it from the
`egress` tap. Each copy is a frame offered to a queue of at most 64 MiB that never waits on the
extension; the relay's task renders the frame, body bytes in base64, before it writes them on. A full
queue drops the frame, and the tap counts the dropped body bytes for their invocation and reports
them as `ingress.lost` once its queue has room, even after that invocation closed. The copy holds
every header the caller sent, `authorization` included, because Box authenticates no caller and an
extension may need the caller's token to validate it. See
[enterprise extension](../user/enterprise-extension.md#ingresstap) for the frames.

<a id="withheld-headers"></a>

### Withheld headers

An entry with a `withhold` list is the one case where the relay changes bytes. A caller's token,
such as a `Txn-Token`, often has to reach a downstream service, but an agent that holds it can leak
it or replay it. So the relay holds each request head until the reader has it whole, at most
64 KiB, and writes the head without each line whose name the list holds. Every other byte of the
head, and every byte of the body, passes as it came. The reader is strict, so each header is one
line that starts with its name and a colon; the relay then reads the rewritten head again and
requires the same method, target, and headers less exactly the withheld ones, so no spelling the
reader missed carries a withheld value past it.

The values go to the [`context` capability](../user/enterprise-extension.md#contextneeded) before the agent or
the `ingress` tap sees the request. The tap reads only the headers the agent reads.

A withholding entry fails closed. Where another entry would relay bytes alone, it closes the
connection and prints `B0706`, because the rest could hold a head it did not read: an unreadable
head or body, a pipelined request, an unreadable response, a byte sent before an upgrade is
answered, or a request after an upgrade the agent refused. It also closes on a chunked trailer
field, which could carry a header past the head, and on a `CONNECT` or an upgrade to anything but a
WebSocket: an `h2c` upgrade would carry later requests, and their headers, as HTTP/2 the reader
can't read. After a WebSocket upgrade the agent accepted, the bytes are frames, and pass.

A withheld header sent twice closes the connection: a token header has one value, and joining two
would hand on a value the caller never sent. The relay tells the receiver when each invocation
ends, so a value set for it is dropped then. The relay's own copies of a head are not wiped; the
withheld values it hands on are, once dropped.

## Who can reach the agent

| Who | Linux | macOS, agent listens on `127.0.0.1` | macOS, agent listens on `0.0.0.0` |
|---|---|---|---|
| A caller that reaches `listen` | Yes, through the relay | Yes, through the relay | Yes, through the relay |
| A local process, any user | Not directly | **Yes, directly** | **Yes, directly** |
| Another machine on the network | Not directly | No | **Yes, directly** |
| A web page in a local browser | Not directly | Yes, within the browser's rules | Yes |
| A tool or local MCP server with `network.contain_egress = false` | Not directly | Yes | Yes |

The table shows reach that does not pass through the relay. Each row also reaches the agent through
the relay when it can reach `listen`. With a loopback `listen`, every row except another machine
can do so, on Linux too.

```mermaid
flowchart LR
  C["Caller"] -->|"listen"| R["Box relay"]
  R -->|"workload_port"| A["Agent on workload_port"]
  P["Local process, any user"] -.->|"direct, macOS only"| A
  N["Other machines"] -.->|"direct, macOS when the agent binds 0.0.0.0"| A
```

On macOS:

- Bind the agent's server to `127.0.0.1`, so other machines cannot reach it.
  `BedrockAgentCoreApp` does this by default outside a container.
- Any local process can call the agent without the relay. A Mac is a development machine, and the
  design accepts this; see [decision D3 in the ingress relay design](../../team/designs/0003-ingress-relay.md#d3).
- Box checks at start that nothing accepts on `127.0.0.1` at a `workload_port`, and refuses the run
  when something does. A process that binds the port after that check, before the agent does,
  receives the relay's callers.

## On AgentCore Runtime

AgentCore Runtime authenticates each `InvokeAgentRuntime` request with IAM or the runtime's
inbound authorizer before it reaches the runtime, and callers reach the runtime's ports only
through the platform. Box runs on Linux there, so the relay is the only way into the agent, and a
`listen` of `0.0.0.0` at the runtime protocol's port is the expected setting: 8080 for HTTP, 8000
for MCP, or 9000 for A2A. Each other server that the agent runs needs its own entry, on a port that
the runtime routes callers to.

On any other host, the host carries that duty: put an authenticating front before `listen`. Keep
`listen` on a loopback address only when the host has one trusted user.

## See also

- [`[[agent.ingress]]`](../user/config.md#agentingress): the settings and the startup checks.
- [Security model and shared responsibility](./security.md): what Box, the operator, and the
  platform own.
- [Limits of Box's protection](./limitations.md): residual risk.
- [Platform differences](./platform-differences.md): other Linux and macOS differences.
- [The ingress relay design](../../team/designs/0003-ingress-relay.md): planned extensions.
