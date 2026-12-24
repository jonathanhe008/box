# Enterprise extension

An enterprise extension is the one host program that an `[enterprise-extension.<name>]` table
in `box.toml` declares: the organization's authority for that box's agent. A box has one. Box starts
it before the workload, outside every sandbox, and it runs until the box stops. It receives a copy
of each decision and control record it subscribes to, as Box stores the record. An extension
granted `ingress` or `egress` also receives a copy of the inbound or outbound HTTP exchanges it
taps. Box never waits on the extension to make a copy. A copy changes no verdict; an extension
granted `policy` can add denies, and never widens what the operator's policy permits. An extension
granted `context` receives the inbound headers an ingress withholds from the agent, and sets
headers the gateway puts on outbound requests in place of any copy the workload sent. An extension
granted `approval` answers the calls an [`@approve` rule](policy.md#a-rule-that-waits-for-an-approver)
holds. This page is the reference for the protocol an extension speaks, version `1`. [`examples/enterprise-extension/acme`](../../examples/enterprise-extension/acme/) is a
small extension that speaks it directly.

## Declare an extension

```toml
[enterprise-extension.audit]
protocol = "box.extension.v1"
command  = ["/usr/local/libexec/acme-box-audit"]
pass-env = ["ACME_AUDIT_URL"]
grant    = ["feed"]
```

The table's keys are `protocol`, `command`, `pass-env`, `pass-secret-env`, `reads`, `deny`, `grant`,
and `required`. [`[enterprise-extension.<name>]`](config.md#enterprise-extensionname) in the configuration reference lists
them, with the checks Box makes on the program file before the box starts.

The program runs as you, with `/` as its working directory, and with `HOME`, the `PATH`
`/usr/bin:/bin`, and the variables its pass lists name as its whole environment. It runs in its
own process group, so a terminal signal such as Ctrl-C reaches the box, which then stops it, and
a stop ends every process in that group before the box releases its lock. Box
repeats each line it writes on stderr as a `B0902` line, at most 4096 bytes of it, so its lines are
held with Box's own while a workload draws on the terminal. Box refuses a second table, so one
extension runs.

An extension that needs AWS credentials gets them through the default credential chain of its own
process: from the variables `pass-secret-env` names, or from the instance or microVM metadata
service, which the extension reaches and the workload does not unless a policy permits it.

## Channels

An extension has two channels to Box:

| Channel | Direction | Carries |
|---|---|---|
| stdin and stdout | both | JSON-RPC 2.0 messages, one per line. Box writes on the extension's stdin, and the extension writes on its stdout. |
| fd 3 | Box to extension | Frames: one JSON object per line. The extension only reads it. |

Each control line is at most 1 MiB. A line with a carriage return before its end is refused, as a
stdio MCP server's line is; a line that ends with a carriage return and a line feed is read. Box
sends no request in version `1`, only answers and notifications.

fd 3 never holds back a decision. Each subscription has its own queue, 4096 frames by default, and
each tap has its own queue of at most 65536 frames; the queues of one extension hold at most 8 MiB
together. A frame that does not fit is dropped, and the next frame of its queue counts it. When the
extension stops reading, its queues fill and Box drops frames. The workload continues.

## Start

1. Box starts the extension after the policy opens and before the workload starts.
2. The extension sends the request `initialize`:

   ```json
   {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1,"capabilities":["feed","policy","example"]}}
   ```

   Box answers with what it grants, what it refuses and why, and the box:

   ```json
   {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"granted":["feed","policy"],"refused":[{"capability":"example","reason":"not supported by this box"}],"box":{"id":"box-3f9c0a1b2c3d4e5f","name":"audit-demo","run":"5b8e0c3d9a7f41e2b6c4d8a0f1e3b5c7","version":"0.1.0"}}}
   ```

   `box.run` is the `strands.box.run.id` that every stored and exported record of this run
   carries in its resource. A frame's record has no resource, so it joins other records by it.

3. The extension does its start-time work, such as `feed/subscribe`.
4. The extension sends the notification `initialized`:

   ```json
   {"jsonrpc":"2.0","method":"initialized"}
   ```

5. Once the extension sent `initialized`, the workload starts.

Box refuses an `initialize` whose `protocolVersion` is not `1`. A capability is refused with one of
two reasons:

| Reason | When |
|---|---|
| `not supported by this box` | This build has no module for the capability. This build supports `feed`, `policy`, `approval`, `ingress`, `egress`, and `context`, so any other name gets this reason. |
| `not granted by the operator` | The table's `grant` list leaves the capability out. |

<a id="startup-and-the-deadline"></a>

### Startup and the deadline

An extension has 30 seconds from its start to `initialized`. Each of these is a failed start:

- the program does not start, or exits before `initialized`;
- the 30 seconds pass;
- the extension breaks the protocol before `initialized`: a line that is not one JSON-RPC 2.0
  message, a `protocolVersion` other than `1`, or `initialized` before `initialize`.

Box answers a protocol fault on stdin, closes stdin, and kills the program when it has not exited
one second later. When a required extension fails to start, which is the default, the workload
does not start:

```text
strands-box: error[B0125]: the required extension `audit` did not start: it did not send `initialized` within 30s
```

When the table sets `required = false`, the box starts without the extension:

```text
strands-box: warning[B0901]: [enterprise-extension.audit] did not start, and the box continues without it: it exited (exit status: 3)
```

A started extension gets one line:

```text
strands-box: note[B0217]: [enterprise-extension.audit] started; granted: feed, policy; refused: example (not supported by this box)
```

## Methods

A request names a method of a capability. A method of a capability that `initialize` did not grant
is refused with `-33001`, and a method that no capability has is refused with `-32601`. A request
before `initialize` is refused with `-32600`. A notification Box does not know is ignored.

### `feed/subscribe`

Capability `feed`. Opens one subscription, whose frames arrive on fd 3. The answer is `{}`.

```json
{"jsonrpc":"2.0","id":2,"method":"feed/subscribe","params":{"id":"denials","kinds":["decision"],"filter":{"verdict":"deny"}}}
```

| Parameter | Type | Meaning |
|---|---|---|
| `id` | string of 1 to 64 bytes, or integer | The subscription. Each frame repeats it as `sub`. An extension can't open two subscriptions with one `id`. |
| `kinds` | string array | `decision`, `control`, or both. |
| `filter` | object | Which decisions the subscription receives. Absent means every decision. A control record passes every filter. |
| `queue` | integer | How many frames the subscription's queue holds, from 1 to 65536. `4096` by default. |

| `filter` key | Admits a decision when |
|---|---|
| `verdict` | `allow`: it is a permit. `deny`: it is a denial. |
| `enforced` | Its `strands.box.policy.enforced` equals the value. A denial that [log-only mode](policy.md#log-only-mode) let through has `enforced` `false`. |
| `action_prefix` | Its `strands.box.policy.action` starts with the text, such as `fs:` or `net:`. |

An extension holds at most 16 subscriptions. An unknown parameter or `filter` key is refused with
`-32602`.

A subscription receives every decision and control record the box makes, whatever its
`[telemetry]` targets accept. MCP tool-call and unmatched-route records are not in the feed.

<a id="policy-sources"></a>

### `policy/set` and `policy/remove`

Capability `policy`. An extension sets named policy sources that hold only `forbid` rules, beside
the operator's policy. Use it to push deny rules to many boxes at runtime: fleet-wide, per
organization, or per agent.

- **Forbid-only.** A source can deny what the operator's policy permits. It never permits anything.
- **Replaced whole.** Each `policy/set` replaces the named source in one reload. A refused reload
  leaves the previous set serving.
- **Named on each decision.** A decision whose governing rule came from a source carries that
  source's name, version, and digest. When several rules determine a decision, only the governing
  rule's source is named.
- **Outranked by the operator.** The operator's policy wins every `@id` it states: a source that
  claims one is refused, and an operator reload that starts using one leaves that source out, with a
  `policy_refused` record that names it.
- **Outlives its extension.** A source stays in force when the extension that set it stops.

```json
{"jsonrpc":"2.0","id":3,"method":"policy/set","params":{"name":"fleet","version":"2026-12-18.3","text":"@id(\"fleet.no-paste\")\nforbid (principal, action == Box::Action::\"net:connect\", resource)\nwhen { context.input.host like \"*.paste.example\" };"}}
```

| Parameter | Type | Meaning |
|---|---|---|
| `name` | string | The source, 1 to 64 ASCII letters, digits, `_`, `-`, or `.`. Records name it `<extension>/<name>`. |
| `version` | string | 1 to 128 bytes the distributor chooses. Box records it and reads nothing into it. |
| `text` | string | The source's rules, in the policy language, not empty. The extension's sources hold at most 64 KiB of text together. |

The answer is `{"digest":"sha256:<hex>"}`, the SHA-256 of `text`. `policy/remove {"name": …}`
removes a source the extension set, and answers `{}`. A source is refused with `-33002` when its
rules don't load, it holds a `permit`, or it gives a rule an `@id` another rule has; `data.findings`
holds the reason. Each source is macro-expanded on its own, so its `def`s reach only its own rules.
While an operator rule still waits for a tool schema, a source composes beside the rules that
serve, and a source rule that names a tool whose schema has not arrived is refused. An extension
holds at most 8 sources and makes at most 8 changes in any 60 seconds; a change past either bound is
refused with `-32602` before any reload. A reload holds the box's decisions while the policy
recompiles, so a source near the 64 KiB bound can delay them by seconds on a loaded host. A deny-all
`forbid (principal, action, resource);` stops every action the box decides.

In [log-only mode](policy.md#log-only-mode) a source's denials are recorded and let through, as the
operator's are. A source never counts as an installed policy, so log-only mode never turns a box
with no operator policy into one that allows.

<a id="ingresstap"></a>

### `ingress/tap`

Capability `ingress`. Opens the extension's tap of every
[HTTP-mode `[[agent.ingress]]`](config.md#http-mode) entry, whose [ingress frames](#ingress-frames)
arrive on fd 3. It takes no parameters, and a second call changes nothing. The answer is `{}`.

```json
{"jsonrpc":"2.0","id":3,"method":"ingress/tap","params":{}}
```

The tap shows each request as the caller sent it, every header included, such as `authorization`,
except the headers the entry [withholds](config.md#withhold). Box authenticates no caller: an
extension that reads a caller's identity from a header validates it itself. A `tcp` entry is never
tapped.

<a id="egresstap"></a>

### `egress/tap`

Capability `egress`. Opens or replaces the extension's tap of the exchanges the egress gateway
relays to the hosts that `hosts` names, whose [egress frames](#egress-frames) arrive on fd 3. The
answer is `{}`.

```json
{"jsonrpc":"2.0","id":4,"method":"egress/tap","params":{"hosts":["*.models.example.com"]}}
```

| Parameter | Type | Meaning |
|---|---|---|
| `hosts` | string array | 1 to 64 host patterns, each written as an [`[egress.<name>]` `destinations`](config.md#egressname) entry is: a host such as `models.example.com`, or `*.` and a domain, which matches every host under it and not the domain itself, optionally with `:port`. Without a port, a pattern matches ports 443 and 80. A path, and `*` alone, are refused. |

The gateway copies a request before it attaches a credential, signs it, or makes any other edit,
so a copy never holds a credential, signature, or backend token that Box adds. It does hold
whatever the workload itself put in the request, a secret in the body included. A copy holds at
most 1 MiB of the body and every header except these:

- `authorization`, `proxy-authorization`, `cookie`, `set-cookie`, and `x-amz-security-token`, on
  the request and on the response;
- any request header a credential route edits, such as the one its `secret.header` names, so the
  copy holds neither the secret nor its placeholder there.

The response body is copied after the gateway removes any secret the upstream echoed, chunk by
chunk as it passes to the workload, so a streamed response arrives as it streams. A request that
policy or a capability refused is not tapped; its decision is on the feed. After a WebSocket
upgrade, no byte is tapped. A [context header](#contextset) is never in a copy, neither the
workload's copy nor the box's value, as no header a credential edits is.

<a id="contextneeded"></a>

### `context/needed`

Capability `context`. A notification Box sends the extension when an
[HTTP-mode `[[agent.ingress]]`](config.md#http-mode) withholds headers from a request. It carries
each header's value as the caller sent it. A request that sends a withheld header twice is closed
instead:

```json
{"jsonrpc":"2.0","method":"context/needed","params":{"invocation":"inv-018f6d2e4a1b9c3d5e7f0a2b4c6d","inbound":{"txn-token":"eyJhbGciOi..."}}}
```

The entry's [`withhold`](config.md#withhold) list names the headers. The relay removes them from
the request head before the agent reads it, and this notification is the only place a value goes.
The request's `ingress.request` frame leaves the headers out. The two travel on different
channels, stdin and fd 3, so don't rely on their order. A request that carries none of the headers
sends no notification.

<a id="contextset"></a>

### `context/set` and `context/clear`

Capability `context`, which Box grants only when the table's `grant` names it. `context/set` does
one of two things, and answers `{}`:

- **Declare a header**, before `initialized`: an item with no `value`. From the box's start, the
  gateway removes every copy of the header the workload sends on the declared routes, for the whole
  run. A value is set only on a declared route, so the workload can never supply the header there.
- **Set a value**, at any time: the header the gateway puts on each request to a declared route the
  item's routes name. A later item with the same `id` replaces it.

```json
{"jsonrpc":"2.0","id":4,"method":"context/set","params":{"item":{"id":"orders","header":"Txn-Token","scope":{"routes":["orders.acme.example"]},"required":true}}}
{"jsonrpc":"2.0","id":5,"method":"context/set","params":{"item":{"id":"caller-inv-018f6d2e","header":"Txn-Token","value":"eyJhbGciOi...","scope":{"routes":["orders.acme.example"],"invocation":"inv-018f6d2e4a1b9c3d5e7f0a2b4c6d"},"expires_at":"2026-12-18T10:30:00Z","provenance":{"kind":"derived","from":"inbound:txn-token"}}}}
```

| Field | Type | Meaning |
|---|---|---|
| `id` | string | 1 to 256 printable ASCII bytes. Your name for the item. |
| `header` | string | The header, in any case. |
| `value` | string | The value, at most 8 KiB, as a credential's: not empty, not only whitespace, and no control character. Absent: the item declares the header. Box records only a keyed digest of it. |
| `scope.routes` | string array | 1 to 16 destination patterns, as an `[egress.<name>]` route's `destinations` spells them: `host[:port][/path]`, with a leading `*.` wildcard at most. `*` is refused. A value's routes must each be declared for its header. |
| `scope.invocation` | string | A value's invocation, as `context/needed` names it. Absent: the value is box-wide. |
| `expires_at` | string | A value's expiry: an RFC 3339 time in UTC, such as `2026-12-18T10:30:00Z`. Absent: it never expires. |
| `required` | boolean | A declaration's: default `false`. When `true`, a request on the declared routes with no live value for the header is refused. |
| `provenance` | object | A value's source: `{"kind": "derived", "from": "inbound:<header>"}`, which needs `scope.invocation`. Box checks that it withheld that header from that invocation; the derivation itself is your statement. `derived` is the only kind. |

`context/clear {"id": …}` removes a value this extension set, and answers `{}`. A declaration lasts
the run. A value of an invocation goes when the invocation ends.

Box refuses an item with `-33005`, and records the refusal, when its fields don't read as above, a
declaration arrives after `initialized`, a value names an undeclared route, the box holds 1024 live
values or 64 declarations already, or its header is one of these:

- `authorization`, `proxy-authorization`, `host`, or `cookie`;
- any `x-amz-*` or `x-strands-box-*` header;
- a hop-by-hop or framing header: `connection`, `content-length`, `expect`, `keep-alive`,
  `proxy-authenticate`, `proxy-connection`, `te`, `trailer`, `trailers`, `transfer-encoding`, or
  `upgrade`;
- a header a configured credential places, such as a route's `secret.header`.

**How a request is edited.** For each request whose host, port, and path a declared route matches,
the gateway takes each declared header, and:

1. It removes every copy the workload sent, from the first request of the run.
2. It sets the live value of the request's invocation: the one request an HTTP-mode ingress has
   open, as a [decision record](#feed-frames) names it. With no value for that invocation, or no
   request open, it sets the live box-wide value.
3. While several inbound requests are open, Box can't tell which one a request belongs to. A
   required header is then refused if any open invocation has its own value for it, and any other
   header gets the box-wide value, or none. The same holds while any open connection carries
   requests Box can't name, such as one relayed as bytes alone.
4. A required header with no live value to set is refused with `403` and `x-strands-box-egress:
   refused`, and its decision record's reason begins `context_required:`.

**Which caller's value rides a call.** A value of an invocation rides any call made on its routes
while that invocation is the only one open, by any process in the box. Box can't tell which inbound
request caused an outbound call; the agent's timing decides it. A value set per invocation doesn't
isolate callers: an agent that answers caller A and then works for A while caller B is open makes
that work carry B's value. To keep one caller's value on that caller's work, run one inbound request
at a time.

**Retry a `context_required` refusal.** Box never waits on an extension for a context value: the
gateway reads the values as they are when the request arrives. A call the agent makes before your `context/set` for
its invocation lands gets the box-wide value, or, for a required header, `403` with a reason that
begins `context_required:`. An agent that calls right away retries that refusal.

The gateway edits the request after the [egress tap](#egresstap) copies it, in the same pass as the
credentials and before their signature, so an `aws://` signature covers the context header, and no
copy holds its value. A context header a credential also places refuses the request. Each value is
scrubbed from the response as a credential is, and the request asks for an uncompressed response so
it can be. A value leaves only over TLS, or in plain HTTP to `host.box.internal` when every matching
route names it exactly, with a port, as a credential does; a value is refused on a request a route
re-routes to a backend. Policy reads no header, so a context header doesn't change a decision, but
the service that receives it acts on the caller's behalf. An extension that stops leaves its values
in force until they expire.

<a id="approvals"></a>

### `approval/request` and `approval/answer`

Capability `approval`. When an [`@approve` rule](policy.md#a-rule-that-waits-for-an-approver)
denies a remote MCP tool call or a call to a
[declared operation](policy/actions.md#per-operation-actions), the egress gateway holds the call
and Box sends the extension the notification `approval/request` when it is granted `approval`:

```json
{"jsonrpc":"2.0","method":"approval/request","params":{"id":"apr-18f6d2e4a1b9c3d0-1","action":"notes::Action::\"delete_note\"","resource":"notes/delete_note","rule_id":"ask-before-delete","question":"Delete note \"7\"?","input":{"id":7},"expires_at":"2026-12-18T09:32:01.000000000Z","invocation":"inv-018f6d2e4a1b9c3d5e7f0a2b4c6d"}}
```

| Parameter | Meaning |
|---|---|
| `id` | The approval, unique in this run of the box. |
| `action` | The held call's action, such as `com_example_Orders::Action::"CancelOrder"` for an operation. |
| `resource` | The held call's resource, as the decision log spells it: `<server>/<tool>`, or `<service shape ID>/<operation>`, such as `com.example#Orders/CancelOrder`. |
| `rule_id` | The `@id` of the rule that asks, or its engine name. |
| `question` | The rule's `@approve` text, each `{context.input.<path>}` filled with the call's value as a quoted string, every character outside printable ASCII escaped, cut to 64 bytes and followed by `…` when cut. |
| `input` | The call's input, as the rule reads it in `context.input`. An operation's is `{"body": …}`, its typed body without `@sensitive` members. |
| `expires_at` | When the call stops waiting, in RFC 3339 UTC. |
| `invocation` | The [HTTP-mode ingress](config.md#http-mode) request open as the call was held, when exactly one was. |

An extension answers with the request `approval/answer`, and Box answers `{}`:

```json
{"jsonrpc":"2.0","id":7,"method":"approval/answer","params":{"id":"apr-18f6d2e4a1b9c3d0-1","decision":"allow","approver":"oncall@acme.example"}}
```

| Parameter | Meaning |
|---|---|
| `id` | The approval it answers. |
| `decision` | `allow` or `deny`. |
| `approver` | Who answered, 1 to 256 bytes. Box records it and reads nothing into it. |

- **One answer.** The first answer decides. A second answer and an answer to an unknown or ended
  `id` are refused with `-33003`.
- **Only `allow` releases the call**, once. The call was decided once, when it arrived; the answer
  only concludes that decision, so it records nothing new.
- **Everything else denies.** `deny`, no answer by `expires_at`, the extension stopping, an
  extension not granted `approval`, the box stopping, the workload closing its connection, and a policy
  reload while the call waits each deny it. An answer that arrives later is refused.
- **Nothing reaches the client while the call waits.** The gateway writes no byte, not even
  `102 Processing`, so a client needs a read timeout of at least the rule's `@approve_ttl`.
- **The question quotes the workload.** Each filled value is a quoted string the workload chose;
  read it as data, not as advice.

Box holds a remote MCP tool call and a declared operation's call only. A tool call to a stdio MCP
server that an `@approve` rule denies is refused at once, with the cause `approval_unavailable`.

## Frames

Each frame is one line on fd 3. A feed subscription's frame carries `sub`, a tap's frame carries
`type`.

### Feed frames

A feed frame carries one record as Box stores it:

```json
{"sub":"all","seq":1,"lost":0,"record":{"timeUnixNano":"1797635379620928100","observedTimeUnixNano":"1797635379621020761","severityNumber":13,"severityText":"deny","body":null,"attributes":[{"key":"strands.box.policy.principal","value":{"stringValue":"agent:self"}},{"key":"strands.box.policy.action","value":{"stringValue":"shell:exec"}},{"key":"strands.box.policy.resource","value":{"stringValue":"cat"}},{"key":"strands.box.policy.verdict","value":{"stringValue":"deny"}},{"key":"strands.box.policy.cause","value":{"stringValue":"no_match"}},{"key":"strands.box.policy.reason","value":{"stringValue":"no permit matched"}},{"key":"strands.box.policy.rule","value":{"stringValue":"<default-deny>"}},{"key":"strands.box.policy.category","value":{"stringValue":"shell"}}],"droppedAttributesCount":0,"flags":3,"traceId":"8369bb7ed805b3267f6e1d189feab684","spanId":"fa739b681213a00b","eventName":"strands.box.policy.decision"}}
```

| Field | Meaning |
|---|---|
| `sub` | The subscription's `id`. |
| `seq` | The frame's number in its subscription, from 1. A dropped frame keeps its number, so a gap shows where frames were lost. |
| `lost` | How many frames of the subscription were dropped before this one. |
| `record` | The record as one OTLP/JSON `LogRecord`, the form a `file` target stores. [What a record carries](telemetry.md) lists its attributes. |

A decision record has `eventName` `strands.box.policy.decision`. A control record has the
`strands.box.control.*` attributes. A subscription opened during the start receives
`extension_started`, `workload_started`, and `box_stopped`, among others. A decision made while
exactly one request of an [HTTP-mode ingress](config.md#http-mode) was open carries its id as
`strands.box.invocation.id`, on the terms [HTTP mode](config.md#http-mode) states.

### Tap frames

A tap's frame is one JSON object whose first members are `type`, `seq`, and `lost`, followed by the
fields of its type:

| Field | Meaning |
|---|---|
| `type` | The frame's type, such as `ingress.request` or `egress.end`. |
| `seq` | The frame's number in its tap, from 1. The `ingress` tap and the `egress` tap number their frames apart. A dropped frame keeps its number. |
| `lost` | How many frames of the tap were dropped before this one. |

<a id="ingress-frames"></a>

#### Ingress frames

Each request has its frames in this order: `ingress.request`, its `ingress.data`, then
`ingress.response` and `ingress.close`. A request's body may still pass while its response starts.

```json
{"type":"ingress.request","seq":1,"lost":0,"invocation":"inv-018f6d2e4a1b9c3d5e7f0a2b4c6d","method":"POST","path":"/invocations","headers":{"host":"agent","content-type":"application/json","content-length":"15"}}
{"type":"ingress.data","seq":2,"lost":0,"invocation":"inv-018f6d2e4a1b9c3d5e7f0a2b4c6d","dir":"request","offset":0,"b64":"eyJwcm9tcHQiOiJoaSJ9"}
```

| Frame | Fields |
|---|---|
| `ingress.request` | `invocation`; `method`; `path`, the request target as sent; `headers`, every header the agent reads with its name in lowercase, and a repeated name's values joined by `, `. |
| `ingress.data` | `invocation`; `dir`, `request`; `offset`, the chunk's place in the request body; `b64`, the chunk in base64. The body's chunked coding is removed. A chunk holds at most 48 KiB. The response body is not tapped. |
| `ingress.response` | `invocation`; `status`; `headers`, as in `ingress.request`. An interim `1xx` response other than `101` sends no frame. |
| `ingress.close` | `invocation`, and `reason` when its connection was relayed as bytes alone, such as `the connection was upgraded`. |
| `ingress.lost` | `invocation`, and `bytes`: request body bytes of that invocation that the tap dropped. It precedes the next frame the tap's queue takes, so it can arrive after `ingress.close`. |

<a id="egress-frames"></a>

#### Egress frames

Each exchange has its frames in this order: `egress.request`, `egress.response`, its `egress.data`,
and `egress.end`. Each frame also carries `invocation` when, as the request left, one request of an
HTTP-mode ingress was the only one open, on the terms a decision record carries
`strands.box.invocation.id`.

```json
{"type":"egress.request","seq":1,"lost":0,"exchange":"ex-1","invocation":"inv-018f6d2e4a1b9c3d5e7f0a2b4c6d","host":"us.models.example.com","port":443,"method":"POST","path":"/v1/stream","headers":{"host":"us.models.example.com","content-type":"application/json"},"body_b64":"eyJtZXNzYWdlcyI6W119","truncated":false}
```

| Frame | Fields |
|---|---|
| `egress.request` | `exchange`, Box's id for the exchange; `host`; `port`; `method`; `path`, the path the gateway judged and the query the workload sent; `headers`, every header except those [`egress/tap`](#egresstap) lists; `body_b64`, at most 1 MiB of the body; `truncated`, whether the body was longer or streamed past the gateway's read limit. |
| `egress.response` | `exchange`; `status`; `headers`, every header except those [`egress/tap`](#egresstap) lists. |
| `egress.data` | `exchange`; `offset`; `b64`, a chunk of the response body of at most 48 KiB. |
| `egress.end` | `exchange`; `outcome`: `completed`, `failed` (the upstream failed), `refused` (an egress control refused the response), or `abandoned` (the workload went away, or the gateway answered in the upstream's place). |

## Stop

At the end of the run, after `box_stopped`, Box sends the notification `box/stopping`, closes the
extension's stdin, writes what fd 3 still holds for up to 2 seconds, and closes fd 3. It then waits
up to 5 seconds for the program to exit, and kills it. Read fd 3 until it ends to receive the last
frames, and exit when stdin ends. The box stays owned by its run until the extension stopped, so
a next run of the box never overlaps it.

On Linux, the kernel ends the program when `strands-box run` dies without a stop. macOS has no such
call, so there the program must exit when its stdin ends.

<a id="when-an-extension-stops"></a>

### When an extension stops

When an extension exits or breaks the protocol while the box runs, the workload continues. Box
stops sending it frames and prints one line:

```text
strands-box: warning[B0901]: [enterprise-extension.audit] stopped while the box ran, and the box continues without it: it exited (exit status: 1)
```

After `initialized`, a line that is not a JSON-RPC 2.0 message is answered with an error and does
not stop the extension. A line longer than 1 MiB stops it.

## Records

Box writes two [control-plane records](telemetry.md) for the extension:

| Operation | Outcome | Carries |
|---|---|---|
| `extension_started` | `ok` | The name as the subject, the SHA-256 of the program file as the digest, and `granted: <capabilities>` as the detail. |
| `extension_stopped` | `ok` | The name, and the detail `the box stopped`. |
| `extension_stopped` | `refused` | The name, and the reason the extension did not start or stopped while the box ran. |

A detail or a reason that ends with `<n> feed frames were lost` counts the frames that the
extension's `feed/subscribe` queues dropped. A tap's losses are in its frames' `lost` and in
`ingress.lost`, not in this count.

Each `policy/set` and `policy/remove` writes a `policy_installed` or `policy_refused` record, and
`strands.box.control.origin` and `.origin_version` name the source that changed. A
`policy_installed` subject and digest list every source now composed, the operator's first. A
`policy_refused` subject lists the sources it refused to compose, and its reason says why. A decision a
source's rule determined carries `strands.box.policy.origin`, `.origin_version`, and
`.origin_digest`.

<a id="context-records"></a>

Context writes these records, and none carries a value:

| Operation | Outcome | Carries |
|---|---|---|
| `context_set` | `ok` | A declaration: the item's `id` as the subject, and the detail `declared header <name>; routes <patterns>; <required or optional>; set by <extension>`. A value: the item's `id` as the subject, the value's digest, and the detail `header <name>; routes <patterns>; invocation <id or none (box-wide)>; expires <time or never>; provenance <derived from <from>, stated by <extension>; the box withheld that header from the invocation, or none>; set by <extension>`. |
| `context_set` | `refused` | The item's `id`, or `<no id>`, the reason, and the detail `set by <extension>`. |
| `context_cleared` | `ok` | The item's `id`, and the detail `header <name>; routes <patterns>; invocation <…>; cleared by <extension>`. |
| `context_withheld` | `ok` | The invocation as the subject, each withheld value's digest, in the order the detail names the headers, and the detail `withheld <names>; handed to <n> extension(s)`, or `; no extension took them`. In a box with no extension, only the first request that withholds each name is recorded. |

A digest is `hmac-sha256:<hex>`, keyed by a secret Box draws when the box starts. The same value has
the same digest within one run, so a value's `context_set` joins the `context_withheld` it came
from, and a different digest in any other run.

In a box with an `[enterprise-extension.<name>]` table, each held call writes two records, and its final
decision states how its approval ended. In a box with none, a call an `@approve` rule denies is
refused at once, and only its decision records it, as `unavailable`.

| Operation | Outcome | Carries |
|---|---|---|
| `approval_requested` | `ok` | The approval's `id` as the subject, and the action, resource, rule, expiry, and the extensions asked as the detail. |
| `approval_requested` | `refused` | The `id`, and the reason `no running extension holds the approval capability`, or `the box is stopping`. |
| `approval_resolved` | `ok` | The `id`, and `approved; approver <approver>; latency <n> ms` as the detail. |
| `approval_resolved` | `refused` | The `id`, the reason `rejected`, `expired`, `unavailable`, or `withdrawn` or `abandoned` (the workload left before an answer), and the approver and latency as the detail. |

Both records carry `strands.box.invocation.id` when exactly one HTTP-mode ingress request was open
as the call was held, and so does the call's one decision, written when the hold ends. It carries
`strands.box.approval.id`, `.state` (`approved`, `rejected`, `expired`, `unavailable`,
`abandoned`, or `superseded`), and `.approver`. A refused call's cause is `approval_` followed by
its state.

## Errors

| Code | Meaning |
|---|---|
| `-32700` | The line is not JSON, or not UTF-8. |
| `-32600` | The message is not a JSON-RPC 2.0 request, holds a carriage return before its end, or comes out of order. |
| `-32601` | No capability of this box has the method. |
| `-32602` | The parameters are refused. The message names the fault. |
| `-32603` | Box could not serve the request, for example because its policy state is unavailable. |
| `-33001` | The method belongs to a capability that `initialize` did not grant. |
| `-33002` | The policy source was refused. `data.findings` holds one `{"message"}` that says why. |
| `-33005` | The context item was refused, and nothing was set; or `context/clear` names no item this extension set. |
| `-33003` | The approval answer was refused: the approval is unknown, already answered, or ended, or was not sent to this extension. |
