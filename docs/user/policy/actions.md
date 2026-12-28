# Policy action reference

A rule names one action. The action decides which `context.input` fields the rule can read. The box
ships eleven actions, and generates one more for each MCP tool it discovers. Each experimental [tool
grammar](../config.md#toolnamegrammar) adds its own `Tool::<name>` actions.

Audience: an operator writing a `policy.dw` who needs the exact action name, its `context.input`
fields, and which part of the box raises it. [Policy](../policy.md) introduces the rules, and
[common rules](../policy.md#common-rules) shows each field in use.

A rule that names an action the build does not have refuses to load.

## The fixed parts

```text
@id("no_env")
forbid (principal, action == Box::Action::"fs:read", resource)
when { context.input.path == "~/project/.env" };
```

Every request is one principal, one action, one resource, and a context. In the rule above:

- **Principal** is `Box::Agent::"self"`, always. Write `principal` with no condition.
- **Action** is one of the names below. `action == Box::Action::"fs:read"` selects it.
- **Resource** is `Box::Resource::"unused"`, always. Write `resource` with no condition.
- **Context** is `context.input.<field>`, and the fields depend on the action.
  `context.input.path == "~/project/.env"` reads the `path` field of `fs:read`.

A field marked `?` below is optional. Read it behind a guard, as
`context.input has arg1 && context.input.arg1 == "-rf"`. A rule that reads an optional field with no
guard refuses to load.

Some field names mean different things on different actions. `path` is a file on `fs:read` and
the path part of a URL on `http:request`. So a rule that checks `context.input` covers actions of
one family: actions whose names start the same way before the `:`, such as `fs:read` and
`fs:write`. Each MCP tool action is a family of its own. A rule that checks `context.input` for
`fs:read` and `http:request` together refuses to load, so write one rule for each.

## The eleven actions

Eleven actions in four categories, and one generated action per MCP tool:

- **[Filesystem](#filesystem)**, raised by Strands Shell (the box's shell) and by Monty (the box's
  Python interpreter).
  - `fs:read`: reading content or metadata, listing a directory, reading a symlink target, changing
    directory, and testing a file for execution.
  - `fs:write`: writing content, creating a directory, changing permission bits, and creating a
    symlink.
  - `fs:delete`: removing a file or an empty directory.
  - `fs:move`: renaming or moving a path, once per path.
  - `fs:other`: reserved. No operation raises it.
- **[Network](#network)**, raised by the egress gateway.
  - `net:connect`: each connection, before TLS.
  - `http:request`: each HTTP request inside the connection, after TLS on an HTTPS connection.
  - `websocket:connect`: each WebSocket handshake, in place of `http:request`.
- **[Shell](#shell)**, raised by Strands Shell.
  - `shell:exec`: a command line that runs a program the shell implements, such as `cat` or `grep`.
  - `shell:spawn`: a command line that runs a program of the surrounding OS, such as `git`. The box
    also raises it at startup, once for each stdio MCP server `box.toml` declares.
- **[MCP](#mcp)**, raised by the MCP broker for a local server and by the egress gateway for a
  remote server whose host matches its configured destinations.
  - `mcp:call`: each MCP request, except the protocol methods listed in [MCP](#mcp).
  - `<server>::Action::"<tool>"`: a `tools/call`, after `mcp:call` permitted it.

## Filesystem

The five `fs:*` actions carry the same two fields:

| Field | Type | Meaning |
|---|---|---|
| `path` | String | The resolved path, spelled `~/…` under the operator's home and absolute elsewhere. |
| `operation` | `Box::Fs<Verb>Operation` | The exact verb. The table below gives the spelling and the values for each action. |

A rule spells an operation with the action's own prefix, as `Box::FsReadOperation::"read_content"`:

| Action | Spelled in a rule as | Values |
|---|---|---|
| `fs:read` | `Box::FsReadOperation::"<value>"` | `read_content`, `read_metadata`, `enumerate`, `read_link`, `change_dir`, `exec` |
| `fs:write` | `Box::FsWriteOperation::"<value>"` | `write_content`, `create_dir`, `set_permissions`, `symlink` |
| `fs:delete` | `Box::FsDeleteOperation::"<value>"` | `remove_file`, `remove_dir` |
| `fs:move` | `Box::FsMoveOperation::"<value>"` | `rename` |
| `fs:other` | `Box::FsOtherOperation::"<value>"` | `other` |

A value outside the action's set refuses to load. A value with another action's prefix loads, and
the rule matches no request. Use the prefix from the action's row in the table.

Strands Shell resolves symlinks before it reports the target in `path`. Monty, the hosted Python
interpreter, removes `.` and `..` from the path. If the agent's configured home is a symlink,
Monty uses the home directory Box resolved at startup. For other symlinks, policy sees the name
the script used, and Monty refuses the file operation even if the rule permits it.

A rename is three or four decisions: `fs:read` and `fs:move` on the source, `fs:move` on the
destination, and `fs:delete` on the destination when it exists (`remove_dir` for a directory,
`remove_file` otherwise). All of them must permit. A denial names the path it refused.

A rename that fails records `::error` for each of its decisions, the source's `fs:read` and `fs:move`
as well as the destination's, so a rule can key on a failed probe of the source.

A completed rename records its `fs:move::response` on the destination only. To watch a file by its
original path, key the rule on that path's `fs:move::request`, which also records denied attempts.

`fs:other` is reserved: the box raises it for no operation. A rule that names `fs:other` must also
name a raised action, as `action in [Box::Action::"fs:read", Box::Action::"fs:other"]`. A rule that
names only `fs:other` refuses to load.

## Network

Each outbound call is two decisions, both of which must permit.

**`net:connect`**, once per connection, before TLS:

| Field | Type | Meaning |
|---|---|---|
| `host` | String | The destination host as the client wrote it, in lowercase and without a final dot. To forbid an address, [use `ip4` and `ip6`](../policy.md#which-field-matches-what). |
| `port` | Long | The destination port. |
| `ip4?` | String | The IPv4 address the gateway connects to, as a dotted quad, such as `"203.0.113.7"`. Present for an IPv4 destination, and for an IPv6 destination that carries an IPv4 address in a wrapping Box recognises. |
| `ip6?` | String | The IPv6 address the gateway connects to, as text, compressed and in lowercase, such as `"64:ff9b::cb00:7107"`. Present for every IPv6 destination, and absent for an IPv4 one. |

Both are absent before resolution, on the decision for the host. A destination that arrives wrapped
carries both: dialling `64:ff9b::cb00:7107` gives `ip4 = "203.0.113.7"` and
`ip6 = "64:ff9b::cb00:7107"`. A plain IPv4 destination carries `ip4` alone, because one IPv4 address
has many IPv6 encodings and there is no single IPv6 form to report.

Compare either as a String behind its own guard, as
`context.input has ip4 && context.input.ip4 == "203.0.113.7"`. An `ipaddr` comparison refuses to load
with `expected ipaddr but saw String`.

**`http:request`**, once per request inside the connection, after TLS on an HTTPS connection:

| Field | Type | Meaning |
|---|---|---|
| `host` | String | The destination host, spelled as in `net:connect`. |
| `port` | Long | The destination port. |
| `method` | String | `GET`, `POST`, and so on. |
| `path` | String | The URL path in canonical form, without the query. It holds a character such as `@` or `:` as itself, never as its percent-escape. |
| `body_bytes` | Long | The request body length. |
| `intercepted` | Bool | `true` when the gateway decrypted a TLS exchange, `false` for plain HTTP. |
| `protocol` | String | The protocol that names the call: `aws-json`, `smithy-rpc-cbor`, `aws-query`, `json-envelope`, `rest-json`, or `unknown`. |
| `service?` | String | The service the request names, by its shape name, such as `"DynamoDB_20120810"`. |
| `operation?` | String | The operation the request names, such as `"DeleteTable"`. |
| `body_state` | String | Whether Box read the body in its protocol's format: `parsed`, `empty`, `too_large`, `encoded`, `malformed`, or `untyped`. |

AWS JSON, Smithy RPC CBOR, AWS Query, and JSON-RPC send every operation of a service to one host,
often as `POST /`, so `host`, `method`, and `path` can't tell `DeleteTable` from `GetItem`. The
gateway reads the call from the request as the workload sent it, before any credential attaches:

| `protocol` | The request names its call by |
|---|---|
| `aws-json` | An `X-Amz-Target: <service>.<operation>` header. |
| `smithy-rpc-cbor` | The `Smithy-Protocol` header of Smithy RPC CBOR and a path that ends `/service/<service>/operation/<operation>`. |
| `aws-query` | An `Action=<operation>` in an `application/x-www-form-urlencoded` body or the query string. It names no service. |
| `json-envelope` | The body members its route's [`envelope`](../egress.md#name-the-call-of-a-json-envelope) declares, in a JSON object body. Box never reads an envelope on a route that declares none. |
| `rest-json` | The `@http` method and URI template of an operation a [declared model](#per-operation-actions) types. It names no `service`. |
| `unknown` | None of these. |

Names are identifiers. A service is its shape name, so `com.example#Orders`, `com.example.Orders`,
and `Orders` are all `"Orders"`. An envelope's operation is an identifier, a shape ID such as
`com.example#CancelOrder`, which names `CancelOrder`, or identifiers joined by `.` or `/`, such as
`tasks/cancel`. Any other text names nothing, and Box compares names exactly, case included.

`body_state` is `parsed` when the body is a JSON object for `aws-json` and `json-envelope`, or a CBOR
map for `smithy-rpc-cbor`, with no key repeated. It's `too_large` over 64 KiB, or when the body
streamed past the gateway unread, and `encoded` under any `Content-Encoding` but `identity`. It's
`untyped` for `aws-query` and `unknown`. On an envelope route it's `malformed` when the operation
member is missing or is no name, the service member is no name, or the input member is neither an
object nor an array. Box reads a call from a body of at most 1 MiB, and none from an encoded body.

`service` and `operation` are optional, so a rule guards each with `has`. To hold for every request
to a host, permit the calls you allow rather than forbid the ones you don't. A request whose call
Box can't name, such as an encoded or larger form body, an `Action` in another case, or a header
spelled another way, then matches no permit:

```cedar
@id("queue.calls")
permit (principal, action == Box::Action::"http:request", resource)
when {
  context.input.host == "sqs.us-east-1.amazonaws.com" &&
  context.input has operation &&
  ["ListQueues", "ReceiveMessage"].contains(context.input.operation)
};
```

A `forbid` on one operation holds wherever Box names it. `aws-json`, `smithy-rpc-cbor`, and a query
`Action` name the call in a header, the path, or the query, whatever the body state. A form-body
`Action` and an envelope name it only from a body Box reads, so there a `forbid` that must always
hold also refuses `body_state` values other than `parsed` and `empty`.

<a id="refused-calls"></a>

The gateway refuses a request with `400` and no decision when it names two calls, so policy never
judges one while the server runs another, in log-only mode too:

- two signals name different operations or services, or an `X-Amz-Target` or `Smithy-Protocol` is
  repeated with different values;
- two `Action` values differ;
- on an envelope route: an AWS signal sits beside an envelope that names another call or none; the
  envelope repeats a member it declares, or names one in another case (Unicode simple case folding,
  as Go's `encoding/json` matches members); or a non-empty body is coded, over 1 MiB, or no JSON
  object, which includes a JSON-RPC batch.

An `X-Amz-Target` or `Smithy-Protocol` that names no operation is no signal.

Where a decision depends on `path`, Box refuses a path that servers split in more than one way, such
as one with `//`, `%2F`, or `;`.
[Forbid one URL path on a host](../policy.md#forbid-one-url-path-on-a-host) lists them.

`host.box.internal` is your machine's loopback, decided as `ip4 = "127.0.0.1"`; see
[reach a service on your machine](../policy.md#reach-a-service-on-your-machine).

**`websocket:connect`**, once per WebSocket, on its handshake, in place of `http:request`. Its fields
are those of `http:request` without `body_bytes`, `protocol`, `service`, `operation`, and
`body_state`, because a handshake has no body and names no call. The reply's
`status` is on `output`. It is 101 when the server answered 101, even if the gateway then refused
that reply because it didn't switch to WebSocket.

A permit on `http:request` doesn't admit a WebSocket. A permit on `websocket:connect` admits the whole
WebSocket, because the gateway asks policy nothing after the `101`. A `forbid` on `http:request`
doesn't stop a handshake, so a guard that must stop all outbound traffic names both actions. A guard
that reads `context.input` is one rule for each action, because the two are of different families. A
guard or a budget can refuse the next handshake, but it cannot close a WebSocket that is open.

Cloud metadata and link-local protection is two `forbid` rules on `net:connect`;
[what Box always enforces](../security.md#what-box-always-enforces) lists them.

## Per-operation actions

A Smithy model that [`[gateway] smithy_models`](../config.md#gateway) names gives each operation of
each service it defines its own action, `<namespace>::Action::"<Operation>"`. The namespace is the
service's shape ID with every character but a letter, a digit, or `_` as `_`, so
`com.example#Orders` gives `com_example_Orders`. The action carries the operation's input as
`context.input.body`, typed from the model. Members are optional unless a client must send them,
so a rule guards each with `has`:

```cedar
@id("orders.own-only")
forbid (principal, action == com_example_Orders::Action::"GetOrder", resource)
when {
  context.input has body && context.input.body has orderId &&
  context.input.body.orderId like "ORD-OTHER-*"
};
```

It works as an MCP per-tool action does. It isn't default-deny: after `http:request` permits a
request, the per-operation action only refuses, on a `forbid` that matches. An operation no rule
names rides the `http:request` permit. A `forbid` that carries
[`@approve`](../policy.md#a-rule-that-waits-for-an-approver) holds the call for an approver instead.

The gateway finds a request's operation only on a destination of a route the model's
[`routes`](../config.md#gateway) name, so a model's names and templates never apply to another
host. There it reads `X-Amz-Target`, a Smithy RPC CBOR path, an `Action`, a route's
[envelope](../egress.md#name-the-call-of-a-json-envelope), or, for `restJson1`, the operation's
`@http` method and URI template, query literals included, which also makes `protocol`
`rest-json`. A template's literal path segments and query literals are compared percent-decoded,
as a server reads them, so `?%63ancel` is `?cancel`. A name in the request matches the service by
its shape ID, its name, or its dotted `namespace.Name`, such as `Orders` in
`X-Amz-Target: Orders.GetOrder`. On an envelope route the typed body is the input member; an
envelope that names no service is the declared service that declares its operation. A name two
declared services answer to, or two URI templates that match a request as closely, is refused with
`400`.

| From the model | Becomes |
|---|---|
| The service's protocol traits | `awsJson1_0`, `awsJson1_1`, `rpcv2Cbor`, `awsQuery`, or `restJson1`; a service with none is left out. A request in any of them is the operation. Box types bodies in the first of that list the service carries, and prints `B0504`; a body in another of them is unreadable |
| An operation's input structure | `context.input.body`: strings, enums, booleans, integers, blobs, lists, structures, unions, and `date-time` timestamps. A float, a document, another timestamp, a member whose shape recurses, and under `rpcv2Cbor` any timestamp or blob are left out of the body |
| `@required` | Required, except on a member of an `@input` structure or a `@clientOptional` member, which a client may omit |
| `@readonly` | `strands.box.http.operation_type = "read"` on the record, else `"write"` |
| `@sensitive`, on a member or its target | Removed from the body before the decision, so no rule, history, or record holds it. A recursive member is removed the same way |

An operation whose input Box can't lower, such as an `@sensitive` input or any `awsQuery`
operation, is left untyped and prints `B0504`. It is still its own action, with no
`context.input.body`, so a rule may name it on its head alone. A rule that names it and reads
`context.input` is refused when the box starts and by `strands-box check`, since it would never
apply. Under `restJson1` the body holds only the members the body carries, not path labels, query
members, or headers.

The box's policy history keeps each declared operation's typed body, without its `@sensitive`
members.

When a rule's head names a typed operation's action and Box can't read its body, the action
refuses the request with `body_unreadable`. Box can't read a body that isn't `parsed` or `empty`,
an envelope input that isn't an object, a body over 10,000 values, a body that doesn't fit the
operation's input (a required member missing, or a member of another type), or one sent in a
protocol the service doesn't type its bodies in. An empty body is the empty input, as `{}` is.
Such a body of an operation no rule names rides the `http:request` permit. A member the model
doesn't declare is left out of `context.input.body`, as a Smithy server ignores it. A member whose
name differs from a declared one only under case folding (`ORDERID` beside `orderId`, or `OrderId`
alone), at any depth, is one a lenient server could read as the declared member, so the body is
unreadable too.

On a route a model covers, a request whose call Box can't read for certain could be any of the
model's operations. That is:

- an `X-Amz-Target`, RPC path, `Action`, or envelope that names a declared service or operation
  only trimmed or under case folding, such as `Orders.cancelOrder` or `" CancelOrder"`;
- a REST path that matches a declared template only once its `;` segment parameters are dropped or
  its literals are read in any case, as a lenient server routes it;
- an envelope body with no operation member, or with tokens after its object, or whose service
  member names no service the route's models declare;
- any request with an `X-HTTP-Method-Override`, `X-HTTP-Method`, or `X-Method-Override` header,
  since the server may run another method than the one Box matched.

Such a request is refused with `body_unreadable` when a rule's head names any operation of the
route's models, and rides the `http:request` permit when none does. A `HEAD` request matches an
operation's `GET` template, as a server routes it.

Log-only mode does not let a `body_unreadable` refusal through: no rule decided it, so it is no
recorded policy denial, and it refuses as a pending or degraded call does. A per-operation action
records its `::request`; the exchange's outcome is the `http:request::response`, whose `input`
names the operation.

## Shell

A command line is judged once, after the shell parses it, expands it, and resolves its first word to
a program. Each nested command, such as the one `find -exec` or `xargs` runs, is judged on its own.

**`shell:exec`**, for a program the shell implements:

| Field | Type | Meaning |
|---|---|---|
| `command` | String | The submitted text. |
| `program` | String | The program the first word resolved to. A shell alias changes `command`; `program` is the resolved target. |
| `arg1?` | String | The first argument after the program. |
| `arg2?` | String | The second argument. |
| `arg_count` | Long | How many arguments follow the program. |
| `cwd` | String | The Shell's working directory: `~` for the operator's home, `~/…` below it, and an absolute path elsewhere. |

**`shell:spawn`**, for a program of the surrounding OS, carries the six `shell:exec` fields and two
more:

| Field | Type | Meaning |
|---|---|---|
| `program_path` | String | The resolved binary, spelled `~/…` under the operator's home and absolute elsewhere. |
| `credential_reads?` | Set of String | The credential stores that `box.toml` names for this program under its `[tool.<name>]` table, such as `~/.aws`. |

On `shell:spawn`, `cwd` names the program's launch directory. For programs launched through
Strands Shell, the selected `[tool.<name>]` or `[agent]` table's `workspace` takes precedence.
Otherwise, Box checks the caller's resolved directory against the agent's workspace and the
selected table's `read`, `write`, `list`, and `metadata` trees. It uses the caller's directory when
one of those trees covers it, or the agent's workspace otherwise.

The decision, request, and outcome use the same `cwd` spelling. The program starts in the
corresponding absolute directory. If Box cannot select or resolve a directory for a Strands Shell
launch, `cwd` names the Shell's original directory. A program launched through Strands Shell starts
only when its resolved directory matches the directory policy checked.

A program bound to a tool grammar raises its `Tool::<name>::Action`. For programs launched through
Strands Shell, its `cwd` names the same selected launch directory and stays absolute in decisions
and history, including paths below the operator home. Use that absolute path in directory predicates
for those grammar actions.

When a tool grammar binds the program, the grammar action decides the spawn, and the spawn enters
history as that action and not as `shell:spawn`. A spawn that the grammar binding refuses before
any rule decides it enters history as a `shell:spawn` request.
[`shell:spawn`](../shell.md#shellspawn) states when Box refuses one.

A rule that covers both actions names both, as
`action in [Box::Action::"shell:exec", Box::Action::"shell:spawn"]`. A `shell:exec` permit covers
the shell's own programs, and a `shell:spawn` permit covers a program of the surrounding OS. A
permitted program of the surrounding OS runs in its own sandbox, separate from the agent's sandbox
and wider than it. Its own file operations raise no `fs:*` decision;
[Security](../security.md#the-two-tiers) states that boundary.

## MCP

**`mcp:call`**, once per request through a declared MCP server, except the protocol methods
listed below. Remote MCP checks require a [matching configured host](../mcp.md#remote-destination-matching).

| Field | Type | Meaning |
|---|---|---|
| `server` | String | The server name from `box.toml`. |
| `method` | String | The JSON-RPC method: `tools/call`, `tools/list`, `resources/read`, and so on. |
| `tool?` | String | The tool, on `tools/call`. |
| `prompt?` | String | The prompt, on `prompts/get`. |
| `uri?` | String | The resource URI, on `resources/read`. |

Each stdio server in `box.toml` starts through a `shell:spawn` decision on the program its
`[mcp.<name>]` table names, or through the grammar action when a tool grammar binds that program.
A policy with no matching permit refuses the server at startup. The `program` field is the
executable's filename, and `program_path` identifies its resolved file. The `command` field starts
with that filename. For an enabled [MCP wildcard command](../mcp.md#argument-wildcards), `command`
contains the alias name and effective launch arguments, joined by spaces.
Its argument fields contain the same values, including the caller's values in wildcard
positions.
A permit on `mcp:call` for a server covers every method and tool on it. Refuse one tool by
name with a `tool` guard, or with the per-tool `forbid` that
[MCP policy](../mcp-policy.md#step-4-narrow-the-server) shows:

```text
forbid (principal, action == Box::Action::"mcp:call", resource)
when { context.input.server == "demo" && context.input has tool && context.input.tool == "echo" };
```

**A generated per-tool action**, `<server>::Action::"<tool>"`, carries the tool's arguments as
`context.input.<argument>`, with the types the server's `tools/list` declares. An argument whose
name isn't a plain name, such as `zone-id`, keeps it, and a rule reads it as
`context.input["zone-id"]`. A `temporal` clause can't name such an argument; it reads only
arguments with plain names. Run the
`policy generate-schema` verb to see the exact names:

```sh
./box-core/box policy generate-schema --config my-box/box.toml --output-dir ./schema
```

It writes `actions.cedarschema`, with every action and its fields, including the actions of each
tool grammar, and `events.dwschema`, with what a `when temporal` clause observes. The namespace is the server name with every character other
than a letter, a digit, or `_` changed to `_`. A leading digit gets a `_` prefix. Server `demo-mcp`
and tool `lookup` give `demo_mcp::Action::"lookup"`.

See [generated argument types](../mcp-policy.md#step-3-find-the-tool-and-argument-names) for object
fields, free-form arguments, and schema refusals.

A `tools/call` is two decisions: `mcp:call` first, then the tool's generated action when one exists.
A per-tool `forbid` refuses the call. When no per-tool rule matches, the `mcp:call` verdict stands.

A few protocol methods pass with no decision, and the set depends on the transport:

| Method | Local stdio server | Server over HTTP |
|---|---|---|
| `initialize` | Passes | Decided as `mcp:call` |
| Each of `server/discover`, `ping`, `subscriptions/listen` | Passes | Passes |
| A notification (a frame with no `id`) | Passes | Passes |
| Every other method | Decided as `mcp:call` | Decided as `mcp:call` |

Over HTTP, each frame is also decided as `http:request` first. Because `tools/list` is decided, a
rule can refuse it and hide a server's tools.

<a id="tool-grammar-actions"></a>
## Tool grammar actions

Each experimental [tool grammar](../tool-grammars.md) adds the actions `Tool::<name>::Action::"<action>"`,
one for each `[shell.<action>]` table, and `Tool::<name>::Action::"unmodeled"`. Version 2 and later
of a grammar use the namespace `Tool::<name>::v<version>`. `Tool::<name>::Action::"*"` is the group
of every action except `unmodeled`.

Every action of a grammar carries these fields, and `unmodeled` carries only these:

| Field | Type | Meaning |
|---|---|---|
| `program` | String | The first word after expansion, as on `shell:spawn`. |
| `program_path` | String | The resolved program file, spelled `~/…` under the operator's home and absolute elsewhere. |
| `cwd` | String | The program's selected launch directory, as an absolute path. See [directory selection](#shell). |
| `args` | Set of String | Every word after the program. |
| `effects` | Set of `Tool::<name>::Effect` | The effects of this command. A grammar that declares no effect has no `effects` field. |
| `credential_reads?` | Set of String | The credential stores that the program's `[tool.<name>]` lists name, as on `shell:spawn`. |

Each other action also carries one field for each of its options and operands, named by its key in
`options` or `operands`:

| The option or operand | Type |
|---|---|
| An option with no `value`, or with `value = "boolean"` | Bool |
| An option with one value, or an operand `<name>` | String, and optional |
| A `repeated` option, an option with `value = "many"`, or an operand `<name>...` | Set of String |

Box refuses to load a rule that reads `context.input` over two grammars, or over a grammar action
and a `Box::` action.

## What a temporal rule observes

A `when temporal { … }` clause reads recorded events. The box records three events for each action
`A`:

| Event | Recorded when | Fields |
|---|---|---|
| `A::request` | Every submitted decision, permitted or denied | `requestId` and the action's `input` fields |
| `A::response` | The operation ended, or its end is `indeterminate` | `requestId`, the `input` fields, and `output` when available |
| `A::error` | The operation did not happen | `requestId` and the `input` fields |

`requestId` is a nonempty string that identifies one policy request within this box's history.
Its recorded response or error carries the same identifier. A Shell write that writes a file records two responses under one identifier, `descriptor_issued` when it opens and how it ended when it closes, so a pairing on `requestId` matches it twice. Separate requests receive separate identifiers, even when their inputs are identical.
Bind the same variable to `requestId` in two predicates to require events from the same request.
Treat the identifier's spelling as opaque.
Older events that lack this field remain in history, but cannot match a predicate that requires it.

For modern stdio MCP, a valid result that asks for more client input before cancellation is not a
completed operation and does not record `mcp:call::response`. Each retry is a new request.
Its terminal result or error records a response with that retry's request ID.

Cancelling an admitted modern stdio `tools/call`, `prompts/get`, or `resources/read` records one
indeterminate response immediately. A late reply adds no second event, even if it asks for more
input. When the connection ends, Box stops the server and records its remaining admitted item
calls as indeterminate outcomes. Each outcome uses the original call's request ID.

To cap how many times the agent tries an action, count `A::request`, which also counts denied
attempts. Use `A::response` when a later rule needs a recorded outcome. Partial or indeterminate
outcomes also count; an MCP response does not establish tool success, and a `net:connect` response
does not establish that the socket opened.

What each caller records as a response:

| Action | Response recorded | `output` |
|---|---|---|
| `fs:*` | When the operation ends. A `test -e`, `test -L`, or `test -r` in the Shell, or an `os.stat()`, `Path.exists()`, `Path.is_file()`, `Path.is_dir()`, or `Path.is_symlink()` in Python, that got an answer is a response even when the answer is "no": for example, a missing file in an existing folder. A check of a path inside the reachable paths that can't be resolved, such as one under a missing folder or under a folder the operating system won't let Box search, is also a response, although the reachable paths check refuses it. This holds only when the path has no `.` or `..` component, crosses no symbolic link, and isn't in Box's own state. Any other check that Box itself refuses is an error: the reach floor refuses it, or a guard refuses it because a path changed during the check. | `result`, spelled `Box::FsResponseResult::"<value>"`: `completed`, `descriptor_issued`, or `indeterminate` |
| `net:connect` | When the connect attempt ends, whether the socket opened or not. A permitted host that the gateway can't resolve records a response with no `ip4` or `ip6`, and its decision is the permit, not a denial | `connected`, a Bool: `false` only when the connect definitely failed, for example because the destination refused it or the host didn't resolve. `true` when the socket opened or may have opened. |
| `http:request` | When the upstream response completes, fails, or reaches its deadline, once per exchange. Its `input` carries the request's `protocol`, `service`, `operation`, and `body_state`, so a rule can count one operation as `http:request::response{ input.operation: "CancelOrder" }`. An event recorded before Box read the call has none of them | `status`: the upstream's reply status, when received |
| `shell:exec`, `shell:spawn` | When the command ends | `status`: the exit status. When a signal ends the command, `status` is `128` plus the signal number. |
| A tool grammar action, `Tool::<name>::Action::"<action>"` | When a program the Shell started ends | `status`, as on `shell:spawn` |
| `mcp:call` | For `tools/call`, `prompts/get`, and `resources/read`: when the call completes or ends indeterminately over stdio, or when the upstream response completes, fails, or reaches its deadline over HTTP | none |
| A per-tool action, `<server>::Action::"<tool>"` | Beside each `mcp:call::response` for a `tools/call` that the per-tool action decided and allowed. Its `input` is the call's arguments, as its `::request` recorded them | `reply`, a string: `result`, `tool_error`, or `protocol_error` for the server's answer; `cancelled`; or `indeterminate` when the connection ended, when the reply only accepted an MCP task or asked for input (`resultType` other than `complete`), or when Box couldn't read an http reply in full (over 16 MiB, compressed, or cut off). `structured`, when the tool declares an `outputSchema` and the reply is a `result`: the reply's `structuredContent`, keeping only the fields the `outputSchema` declares, converted like `input`. An optional field that doesn't match its declared type is left out. Box records no `structured` when a required field doesn't match |

In the Shell, a write (a redirect, `tee`, or `cp`) records `descriptor_issued` when it opens its
file, so a rule about a write to a path sees it before the write ends. When the file closes, the
write records a second response: `completed` when every byte landed, or `indeterminate` when the
write failed partway. A rule that counts content writes names
`output.result: Box::FsResponseResult::"completed"`, so it counts each write once. Any `>`
redirect onto a file records `completed`, even when it writes no bytes; a write to a device such as
`/dev/null` records only its `descriptor_issued`. An append that writes nothing, such as
the open by which `touch` creates a file, records only its `descriptor_issued`, and so does an open
to read. A read-write open (`<>`) of a file outside every
host folder records `descriptor_issued` too, and nothing when it closes. A time change from
`touch` records `completed`.
In Python, `open()` in a mode that writes or appends records `descriptor_issued` too, and `"w"`
empties the file at that point. Each write on the handle then records `completed`.

An MCP outcome is always a response, so Box never records `mcp:call::error` or a per-tool
`::error`. The load refuses a `when temporal` clause that names one, because it could never match.
A connect outcome is always a response too, so Box never records `net:connect::error`, and the load
refuses a clause that names it. A rule that counts `net:connect::response` counts every connect,
including one that failed. Name `::response{ output.connected: true }` to read only a socket that
opened, and `::response{ output.connected: false }` to read only a connect that failed.
A `tools/call` to a tool that no per-tool action declares records only `mcp:call::response`.

Each temporal operator carries a window of at most `24h`. A temporal predicate names exactly one
action, so a budget that spans `fs:read` and `fs:write` is one clause per action.

## See also

- [Policy](../policy.md): what a policy is, the common rules, and the refusal for a misspelled
  action, value, or field.
- [Write a policy and read what it decided](../tutorials/first-policy.md): the rule shape and the
  denial text.
- [Security](../security.md): what the operating system enforces with no policy decision.
