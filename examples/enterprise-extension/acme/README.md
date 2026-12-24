# acme-audit: an extension that speaks the protocol directly

`acme-audit` is a small [extension](../../../docs/user/enterprise-extension.md) that writes one audit line
for each decision and control record of a box. It uses only the Python standard library, so it
shows the whole extension protocol: the `initialize` handshake on stdin and stdout, one
`feed/subscribe`, `initialized`, and the record frames Box writes on fd 3.

## Run it

You need Box Core and `/usr/bin/python3`. Copy this directory to `~/box-tutorial/acme`, and
replace `<HOME>` in `box.toml` with your home directory. Then:

```console
$ chmod +x ~/box-tutorial/acme/acme-audit
$ ACME_AUDIT_LOG=~/box-tutorial/acme/audit.log strands-box run --config ~/box-tutorial/acme/box.toml --
allowed
strands-shell: cat: effect denied: policy denied this operation on 'cat' [policy: no-cat].
$ grep verdict ~/box-tutorial/acme/audit.log
acme-audit seq=3 lost=0 verdict=permit enforced=true action=shell:exec resource=echo rule=shell_commands
acme-audit seq=4 lost=0 verdict=deny enforced=true action=shell:exec resource=cat rule=no-cat
```

The sequence numbers depend on the control records before the first decision.

## What it shows

- **The launch.** `[enterprise-extension.acme]` names the program by absolute path, as a
  `[secret-source.<scheme>]` table does. The program gets `HOME`, a fixed `PATH`, and only the
  variables `pass-env` names, here `ACME_AUDIT_LOG`.
- **The handshake.** `initialize` asks for `feed`, `feed/subscribe` opens one subscription, and
  `initialized` ends the start. A required extension that never sends it refuses the box.
- **The frames.** Each fd 3 line is `{"sub", "seq", "lost", "record"}`, and `record` is the
  OTLP/JSON log record Box stores, without its resource; `initialize` names the run. `lost` counts the frames a full queue dropped before this one.
  A slow extension loses frames; it never delays a decision.
- **The ingress tap.** `acme-audit` also asks for `ingress`. This `box.toml` grants only `feed`,
  so Box refuses it and the audit has no request lines. With `grant = ["feed", "ingress"]` and an
  [HTTP-mode `[[agent.ingress]]`](../../../docs/user/config.md#http-mode), it sends `ingress/tap`
  and writes `acme-audit ingress invocation=inv-... method=POST path=/invocations` for each
  inbound request. A decision made while that request is the only one open carries the same
  `invocation=` in its line.
- **Context.** `acme-audit` also asks for `context`, which Box grants only when `grant` names it.
  With `grant = ["feed", "context"]` and an entry that sets
  [`withhold = ["Txn-Token"]`](../../../docs/user/config.md#withhold), the agent never reads a
  caller's `Txn-Token`. Before `initialized`, the extension declares `txn-token` as required on
  `orders.acme.example`, so from the box's start the agent can't send it there itself. Box hands
  each value to the extension in `context/needed`, and the extension sets it with `context/set` for
  that request. The agent's calls to the order API carry the caller's token while that request is
  the only one open.
