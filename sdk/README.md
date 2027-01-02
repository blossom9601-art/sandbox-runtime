# Local agent SDK

[한국어](README.ko.md) · [API contract](openapi.json) · [Prepare an appliance](../AGENT.md)

The independent SDKs use **one Linux user's** HTTP/1.1 socket. They do not run programs on the host or require Stackliner. They never connect to a URL, redirect, use a proxy, or retry an execution. There is no cloud or model dependency. For security use a private, stable directory under that user's ownership. Never map the socket into a workload. Other processes of that user and host administrators are trusted.

## First request

Use a regular Linux account and the executable from your reviewed installation. For a source checkout with dependencies already verified, `sandbox` below means `node bin/sandbox.js`. Keep these variables in the client shell, too.

```sh
umask 077
export SANDBOX_AGENT_STATE="$(mktemp -d)"
export SANDBOX_AGENT_PROJECT=demo
export AGENT_SOCKET="$SANDBOX_AGENT_STATE/agent-v1.sock"
sandbox ai serve
```

The plan and identity calls work without KVM. Stop the foreground service with Ctrl+C. A missing appliance or KVM **rejects** execution. Read [the build and pin procedure](../AGENT.md) before a successful run. The approved interpreter must be present, too. Plans show policy, not admission to live hardware.

Python 3.9 or newer, from the source root:

```sh
PYTHONPATH=sdk/python python3 -B - <<'PY'
import os
from sandbox_agent import Agent, job
client=Agent(os.environ["AGENT_SOCKET"])
print(client.identity())
task=job(language="python",profile="offline",program="print(17)")
print(task["requestId"],client.plan(task)["policyDigest"],flush=True)
response=client.run(task)
print(response["receipt"]["phase"],response["receipt"]["failure"])
print(client.receipt(task["requestId"])["cleanup"])
PY
```

JavaScript on Node 24, with TypeScript declarations in the same directory:

```sh
node --input-type=module <<'JS'
import {Agent,job} from './sdk/js/agent.mjs';
const c=new Agent(process.env.AGENT_SOCKET);
const task=job({language:'javascript',program:'console.log(17)'});
console.log(task.requestId,(await c.plan(task)).policyDigest);
const {receipt}=await c.run(task);
console.log(receipt.phase,receipt.failure,receipt.cleanup);
JS
```

Linux Go module at `sdk/go`. In another local module point `replace github.com/blossom9601-art/sandbox-runtime/sdk/go => /absolute/source/sdk/go` at the reviewed copy and require `v0.0.0` for that local replacement. No published SDK tag is required. The package name is `agent`. Use `agent.New(socket)`, `agent.NewJob("shell", "exit 0")`, `client.Run(ctx, job)` and `client.Receipt(ctx, job.ID)`. Build the example in the module with `GOPROXY=off go run ./example`.

## Semantics

All SDKs return the execution receipt for a valid run even on guest failure or denial. Always check `success`, `phase`, `failure` and `cleanup`. Authorization, transport or validation failures without a receipt are errors. Save the request ID before the call. On timeout, read that ID. An identical replay returns metadata, never previous stdout. A changed payload with the same ID returns 409. Limit data to approved inline input. Do not log program text, input, output or credentials. Review the bounded raw output before displaying it. Read `report` in pairs with `after=through`. Verify the previous head, first anchor and continuity before combining pages. The local hash chain is evidence of consistency, not an independent timestamp authority.

The agent contract covers these eight operations only. It does not turn the native daemon into a network API, authorize remote access or expose a shell. Native and WASI usage is in the [Runtime manual](../README.md).

## Offline contract check

From this checkout with reviewed Node dependencies, Python 3.11+, Node 24 and Go 1.22+ on Linux. Run as an ordinary account using a short absolute scratch path.

```sh
test "$(id -u)" -ne 0
LAB="$(mktemp -d)"
(cd sdk/go && GOPROXY=off GOTOOLCHAIN=local go build -trimpath -o "$LAB/bridge" ./verify)
TMPDIR="$LAB" python3 -IB sdk/verify/local.py "$LAB/bridge"
```

The test launches a separate owner-only API with **no appliance**. Three requests must be denied. Reusing each request returns its first receipt, changing the content conflicts, and the report links the three terminal records and six audit events. A pass establishes contract behavior and refusal, independent of KVM availability. It does not exercise successful guest execution. Keep the output directory local.
