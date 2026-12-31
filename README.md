# pare-mitm-mcp

HTTPS-traffic MCP worker for PARE. Wraps an operator-launched `mitmweb`
daemon and gives the agent tools to read captured flows, block or modify
traffic with rules, and replay or forge requests. Reading is risk tier `low`.
Anything that adds a rule or sends traffic is `high` or `critical`, and PARE
asks the operator first.

## Tools

| Tool | Tier | What it does |
|------|------|-------------|
| `list_flows` | `low` | Lists captured HTTPS flows as summary rows (`id, ts, kind, method, host, path, scheme, status, content_type, resp_size, error`). Filterable by `host`, `method`, `status`, `since` (unix ts), `limit`. `kind="error"` rows (failed TLS/connection attempts, e.g. cert pinning) are surfaced, not hidden. |
| `get_flow` | `low` | Full detail for one flow id: request line + headers + body, response headers + body. JSON bodies are pretty-printed; binary bodies are summarised as `<binary N bytes>`. |
| `search_flows` | `low` | Regex/substring search across a scope (`url`, `headers`, `req-body`, `resp-body`, `all`); returns matching flow ids with a context snippet. Runs daemon-side. A malformed regex comes back as an error result, not an exception. |
| `capture_health` | `low` | Is the proxy reachable? Returns `{reachable, flows, tls_errors, last_flow_ts}`. Used to disambiguate an empty capture: daemon down vs. nothing-triggered-yet vs. pinning breaking the handshake (`tls_errors > 0`). |
| `list_rules` | `low` | Lists the active interception rules. |
| `add_blocking_rule` | `high` | Kills requests whose `scope` (`host`, `path`, `url`, `headers`, `req_body`) matches a regex. |
| `add_modification_rule` | `high` | Changes matching traffic. `target` is `req_headers`, `req_body`, `resp_headers`, `resp_body` or `status`; header targets also need `header_name`. |
| `delete_rule` | `low` | Deletes one rule by id. |
| `clear_rules` | `low` | Deletes every rule. |
| `replay_flow` | `high` | Sends a captured request again through the proxy. A binary body is not stored, so it is replayed without one. |
| `inject_request` | `critical` | Sends a new request through the proxy. It is for exercising an endpoint the target app uses, not for fetching web pages. |

Things to know about rules:

- They apply to replayed and injected requests as well as the device's traffic.
- They live in the daemon's memory, so a restart clears them.
- `delete_rule` and `clear_rules` are `low`, so the agent can remove your rules
  without asking.
- For `req_body` and `resp_body` targets, the same regex selects the flow and is
  what gets replaced in the body. A rule scoped to `host` therefore only changes
  a body that also contains text matching the host pattern.
- Blocking is decided before the response exists, so a blocking rule with scope
  `resp_body` has no useful effect.

Tools surface to the model as `mitm_*` when loaded into PARE (`mitm_list_flows`, and so on).

If the daemon rejects a request (e.g. `search_flows` with a malformed regex,
or `list_flows` with a bad filter) or isn't reachable at all, the tools return
a clean `{"error": true, "summary": ...}` result instead of raising. `capture_health` handles the unreachable case
differently — it's not an error result, it's `{reachable: false, flows: 0,
tls_errors: 0, last_flow_ts: null}`, since "daemon down" is itself the
useful status.

## Daemon model

The worker is a thin MCP-side client; all capture state lives in a
separately-launched `mitmweb` process. `pare-mitm-daemon up` runs the equivalent of:

```
mitmweb -s src/pare_mitm_mcp/daemon/addon.py \
  --listen-host 0.0.0.0 --listen-port 8080 \
  --web-host 127.0.0.1 --web-port 8081 \
  --set web_open_browser=false --set web_password=<token>
```

- **Split binds.** The proxy listener binds `0.0.0.0` so a phone/emulator on
  the LAN can reach it; the mitmweb UI and the worker's own control API bind
  `127.0.0.1` and are never exposed off-box. See the security note below —
  the proxy bind is the one that needs a firewall rule.
- **`daemon/addon.py`** is a mitmproxy addon that applies the rules, hooks
  responses, errors and failed TLS handshakes, and writes a normalized flow record (or an error record, for TLS/connection
  failures) into an in-process `FlowStore`, and starts a small stdlib
  `ControlServer` (HTTP, localhost-only) that exposes the
  flow, search, rule, inject and replay routes the worker's `DaemonClient` calls.
- **In-memory ring buffer.** `daemon/store.py`'s `FlowStore` holds flows in a
  `deque(maxlen=PARE_MITM_MAX_FLOWS)`. Once the buffer is full, the oldest
  flow is evicted as each new one arrives — this ring-buffer cap *is* the
  retention policy. There is no on-disk flow log; nothing survives a daemon
  restart, and old flows (which may hold live tokens/cookies) roll off
  automatically rather than accumulating.
- **Lifecycle** is operator-driven via `pare-mitm-daemon`:
  - `pare-mitm-daemon up` — idempotent; launches `mitmweb` if not already
    listening, waits up to ~5s for the control API to answer, prints the
    three ports, the `mitmweb` it used, and the UI URL with its access token.
  - `pare-mitm-daemon status` — reports up/down and, if up, flow/tls-error
    counts.
  - `pare-mitm-daemon down` — v1 does not kill the process (mitmweb is
    operator-launched in its own session); it prints the `pkill` invocation
    to run manually.
  - In PARE, `/mitm up` and `/mitm down` run this same launcher. `/mitm status`
    calls `capture_health` instead, so it needs the worker to be loaded.

## Security note

- **The proxy listener (`0.0.0.0:8080` by default) is an open forward
  proxy.** Anything that can reach that port on your LAN can proxy traffic
  through it. Scope it to the device's IP with a host firewall rule before
  pointing a device at it on anything other than an isolated lab network.

  `ufw` (add the allow rule *before* the deny — ufw matches in rule order):
  ```bash
  sudo ufw allow from 192.168.1.50 to any port 8080 proto tcp
  sudo ufw deny 8080/tcp
  ```

  `iptables` equivalent:
  ```bash
  sudo iptables -A INPUT -p tcp --dport 8080 -s 192.168.1.50 -j ACCEPT
  sudo iptables -A INPUT -p tcp --dport 8080 -j DROP
  ```

  Replace `192.168.1.50` with the actual device/emulator IP. The mitmweb UI
  (`8081`) and control API (`8788`) already bind `127.0.0.1` and are not
  reachable off-box, so they don't need a rule.

- **Never commit captures.** `.gitignore` already excludes `*.mitm`,
  `*.flows`, and `captures/` — flow captures can contain live tokens,
  session cookies, and credentials. This worker keeps captures
  in memory only (see ring buffer, above). What it does write, under
  `PARE_MITM_STATE_DIR`, is the UI token and `daemon.log`, which holds
  `mitmweb`'s own output. Don't share that log without reading it, and don't override that by exporting a `.mitm` file into the repo.

- **Bodies flow into PARE's context.** `get_flow` and `search_flows` return
  raw request/response bodies (JSON pretty-printed, binary summarised) to
  the model. That's fine while PARE's inference is local — the traffic
  never leaves the box. **Flag this explicitly before pointing PARE at a
  hosted/cloud model**: captured bodies (which may include auth tokens or
  PII from the target app) would then leave the machine as part of the
  model's context.

## Configuration

All configuration is through environment variables, read by both the
worker and the `pare-mitm-daemon` launcher (they must agree, since the
worker talks to the daemon over the control API):

| Variable | Default | Purpose |
|----------|---------|---------|
| `PARE_MITM_CONTROL_HOST` | `127.0.0.1` | Bind/connect host for the control API (health/flows/search). Localhost-only by design — the control API has no auth, so binding it to a non-loopback host prints a startup warning (it would expose captured traffic to anything that can reach it). |
| `PARE_MITM_CONTROL_PORT` | `8788` | Port for the control API. |
| `PARE_MITM_PROXY_PORT` | `8080` | Port mitmproxy listens on for device traffic (bound `0.0.0.0` — see security note). |
| `PARE_MITM_WEB_PORT` | `8081` | Port for the mitmweb human UI (bound `127.0.0.1`). |
| `PARE_MITM_MAX_FLOWS` | `5000` | Ring-buffer retention cap — the maximum number of flows held in memory before the oldest are evicted. |
| `PARE_MITM_MITMWEB` | unset | Path to the `mitmweb` binary, if the launcher shouldn't find it itself. A path that isn't executable is an error. |
| `PARE_MITM_WEB_PASSWORD` | unset | Access token for the mitmweb UI. If unset, one is generated and reused across restarts. |
| `PARE_MITM_STATE_DIR` | `~/.local/state/pare-mitm` | Where the generated token and `daemon.log` are kept. |

## Installing into PARE

PARE's `workers.yaml` already declares this worker as `mitm:` with
`autoload: true`, and runs it from PARE's own venv. Install the worker in two
places:

```bash
# 1. in this repo's own venv, with mitmproxy, to run the daemon
python3.12 -m venv .venv
.venv/bin/pip install -e .

# 2. in PARE's venv, without mitmproxy, to run the tools
/path/to/PARE/.venv/bin/pip install -e . --no-deps
```

`--no-deps` matters: the worker never imports mitmproxy, and installing it into
PARE's venv can downgrade packages PARE relies on. It also skips
`pare-worker-kit`, which the worker does import, so install that in PARE's venv
at the version pinned in [`pyproject.toml`](pyproject.toml).

Then start the capture daemon from a PARE session:

```
/mitm up
```

The launcher looks for `mitmweb` in `PARE_MITM_MITMWEB`, next to the running
Python, on `PATH`, and then in this repo's `.venv`. PARE's
[mitm quickstart](https://github.com/EdibleTuber/PARE/blob/main/docs/mitm-quickstart.md)
covers device setup end to end.

## The pinning caveat

PARE has no visibility into how the device/emulator is configured — it
doesn't set the device's proxy settings, doesn't install the mitmproxy CA
cert, and doesn't run the operator's frida unpin. Those are all
operator-side setup steps that happen before this worker sees any traffic.

If the target app does TLS pinning and the operator hasn't applied a frida
unpin, you will see `capture_health` report `tls_errors > 0` and
`list_flows` return `kind="error"` rows instead of real traffic. That's the
signal to distinguish "pinning is blocking the handshake" from "the app
just hasn't made a request yet" (which shows `tls_errors == 0` and
`flows == 0`) — treat `tls_errors > 0` as "go apply the unpin," not as a
capture-layer bug.

## Running tests

Install dev dependencies:

```bash
pip install -e ".[dev]"
```

mitmproxy has a fairly deep dependency tree; if `pip install` fails with a
resolver error (e.g. `ResolutionTooDeep`) on an older pip, upgrade pip first
and install mitmproxy on its own before the dev extras:

```bash
pip install --upgrade pip
pip install "mitmproxy>=11.0.0"
pip install -e ".[dev]"
```

Run the full suite:

```bash
pytest
```

No live device or running `mitmweb` process is required: the daemon-side
tests exercise a real `ControlServer` directly.

## License

MIT. See [`LICENSE`](LICENSE).
