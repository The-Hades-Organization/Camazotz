# Simulator manager over MCP (`camazotz sims mcp`)

`camazotz sims mcp` serves the [simulator manager](sims-manager.md) as a Model Context Protocol server over standard input and output: JSON-RPC 2.0, one message per line, protocol version `2025-06-18`. An assistant can then list, build, run, watch and stop simulators, and keep named configurations, with the same rules as the CLI. Nothing is written to standard output except replies; the folder is the same as the CLI's (`--root`, else `CAMAZOTZ_SIMS_ROOT`, else the current directory).

## Registering the server

Any MCP client that starts a local command works. For example, in a client configured by JSON:

```json
{
  "mcpServers": {
    "camazotz-sims": {
      "command": "camazotz",
      "args": ["sims", "mcp", "--root", "/path/to/simulators"]
    }
  }
}
```

## Methods

`initialize`, `ping`, `tools/list` and `tools/call`. Notifications (messages without `id`) get no reply. An unknown method is error `-32601`; a line that is not JSON is `-32700`. A tool that fails answers normally with `isError: true` and the reason as text, so the assistant can read it and correct the call.

Every successful tool result carries the JSON both as text (`content[0].text`) and as `structuredContent`.

## Tools

When the desktop interface (`gui/`) is open, `sims_build` and `sims_run` act through it, so the person sees the queue, the form and the fleet change; `interface: false` makes them act on their own anyway. The `sims_ui_*` tools need the window open and say so otherwise.

| Tool | Arguments | Returns |
|---|---|---|
| `sims_list` | — | `root`, and `packages[]` with `versions[]`: `id`, `name`, `buildable`, `built`, `executable`, `channels` |
| `sims_options` | `version` | `common[]` (the simulator's options the executable accepts: `name`, `help`, `kind` flag/value/repeated, `default`, `choices`, `simple`, `value_name`), `package[]` (from `sims.toml`), `channels` |
| `sims_build` | `version`, `jobs`?, `interface`? | `executable` and the last 40 lines of the build output; on failure, the reason with the same lines. With the desktop interface open: `queued_in_interface` and the window's state, at once |
| `sims_build_delete` | `version` | `deleted`, `freed_bytes`; refused while a running fleet uses the built executable |
| `sims_plan` | `version`?, `config`?, `saved`? | `plan` (addresses per channel), `conflicts`, `ports` (`in_use[]` and `in_use_count`: addresses other programs already hold; `ephemeral`: the system's ephemeral range when the plan enters it; `suggestion`: a first address where the whole fleet is free), `changes` (against the defaults), `invocation` (null when not built) |
| `sims_run` | `version`?, `config`?, `saved`?, `save_as`?, `description`?, `build`?, `interface`? | the run record: `id`, `pid`, `invocation`, `plan`, `output`, `logs`…; `build: true` builds first. With the desktop interface open: `through_interface`, and either `started` (the record) or `waiting_for_build` |
| `sims_ui_status` | — | `connected`, and when it is, the window's `screen`, `mode`, `language`, `form` (`version`, `config` or `error`), `build_queue[]`, `waiting_for_build[]`, `runs[]` |
| `sims_ui_show` | `screen`: `build`, `run`, `saved` or `running` | the window's state |
| `sims_ui_form` | as `sims_plan`, plus `save_as`?, `description`? | fills the Run form without starting it; the window's state and the `changes` |
| `sims_status` | — | `runs[]`: `id`, `version`, `alive`, `pid`, `instances`, `plan`, `saved_as`, `started`, `usage` (`cpu_seconds`, `rss_bytes`, `peak_rss_bytes`, `threads`) |
| `sims_stop` | `id`, or `all: true` | `stopped[]` |
| `sims_logs` | `id`, `lines`? (50), `session`? | `lines[]`: the end of the process output, or of the session log |
| `sims_configs` | — | `configs[]`, each `{config, changes}` |
| `sims_config_save` | `name`, `version`, `config`?, `description`? | the saved configuration and its `changes` |
| `sims_config_delete` | `name` | `deleted` |

`version` is `package@version`, or a package for its newest version. `saved` starts from a saved configuration (whose version is used when `version` is left out); `config` is applied on top of it.

### `config`

Every field may be left out; what is missing keeps the saved or default value.

```json
{
  "instances": 500,
  "listen": "127.0.0.1:20000",
  "channel_ports": "shared",
  "options": { "timing": "none", "loose-match": true, "log-detail": "errors" },
  "env": { "SENSOR_PROFILE": "b" }
}
```

`options` are simulator options by long name without `--`; a flag takes `true` or `false`, and numbers may be given as numbers. `options` and `env` given over a saved configuration are added to its own, one by one. An option the version's executable does not accept, or a package option it does not declare, is refused before anything starts.

## An exchange

```text
→ {"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
← {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"camazotz-sims","version":"…"},"instructions":"…"}}
→ {"jsonrpc":"2.0","method":"notifications/initialized"}
→ {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sims_run","arguments":{"version":"sensor","config":{"instances":100,"listen":"127.0.0.1:41000"},"save_as":"smoke"}}}
← {"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"{…}"}],"structuredContent":{"id":"sensor-v1.1.0-…","pid":…},"isError":false}}
```
