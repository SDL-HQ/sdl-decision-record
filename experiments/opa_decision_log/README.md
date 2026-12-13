# What an OPA decision log loses on a stop

OPA (Open Policy Agent) can report every decision it makes to a remote
service as a decision log. Its documentation says that events are buffered
and uploaded on a delay, that a rate limit and buffer limits drop events, and
that a failed upload is requeued. It gives no number for any of these. This
experiment measures the one loss mechanism that depends on no setting an
operator chose: a stop of the process while events wait in memory, and what,
if anything, shows that it happened.

Everything runs on one machine: an OPA server binary, a local sink this
experiment serves, and a load generator that keeps every `decision_id` OPA
returned. Nothing is sent anywhere else.

| file | what |
|---|---|
| `measure.py` | the harness: starts OPA with a decision-log configuration, drives decisions, stops it one way, counts what the sink received against what the client was given; reads what OPA exposes before the stop |
| `runs/*.json` | the runs committed as evidence, one file per OPA version, with the configuration beside every figure |
| `render.py` → `RESULTS.md` | the page, generated from the run files |
| `test_results_reproduce.py` | the page is what `render.py` writes over the committed runs; and, with `OPA_BIN` set, one short scenario runs end to end |

Scenarios, each at a stated rate for a stated number of seconds:

- **defaults, `SIGKILL`**: OPA's own reporting defaults (upload every 300 to
  600 s, size buffer, no limit); the process is killed.
- **defaults, `SIGTERM`**: the same, stopped gracefully with the default
  10-second grace period and the sink answering.
- **defaults, `SIGTERM`, sink down**: the same, with the sink answering 503
  from the moment of the stop.
- **short upload, `SIGKILL` and `SIGTERM`**: upload every 2 to 4 s.
- **`req_id`**: with health checks before the load, and at `--log-level error`.
- **rate limit**: `max_decisions_per_second` below the load, with and without
  the status plugin, to see where OPA's own dropped counters appear.
- **defaults, `SIGKILL`, status plugin**: what the status plugin shows the
  moment before a kill.

To reproduce the shape of the page:

    OPA_BIN=/path/to/opa python3 experiments/opa_decision_log/measure.py --opa "$OPA_BIN" --out runs/opa-<version>.json --rate 200 --seconds 30
    python3 experiments/opa_decision_log/render.py runs/*.json --out RESULTS.md

The counts of lost decisions depend on the rate and on the moment of the
stop; the shape of each row does not. OPA's defaults were read from its
source at the version named in `RESULTS.md`: the decision-log plugin
(v1/plugins/logs/plugin.go in OPA's repository: `defaultMinDelaySeconds`,
`defaultMaxDelaySeconds`, `defaultBufferSizeLimitBytes`, and `Plugin.Stop`
for the flush on a graceful stop) and the request-logging handler
(v1/runtime/logging.go, for `req_id`).
