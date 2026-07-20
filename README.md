# Cross-Platform Endpoint Security Agent

A lightweight endpoint agent (C#, .NET 8) that watches a host for suspicious
process activity, changes to security-sensitive config files, and unexpected
network activity, then reports what it finds to a central API with a simple
live dashboard. Runs on both Windows and Linux from the same codebase. This
is Project 3 of the devfolio portfolio.

## A note on how this project was built

Same situation as Project 2, worth repeating rather than hiding: this was
written in a sandboxed cloud environment that has no .NET SDK installed and
whose network policy blocks package registries generally (Maven Central was
confirmed blocked for Project 2; NuGet was checked here too and is
unreachable the same way). **This code has not been compiled or run.**

To limit how much that matters in practice, `agent/` was deliberately
written with **zero external NuGet packages** - it only uses types that
ship in the .NET 8 shared framework (`System.Diagnostics`, `System.IO`,
`System.Net.Http.Json`, `System.Net.NetworkInformation`,
`System.Text.Json`). That means building it doesn't require any network
access at all, just a local .NET 8 SDK install - the one part of this
project I'd genuinely expect to build clean on the first try.

`central-api/` does have one real dependency (Npgsql, for Postgres access),
so its first `dotnet restore` needs real internet access. Both were
reviewed carefully against the real .NET 8 / ASP.NET Core minimal API /
Npgsql 8.x APIs, but "reviewed" isn't "compiled" - budget time to fix
whatever the compiler finds, same as Project 2.

`docs/verify.sh` smoke-tests the central-api once it's running.

## Problem statement / threat model

**What this defends against (in scope):**
- **Malicious or unexpected process execution** - new processes matching a
  known-bad name list, or launched from a commonly-abused staging directory
  (temp folders, Downloads).
- **Tampering with security-sensitive config** - changes to files like
  `/etc/shadow`, `/etc/sudoers`, `sshd_config` on Linux, or the hosts file
  and SAM database location on Windows.
- **Unauthorized outbound connections / unexpected listeners** - established
  connections to known-suspicious remote ports (the same port list as
  Project 1's signature rule, kept consistent across the portfolio on
  purpose), and new TCP listeners that aren't on the host's expected list.
- **"What happened, on which host, and how bad was it"** - every alert
  carries a host ID and severity, aggregated centrally so one dashboard
  covers a whole fleet, not just one machine.

**What it explicitly does not do (out of scope, and why):**
- **Kernel-level/native event subscription (ETW on Windows, eBPF/netlink on
  Linux).** This is the biggest honest limitation of v1: all three monitors
  poll (default every 5-10s) rather than subscribing to real-time OS
  events. That's a deliberate tradeoff, not an oversight - native event
  subscription is exactly the part of the "why C# over Kotlin" discussion
  that has real, mature libraries on Windows (ETW via
  `Microsoft.Diagnostics.Tracing.TraceEvent`) but is Windows-specific, so
  using it in v1 would mean a second, materially different implementation
  path per OS. Polling with the BCL is honestly cross-platform and
  dependency-free today; moving the Windows side to native ETW is the
  clearest, most valuable next step if this project gets revisited (see
  Possible extensions).
- **Process integrity/signing checks.** Verifying whether a binary is
  signed, and by whom, is meaningfully different (and more complex) on
  Windows (Authenticode) vs Linux (no universal equivalent) - flagged as a
  follow-up rather than half-implemented.
- **Response/blocking/quarantine.** Same reasoning as Project 2's gateway:
  this is a detector, not an enforcer. Automatically killing a "suspicious"
  process on a false positive is a much bigger blast radius than logging an
  alert about it.
- **Agent-to-API transport encryption.** Both run over plain HTTP for local
  dev/demo, same as Project 2 - TLS termination belongs at the network
  layer (see Project 5, the AWS landing zone) rather than reimplemented
  per-service.

## Architecture

```
┌─────────────────────────┐        ┌─────────────────────────┐
│  endpoint-agent (host A) │       │  endpoint-agent (host B) │
│  ProcessMonitor           │       │  ...                      │
│  ConfigWatcher             │      │                           │
│  NetworkMonitor             │     │                           │
│  CentralApiReporter           │   │                           │
└──────────────┬────────────────┘   └───────────────┬───────────┘
               │  POST /api/alerts                    │
               │  X-Agent-Secret: <shared secret>      │
               ▼                                       ▼
        ┌─────────────────────────────────────────────────┐
        │              central-api (:8082)                  │
        │  MapPost /api/alerts  - validates shared secret,   │
        │                          inserts into Postgres       │
        │  MapGet  /api/alerts  - filterable by host/severity  │
        │  wwwroot/index.html   - polls GET /api/alerts,        │
        │                          renders a live table         │
        └───────────────────────┬─────────────────────────┘
                                 ▼
                    PostgreSQL: endpoint_alerts table
```

## Design decisions and tradeoffs

**Polling over native event subscription.** Covered above under scope -
the single biggest "if I had more time" item, called out explicitly rather
than pretending the v1 approach is the final word.

**One shared-secret header, reused from Project 2's trust-boundary
pattern.** Rather than inventing a new auth mechanism, agent→central-api
auth uses the same "shared secret in a header" approach as
gateway→posts-service in Project 2. Consistency across the portfolio is a
deliberate choice here, not laziness - it's a pattern that's simple to
reason about, and re-using it signals it was a considered choice rather
than one-off per project.

**Alerts stored per-event, not deduplicated/aggregated server-side.**
A host with a flapping config file or a chatty new-listener situation will
generate one row per event. That's intentional for v1 (an audit trail
should be complete), but a dashboard showing "47 CONFIG_CHANGE alerts for
sshd_config in the last minute" instead of a de-duplicated summary is a
known rough edge - see follow-ups.

**Central API and dashboard as one deployable.** The dashboard is static
HTML/JS served directly from the API's `wwwroot/`, not a separate frontend
project/build step. For a small internal security dashboard, that's the
right amount of infrastructure - a full SPA framework would be solving a
problem (complex client state, routing, etc.) this dashboard doesn't have.

## Building and running

Requires the .NET 8 SDK. `central-api` additionally requires internet
access for its one NuGet package (Npgsql) - not available in the sandbox
this was authored in, see above.

```bash
# 1. Postgres setup (adjust to your environment)
createuser endpoint_user --pwprompt   # password: endpoint_pass, or edit appsettings.json
createdb endpoint_alerts -O endpoint_user

# 2. Central API (creates its own schema on startup)
cd central-api
dotnet restore
dotnet run
# leave running - dashboard at http://localhost:8082/

# 3. Agent, in another terminal
cd ../agent
dotnet run
# watch it start logging PROCESS_START / CONFIG_CHANGE / etc. alerts to
# the console as they're detected, and appearing in the dashboard

# 4. Smoke-test the API directly
../docs/verify.sh
```

To actually trigger an alert for a demo: start a process with a blocklisted
name (`touch /tmp/nc && chmod +x /tmp/nc && /tmp/nc` on Linux, since the
path itself is the "commonly-abused staging path" trigger even without a
matching name), or touch one of the watched config files, or `nc -l 4444`
from another terminal to trigger the suspicious-connection rule against
the agent's own outbound check next time it polls.

## Project layout

```
agent/               Console app, zero external NuGet packages
  Monitoring/          ProcessMonitor, ConfigWatcher, NetworkMonitor
  Reporting/            Alert model + HTTP client that posts to central-api
  Config/               appsettings.json-backed configuration

central-api/          ASP.NET Core minimal API (one dependency: Npgsql)
  Data/                 AlertRecord/IncomingAlert models + Postgres repository
  wwwroot/               Static dashboard (vanilla HTML/JS, no build step)

sql/schema.sql        Canonical alerts table definition
docs/verify.sh         Smoke test for central-api
```

## Possible extensions

- Native event subscription on Windows (ETW via
  `Microsoft.Diagnostics.Tracing.TraceEvent`) instead of polling, with
  polling kept as the Linux/fallback path.
- Server-side deduplication/rate-limiting of near-duplicate alerts.
- Process integrity/signature checks (Authenticode on Windows).
- A local durable outbox so alerts survive a central-API outage instead of
  being dropped (see `CentralApiReporter`'s doc comment).
- mTLS or at least HTTPS between agent and central-api once this leaves a
  single trusted network - same follow-up as Project 2.
