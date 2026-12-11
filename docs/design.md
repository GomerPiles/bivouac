# Design

Bivouac runs each GitHub Actions job in a disposable guest on a personal
machine and discards the guest afterwards. Open and unverified work is tracked
in GitHub issues; [#67](https://github.com/GomerPiles/bivouac/issues/67) tracks
readiness for untrusted workloads.

## Architecture

```
cmd/bivouac          CLI; `biv` is a symlink to the same binary
internal/manager     control-mode loop, scale set pollers, instance lifecycle, budgets, reconcile
internal/provider    provider contract; vz/ (macOS), crosvm/ and hcsvm/ (Windows hosts), fake/
internal/vm          the VM store, VM manifests, Tart-format import, and the Virtualization.framework helper (`vm run`)
internal/linuxguest  transport-neutral Linux runner runtime, execution profiles and image sanitation
internal/guestagent  in-guest command agent over vsock, and its host client
internal/engine      bounded opaque container API streams between disposable guests
internal/github      scale set client wrapper (actions/scaleset) and test fake
internal/state       durable instance records and controller ID (atomic JSON)
internal/control     mode file, pid file, status snapshot (CLI <-> daemon)
internal/config      one TOML file, validated, no secrets
internal/secret      credential store (Keychain; native Windows Credential Manager)
internal/diag        diagnostics collection with redaction, bounded guest archive extraction
internal/command     argument-array subprocesses with bounded output and classified OpenSSH failures
internal/netpolicy   reserved IPv4 list/reduction shared by every provider; Windows inventory validation/hashing
internal/macnetwork  public-only macOS host/interface/route socket admission
internal/rootnet     bounded rootless Ethernet, DHCP/DNS and TCP/UDP forwarding
internal/cachelink   fixed virtual cache endpoint and cache-only descriptor broker
internal/dnsproxy    validated DNS envelopes and fixed-resolver parent capability
internal/winhost     Windows host checks: protected storage, private staging, system OpenSSH
internal/hcs         typed Host Compute Service binding for direct Windows guests
internal/hvsock      cancellable, deadline-aware Hyper-V socket dialer
internal/vmhost      privileged VM host core: HCS guests, differencing disks, ownership journal
internal/winrunner   Windows guest runner adapter (`guest windows`), fixed Go modes
internal/perf        bounded numeric host/guest performance sampling
internal/cache       bounded objects, authenticated download service, guest client
internal/redact      credential redaction applied at every sink
internal/install     optional launchd LaunchAgent (macOS) / limited per-user login task (Windows)
```

The daemon (`bivouac run`) is one process. The CLI talks to it through
files in the state directory: a durable `mode` file, `daemon.pid` (the CLI
sends SIGUSR1 so the daemon re-reads the mode now, but only while a
nonblocking shared-lock probe shows the daemon lock held; a stale PID is
never signalled), and `status.json` the
daemon rewrites on every change.

### Locations

| | macOS | Windows |
| --- | --- | --- |
| Config | `~/Library/Application Support/bivouac/config.toml` | `%APPDATA%\bivouac\config.toml` |
| State | `~/Library/Application Support/bivouac/state/` | `%LOCALAPPDATA%\bivouac\state\` |
| Logs, diagnostics | `~/Library/Logs/bivouac/`, `.../diagnostics/` | `%LOCALAPPDATA%\bivouac\logs\` |

`BIVOUAC_HOME` overrides all three for tests and side-by-side validation.

## Control modes

The mode is durable and survives reboots. `on`, `drain`, `stop`, and `off`
write it and nudge the daemon.

| Mode | Session | Guest launches | Active jobs | Daemon afterwards |
| --- | --- | --- | --- | --- |
| on | open | within local budgets | run | polling |
| drain | open | none | finish, guests disposed | idle, stays running |
| stop | open | none | cancelled now, guests destroyed | idle, stays running |
| off | closed | | finish, guests disposed | exits; stays down across reboots |

The session stays open in drain and stop to preserve pending assignments
and receive job-completion messages.

One daemon holds an exclusive lock in the state directory; a second copy
exits after retrying for 2 s, longer than any liveness probe holds its shared
lock. `vz cleanup` holds the same lock.

Login startup is opt-in: only the explicit `install` command creates it, and
it never changes the mode. Nothing else installs a login item, alias or PATH
entry.

- **macOS LaunchAgent:** `RunAtLoad`, `KeepAlive.SuccessfulExit=false`, so the
  daemon exits at once when off and `on` kickstarts it.
  `AbandonProcessGroup=true` keeps VM helpers alive for adoption when the
  controller crashes. `ProcessType=Interactive`: as a Background process,
  launchd throttled VM children until guests missed agent deadlines. It has one
  label and the default layout, so install, uninstall and kickstart refuse
  when `BIVOUAC_HOME` is set.
- **Windows task:** the installing user's interactive `LeastPrivilege` token,
  a user logon trigger, no time limit, three one-minute retries. Names derive
  from the user SID and state directory. A durable ownership record and the
  native definition must agree before update, start or removal. The action
  carries `BIVOUAC_HOME` explicitly and refuses an elevated manager; the VM host
  service is installed separately by an administrator.
- **Portable `Control.ps1`:** a manager inherits its launcher's Windows job, so
  a development app closing that job would kill the manager while native
  guests survive. The launcher refuses to start a manager from a contained or
  unverifiable job, before any mode or record change; mode commands to a
  running manager still work from such shells.

## Demand: runner scale sets

One scale set per provider entry, named by `scaleset` in the config and
prefixed `bivouac-`. The daemon long-polls in every mode except off. The
poll header reports the total runner ceiling (active plus available
slots), with a minimum of one. It must not report free slots: zero-capacity
polls left new jobs stranded even after capacity returned. Polls are
bounded to 65 s and log capacity, outcome, and duration. Local budgets and
mode independently gate launches; drain and stop may receive assignments
but leave them queued until on. Per message:

1. Bind `JobStarted`/`JobCompleted` to instances by runner name.
2. Acquire `JobAvailable` requests up to current capacity plus idle
   registered runners.
3. Start guests until active instances reach
   `statistics.TotalAssignedJobs`, within capacity. Statistics, never
   message counts, drive scaling.
4. Retire idle registered runners beyond `TotalAssignedJobs -
   TotalRunningJobs` after a short grace. Each is deregistered before its
   guest stops; a busy rejection keeps it for the job it just received.

Every poll result converges again with the last statistics. Assigned jobs
left without a guest are retried during the long poll whenever an instance
or runtime changes or mode returns to on, so they launch as soon as capacity
allows; capacity can be zero only briefly, for example while another vz
provider's Linux clone lacks manifest proof and holds an Apple slot. These
retries only launch: a pending sweep, then guests for the count left
unserved, which a launched or waiting sweep reduces by one. They never
recount demand: cached statistics still count a finished job, and a sweep
that exits without a reported job may have run one. Such changes, a foreign
VM exiting, and retries within 30 s of a failed instance wait for the next
poll result. A poll result that arrives during a retry supersedes it
before the next launch.

A session that ends reconnects after 1 s, doubling to at most a minute
while sessions fail; one successful poll resets the delay.

### Routing (observed on github.com)

- A job queued while a session with capacity is open, or while off with
  nonzero total capacity, arrives as `JobAssigned`; no acquire step is needed.
- Jobs queued against a zero-capacity poll stayed stranded after capacity
  returned, so polls report total capacity, never free slots.

Sweeps are a defensive check for label-routed work. After each session
open, and whenever a runner starts a run the scale set did not assign,
bivouac starts a sweep
runner: a registered runner with no assigned job. While a sweep is pending
or waiting for a job, no additional assigned-job guests start; once it runs
one, even before the job's identity is known, they may. The sweep can serve
an assignment received while it boots. A sweep
that finds nothing retires after `sweep_idle_timeout` (default 90 s);
one that ran a job is followed by another sweep.

Scale set labels: the name is always a label. Optional `scaleset_labels`
add labels, including `self-hosted`, so workflows can use a `runs-on` array
instead of the name. GitHub fixes labels when it creates a scale set and
silently ignores later updates, so bivouac never updates them. It reads the
labels back after creation; any difference from the config is logged at
session open and fails `doctor --github`. To change labels, delete the scale
set while off; the next session creates it again.

## Demand: REST JIT fallback

`demand = "jit"` maintains each provider's positive `idle_pool` while on.
It creates ordinary ephemeral runners through GitHub's REST
`generate-jitconfig` endpoint, using the same App, guest bootstrap,
budgets, and teardown. Workflows use the configured label array, including
an isolated `bivouac-` label. No scale-set session is opened. Idle on keeps
warm guests; idle drain/stop/off leaves none. Running jobs consume budget,
so a full host may temporarily have fewer idle runners than the target.
Idle expiration replaces a waiting guest; startup failures delay pool
replenishment for 30 s.

Drain/off withdraw an idle registration before stopping its guest. A
busy-runner deletion rejection protects a job accepted during that race;
its official runner finishes normally. Stop still cancels immediately.
Creation checks the mode before registration and before listener launch.
Job identity comes from a minimal official job-start hook: only run ID,
repository, and job name reach a private guest file and status. The hook
never terminates the VM. Scale-set messages remain authoritative in the
primary mode.

REST App JWTs and cached installation tokens stay in memory; HTTP errors
exclude response bodies. Registration is never retried after an ambiguous
transport failure: cleanup looks up the recorded name before releasing the
record. HTTP 404 from the runner DELETE confirms a missing runner;
authentication failures and busy errors retain it.
An instance with scale-set ID zero belongs to REST mode. Changing demand
mode with retained records is refused; finish cleanup before switching.

## Instance lifecycle

Names: `bivouac-<provider>-<id>` for the guest and the runner. The state
record is written before the engine or GitHub learns the name.

```
creating -> booting -> ready -> listening -> running -> finished
    \          \         \          \            \
     +----------+---------+----------+------------+--> collecting -> destroying -> deregistering -> (record removed)
failed (recorded error) ------------------------------^
```

Teardown always: collect diagnostics if the guest runs (bounded to 60 s),
stop, delete only with proven ownership, deregister the runner ID, remove
the record. Each provider and GitHub call has its own deadline; daemon
shutdown does not cancel a teardown in progress. The
runner's exit ends the instance; JIT runners run exactly one job.
Stop first signals the official runner and allows at most 30 s for it to
report cancellation. The worker itself can spend 7.5 s on SIGINT and
2.5 s on SIGTERM before killing a stubborn step; the remaining grace
allows its result to reach GitHub. Guest deletion proceeds even if that grace expires.
Failed deletion or deregistration keeps the record and retries every 5 s,
including after restart. A recorded name whose guest lacks our metadata
(macOS `Exists && !Owned`, or `ErrNotOwned` from HCS and Crosvm)
retries with backoff up to 5 min and does not hold drain, stop, or off;
its record stays for a later start. After the provider confirms VM absence, persist
`deregistering` and `guest_deleted_at` before releasing VM, CPU, and memory
capacity. Status separates these pending registrations from active guests.
An uncertain deletion, failed state write, or unowned guest keeps its
reservation. Recovery retries deregistration without repeating VM operations.
Only successful deletion, REST HTTP 404, or the SDK's typed missing-runner error confirms
deregistration; HTTP error text and request IDs are not missing-runner
signals. A dead runner cannot enforce its workflow timeout, so GitHub may hold
the registration busy until the job's own limit (plus about five minutes).
A scale-set poll still counts pending registrations in its runner ceiling and
requests one recovery sweep per retained cleanup record after a failed
deregistration attempt, for label-routed work that lacks an assignment.

Budgets end an instance early: `job_timeout` from creation, `idle_timeout`
listening without a job, surplus retirement from statistics.

Runner status probes are bounded to 15 s. After a typed guest transport
failure (SSH, or a failed guest agent command against a running owned macOS VM), the
listening/active watcher retains the guest for at most 60 s from
the start of the first failed probe. Retry delays start at the normal 2 s poll
interval, double to at most 10 s, and are clipped to the remaining grace and
readiness/job budget. A successful probe resets the consecutive-failure window
and logs recovery; it does not restart or register a runner. Controller shutdown
still leaves the guest for adoption, and Stop remains effective during backoff.
Guest absence/exit, ownership or native isolation errors, invalid status,
SSH authentication/key/configuration failures and unknown provider errors remain
immediate retirement reasons. Each retry repeats current provider proof; the
independent native guards continue to enforce policy throughout the grace.

OpenSSH failures keep only an exit code and a fixed category; up to 8 KiB of
stderr is classified in memory and discarded. Exit 255 gets the transport grace
unless classified terminal (a remote command can also exit 255); overlong
stderr is terminal, since truncation could hide an authentication error. The
grace applies to status watching only, never to replaying JIT delivery or other
mutations, and adoption still requires positive live-runner proof.

### Capacity

Capacity per provider is the minimum of:

- host `max_instances` minus active instances, and the provider's `max_instances`;
- for macOS guests, the engine's host limit (`host_vm_limit`, Apple: two)
  minus the larger of running unowned guests in bivouac's VM store and
  `foreign_slots`, and minus our clones on any vz provider not yet proven
  Linux. Other tools' guests are invisible, so `foreign_slots` reserves their
  slots; Darwin vz providers must agree on both settings, and Linux runners
  may set neither;
- CPU and memory left after `reserve_*` and running guests.

A foreign guest named like an active record counts once, through its record.
New admissions pause at `budget.max_pending_cleanup` deleted guests awaiting
deregistration (default 2), and tracked records never exceed
`max_instances + max_pending_cleanup - 1`. These limits gate admission only;
they never interrupt healthy jobs.

### Performance telemetry

Telemetry is numeric only and best effort: no process names, arguments,
environment, paths, host identifiers, guest text or credentials are collected,
and a sampling failure never affects admission, teardown, isolation or a job.
Every report crossing the guest boundary is re-encoded from validated numeric
fields; an invalid report is skipped without losing runner diagnostics.

- **Host:** the controller logs a `host performance` summary at startup and
  about once a minute: CPU (overall and per logical processor), physical
  memory, controller-state disk space and, on Windows, system commit charge
  and limit. macOS reads Mach counters through purego; available memory there
  is free plus inactive pages, not Activity Monitor's memory pressure.
- **Guest:** each guest listener runs a sampler, joined on exit, every 5 s
  from the job's start. It keeps duration-weighted averages and peaks for CPU,
  memory, disk space under the runner directory and, on Linux, PSI pressure,
  I/O wait and steal, plus the longest recorder wake-up gap. The bounded
  `performance.json` is replaced atomically. The runner's job-start hook
  prints a snapshot in "Set up runner"; the job-completed hook prints resource
  and cache summaries in "Complete runner", allowing 2 s for a final sample.
- **Crosvm host:** each supervisor writes a bounded `host-performance.json`
  (job CPU and I/O, CPU by fixed thread class, instance-volume latency and
  queue depth, wake-up gaps); the controller logs its peaks at deletion.

These are whole-guest and whole-host samples at 5 s intervals: they miss
shorter spikes, do not attribute use to steps, and do not prove OOM. Physical
availability is not allocation headroom: Windows can exhaust its commit limit
with RAM free. Linux commit accounting is not reported, because its overcommit
semantics differ.

## Recovery

On every start the daemon reconciles before polling:

- A record whose guest runs with a live runner is adopted and watched.
- Any other record is torn down (stop, delete, deregister, remove).
- A record whose retained clone contract or status cannot be proven (unreadable
  manifest, changed guest OS, not owned, corrupt, or no answer within the deadline)
  keeps its record, reservation, and guest, gets a recorded error, and waits for
  a later start. The rest continue.
- A guest with our prefix and our marker but no record is an orphan:
  deleted, its runner name deregistered if registered.
- A guest with our prefix but another marker, or no marker, is reported in
  `status` as unmanaged and never touched.

Reconciliation bounds each provider and GitHub call like teardown does.
When the daemon itself is stopped (signal, `uninstall`), active guests keep
running; the next start adopts or cleans them.

## Provider contract

`provider.Provider` is implemented by the macOS VM runtime and the Windows HCS
and Crosvm runtimes. Launch options are argument arrays or structured fields,
never shell strings. Capabilities are explicit: GPU mode, desktop session,
display transport, engine host limit.

Capabilities may also advertise `OperationTimeout`, a longer per-call bound
for Status, Stop and Delete than the manager's 2-minute default.

Methods: `Create` (clone from baseline, write metadata), `Start` (launch log
to a writer), `WaitReady`, `StartRunner` (JIT config over stdin or a 0600
file, never argv), `RunnerStatus`, `Status`, `Stop` (graceful then forced),
`StopRunner` (bounded cancellation through the official runner),
`Delete` (refuses without our metadata), `List` (owned and foreign),
`CollectDiagnostics`.

The optional `provider.Activator` interface owns host runtime activation.
`Activate(ctx)` idempotently starts or checks a runtime for this provider;
`Deactivate(ctx)` stops a runtime it can control only once no caller has
instances, and leaves operator-owned foreground runtimes alone. Each call
has a 3-minute bound. Before startup reconciliation the manager synchronously
activates only providers with retained guest records; failure aborts startup.
Deregistering records need only GitHub cleanup and do not require activation.
In On without guest records, activation is asynchronous, so a failed runtime
does not prevent other providers from running. An inactive Activator without
guest records may fail inventory without aborting reconciliation; other
inventory errors still fail startup. Cancellation during startup activation
returns the context error, without reporting an activation startup failure.

After startup, On starts one manager-owned activation worker per inactive
provider, with at least 30 seconds after failure before retry. The manager
owns activation state under its lock, separately from idle-pool retries.
Inactive providers have no admission capacity, and `launch` enforces the gate
for pools, assignments and sweeps; pollers keep receiving job messages and
other providers continue. Status reports `starting host runtimes` until all
are active. The last activation error appears in status until activation
succeeds. Drain and stop keep runtimes running, but every transition into On
revalidates activation (a cheap Info check when already serving). Failed List
calls invalidate active providers and wake the loop for reactivation. A worker
started before a later On transition cannot satisfy that new activation check.

Off stops pollers, cancels and joins lifecycles and activation workers, and
deactivates every Activator, including ones this daemon never activated. It publishes
`releasing host runtimes` before release and `exiting` only afterwards, so
`off --wait` includes release. Release failures are logged and still allow
exit; activation state becomes inactive. Context cancellation cancels and
joins workers but never deactivates: guests remain for adoption.

The optional `provider.Admitter` interface reports host limits the budgets
cannot see. The manager asks it on every capacity check; a blocked verdict
makes capacity zero and appears in status like an activation error. Each
change of verdict, including a warning, is logged once.

### macOS (`vz` provider)

#### Rootless network

Managed guests use a rootless gVisor stack in a dedicated Seatbelt child of
the VM helper, attached through a private datagram socket pair
(`VZFileHandleNetworkDeviceAttachment`). No host interface, vmnet, privileged
service or network configuration change is involved. Link or child failure
ends the VM; there is no NAT fallback. A separately selected trusted lab NAT
control never receives runner credentials. Networking stays pure Go, pinned in
`go.mod`.

- **Sandbox:** before reading guest frames the child activates a deny-by-default
  Seatbelt profile allowing only outbound IPv4 TCP/UDP and routing-table reads,
  with an explicit outbound denial of local addresses; file access, exec,
  listeners and Mach services (including Keychain) are denied. The sandbox APIs
  are deprecated: a missing API, policy or activation failure closes launch and
  adoption, and sandbox and guest gates must be repeated after macOS upgrades.
  The child remains trusted admission code.
- **Delegation:** the credential-free child receives only the attachment,
  owner-lifetime and numeric-report FDs, a cache broker, and a DNS capability
  socket. The broker takes a closed service enum and returns connected streams
  to fixed per-VM handlers; it accepts no destination, path or command. No VM
  handle, App key, cache TLS credential or file right is delegated. The child
  is ready before the VM boots, stops on owner-pipe EOF, and survives controller
  loss for adoption, which proves the owned helper, child and kernel sandbox.
- **Link:** each VM, including each container-pair member, has its own link.
  `192.0.2.1`/`192.0.2.2` are virtual gateway and lease identities, never host
  aliases; the clone's MAC and IPv4 are fixed and DHCP/ARP serve only its
  lease, router, DNS and MTU. IPv6, VLANs, unknown L2, fragments and outbound
  ICMP are dropped; adding IPv6 needs scoped route admission, NDP/RA and
  sandbox rights together, and ICMP needs a separately admitted translator.
- **Admission:** `internal/macnetwork` denies special and private IPv4, host
  interface prefixes, explicit gateways and non-default routed prefixes
  (Internet defaults, ICMP-redirect and cloned routes excluded); unknown policy
  denies. Policy snapshots last at most 250 ms, a failed refresh denies, and
  flows close when their destination becomes denied; this observation window
  is not atomic. Split-default VPNs can deny public access. Host or LAN
  services reachable through public NAT, reverse proxies or tunnels remain
  reachable. The reserved IPv4 list lives in `internal/netpolicy`; a Go test
  pins the native Rust copy to it.
- **DNS:** a fixed-function capability. The child accepts one QUERY/IN question
  with at most one OPT (keeping only UDP size and DO); the parent validates
  again and asks only its resolvers: the primary `/etc/resolv.conf` nameservers,
  or `dns_servers` overrides. There is no public fallback, and scoped macOS
  resolvers and `/etc/resolver/*` are not consulted. IPv6 answers are removed
  (AAAA gets empty NOERROR, HTTPS/SVCB address hints are stripped); a denied A
  answer makes the response NXDOMAIN; changed RRsets lose RRSIGs and AD.
  Guests can query primary resolvers at bounded but unrated concurrency and see
  internal DNS metadata; operators avoiding that choose public `dns_servers`.
  Destination socket admission remains the isolation boundary. Baselines must
  use DHCP networking and DNS. The cache client resolves through the system
  unless the same override is set, so vz providers must agree on overrides.
- **Flows:** one ceiling (`max_flows`, default 4096) counts public TCP/UDP,
  pending handshakes and cache payload streams; DNS (32..256) and 32 CRL
  operations are reserved apart. A freshly booted guest already holds about
  130–160 flows, so much lower ceilings fail from background traffic. Idle
  expiry defaults to 24 h for TCP (at most 15 min after FIN) and 60 s for UDP;
  DNS and NTP close after one reply. TCP half-close propagates both ways.
- **Memory:** `memory_mb` (default 1024) sizes each TCP direction's buffer as
  `clamp(budget / (2 * max_flows), 128 KiB, 4 MiB)`. It bounds payload buffers,
  not process RSS, and the 128 KiB floor can exceed a small budget. Helper,
  child and controller check FD headroom before launch.
- **MTU:** 1500–65535, default 16384 (non-1500 needs macOS 13). Large guest
  UDP datagrams are fragmented by the host without ICMP feedback; TCP is
  terminated in the stack, so upstream segments are independent. Both socket
  ends prove 1 MiB send and 4 MiB receive buffers and exchange a full-MTU
  datagram before handoff. One ordered nonblocking FIFO has byte and frame
  budgets, with reserved capacity for ACK, ARP, DHCP, DNS and CRL.
- **Cache endpoint:** only TCP `192.0.2.1:7443` selects the cache payload
  capability, bounded by `cache.max_connections` (default 256); each host
  listener admits only its own guest's grants. `192.0.2.1:7444` serves only
  `/ca.crl` with its own capacity. VSOCK carries just a six-byte port
  announcement and lifetime.
- **Reports:** the child emits fixed numeric counters and gauges; the helper
  logs changed snapshots at most once a minute to the launch log (1 MiB cap).
- **Proof:** before credentials, JIT, status or adoption, durable state,
  provider metadata and the live helper's arguments must prove
  `--rootless-network` and the policy ID (for both members of a pair). Older
  NAT or unsandboxed helpers are refused; ownership-proven cleanup still works.
  Read-only bootstrap shares are opt-in for ordinary runners and prohibited
  for container pairs.

#### VM store and lifecycle

Each VM is a directory in bivouac's VM store (`vms` under the data directory
or `BIVOUAC_HOME`): `disk.img`, a boot input (`nvram.bin` for EFI, or a pinned
`kernel` and optional `initrd` for factory Linux) and `vm.json`, bivouac's
versioned manifest. The manifest is the model: machine (OS, CPU and memory with
minimums, MAC, display, macOS hardware model and machine identifier) and guest
contract (agent protocol version, runner directory, passwordless sudo).
`bivouac vz import` converts a Tart-format VM; the operator vouches for the
guest contract. Clones live beside their baseline so APFS shares blocks. Agent
sockets live in the store's `.run` directory named by a hash, to fit
`sun_path`.

- **Host check:** daemon startup checks socket-path capacity, the signed
  executable (`com.apple.security.virtualization`), rootless policy and
  requested nested virtualization. Missing or invalid baselines and helpers
  block only new instances; retained clones can still be adopted and cleaned.
- **Baseline admission:** Create, container preflight and `doctor` refuse a
  baseline without a manifest, of the wrong guest OS, with a different agent
  protocol, or (for runner baselines; engine baselines are exempt) without a
  runner directory. `vz.guest_os` is `darwin`
  (default) or `linux`; Linux requires explicit CPU and memory and `vz.helper`
  (a static ARM64 ELF), forbids Darwin display, share, slot and engine options,
  and defaults its baseline to `ubuntu-24.04-arm64-vz-runner`. Factory
  provenance is compared with the configured helper, and `doctor` prints the
  build command for a stale baseline.
- **Clone:** `clonefile` under a hidden staging name, a manifest with a fresh
  locally administered MAC and the configured resources, then a rename. Then
  `bivouac.json` with exact provider, controller and instance IDs; ownership
  requires the provider-name prefix and this marker. Linux clones consume no
  Apple macOS slot only once their manifest proves Linux; unknown manifests
  count conservatively. Reconciliation validates a retained clone's OS before
  any provider operation.
- **Run:** `bivouac vm run` from the signed executable builds the VM through
  purego (graphics, virtio disk, rootless network, entropy, balloon, vsock;
  keyboard and pointer only for Darwin runners; no console, audio or clipboard).
  A manifest `boot` block selects `VZLinuxBootLoader`: kernel and initrd must be
  regular files matching their SHA-256 pins, and the command line gets
  `bivouac.clock=<host Unix ms>` because a direct boot has no RTC. The helper
  holds an fcntl lock on the manifest for the VM's life; the provider reads
  running state and the helper PID from it, and a placed manifest is never
  rewritten. The helper has its own process group and is not bound to the
  daemon; its output and command line are in the launch log.
- **Guest agent:** the helper serves a 0600 socket and proxies each connection
  to the guest's vsock port, where `bivouac guest-agent` runs one command:
  request, stdin, stdout, exit status; stderr is dropped and a closed
  connection kills the command. Output held open by a background child 10 s
  after exit is a failure. The agent accepts only the host's context ID and
  abandons its process group, so an agent restart leaves a runner alone. Its
  LaunchAgent uses `ProcessType=Interactive`, because the default class
  throttles boot I/O. Every command caps stdout (status 4 KiB, otherwise
  64 KiB) and errors never include guest output.
- **Ready:** the agent runs `true`, polled every 100 ms; only an unreachable
  agent is retried, and a protocol mismatch fails at once. Live rootless proof
  precedes setup. Darwin copies its bootstrap to `/tmp/bivouac-guest` and
  requires the Aqua session. Linux checks `Linux/aarch64`, a non-root agent and
  a clock within 5 s of the host, then runs the prepared root-owned helper only
  if its SHA-256 matches; a mismatch needs a rebuilt baseline (no upload
  fallback). Linux operations use `linuxguest.VZ` over the agent, with fresh
  ownership and rootless proof before each.
- **Helper:** each Darwin clone gets the host binary once at
  `/tmp/bivouac-helper`, shared by telemetry, caching and the container relay;
  the runtime leaf is removed first so a stale symlink cannot redirect the
  write. Helper or cache failure falls back to the official listener, removing
  only what failed. No running agent, baseline or host binary is modified.
- **Runner and status:** the JIT config goes on stdin to the bootstrap, which
  runs the preinstalled `Runner.Listener` once in the Aqua session (SSH logins
  land in Background) and keeps its PID for cancellation. Status reports
  `absent`, `starting`, `listening`, `running` or `exited <code>`; a failed
  status command is a transport failure while the VM runs.
- **Stop and delete:** only a lock holder whose arguments are
  `vm run --dir <this VM>` is signalled. SIGTERM powers the VM off at once (a
  macOS guest ignores shutdown requests); SIGKILL ends a hung helper. Delete
  requires the prefix, a name other than the baseline, a marker with our
  controller ID and no lock holder. Clones refuse a running baseline.
- **Machine options:** `[providers.*.vz.machine]` and
  `[providers.*.vz.containers.machine]` hold typed options, with no raw
  passthrough: `display`, `disk_sync` (`none` by default, since clones are
  deleted after one job; image builds use `full`) and `nested_virtualization`
  (Linux guests only; needs M3 or newer and macOS 15).
- **Diagnostics:** `_diag` and the runner log stream as tar through the agent,
  redacted before disk, capped at 1024 entries and 128 MiB.

The runner package is baked into the baseline; `doctor` reports its version.
`startup stage` records give fixed stage names, milliseconds and success,
without arguments, guest output or raw errors; operations.md lists the stages.

#### Images

`bivouac image build` is the one image command. It picks the provider and runs
that backend: a Linux vz provider builds the pinned Ubuntu ARM64 image, a macOS
vz provider prepares an imported baseline, and `--config FILE` runs the
administrator HCS factory (Crosvm still uses `crosvm build-image`).
`image inspect` reports provenance and profile; `image cleanup` recovers
interrupted vz factory work. The daemon never downloads or builds.

Every backend shares the profile vocabulary in `[providers.<name>.image]`:
`keep` (group names), `disable_services` and `enable_services`.
`internal/guesttune` resolves it per guest OS into a plan whose SHA-256 the
manifest records; `doctor` and `image inspect` warn when config differs.

- **Factory journal:** an exclusive factory lock protects fsynced journals in
  `.factory`. Hidden `.build-<id>`/`.gate-<id>` names and identities are
  journaled before creation and launch. Recovery signals only a recorded
  directory's argv-proven helper and removes only recorded or expected files;
  unknown state is kept and reported without blocking other builds.
- **Linux inputs:** HTTPS inputs and overrides are verified by exact size and
  SHA-256 and cached by digest. A bounded pure-Go qcow2 reader converts to
  sparse raw, refusing backing files, encryption, snapshots and unknown
  features, and extends the disk (16–512 GiB, default 64) without shrinking.
  Build CPU and memory are outside the daemon budget.
- **Linux provisioning:** a pure-Go NoCloud ISO supplies the helper, pinned
  runner and request on a read-only disk; fixed commands provision after
  cloud-final and power off. A receipt disk must hold one bounded success line
  followed by zeros. A boot disk carries the exported kernel and initrd with a
  strict header (release, root IDs, built-in drivers, sizes, SHA-256).
- **Linux direct boot:** the host rechecks hashes, decompresses an EFI zboot
  or gzip kernel to a bounded arm64 Image and pins it in the manifest; NVRAM
  is discarded. With root drivers built in the initrd is dropped
  (`root=PARTUUID=… rootfstype=ext4 rootwait ro quiet cloud-init=disabled`);
  otherwise it is kept with `root=UUID=…`. A guest oneshot sets the clock from
  `bivouac.clock` before `time-set.target`.
- **Linux gate and publication:** an APFS-cloned gate boots without factory
  disks, proves the pinned command line, disabled cloud-init and a root
  filesystem of at least 90% of the disk, then is deleted; the candidate never
  boots again. Publication is an fsynced exclusive rename; replacement runs
  under the daemon's exclusive lock with `RENAME_SWAP`, and journaled old and
  new identities let recovery handle a crash on either side. New admission
  compares current recipe, agent and helper pins and requires boot pins.
- **Linux profile:** masks systemd units by group (`updates`, `snap`,
  `telemetry`, `indexing`, `firmware`, `maintenance`, `hardware`), which also
  stops D-Bus and timer activation; `apt-get`, Docker, networking and the agent
  are untouched.
- **macOS preparation:** APFS-clones a stopped imported baseline, boots it with
  the rootless network, applies the profile as fixed argv (`launchctl disable`,
  `defaults`, `pmset`, `mdutil`, `tmutil`) and waits until three `top` samples
  are at least 90% idle. A second boot proves the disables persisted and
  records services still running. Each boot ends with an in-guest shutdown, so
  clones skip the per-boot Shortcuts reindex. Groups (`siri`, `spotlight`,
  `widgets`, `media`, `personal`, `updates`, `telemetry`, `crash_dialogs`,
  `time_machine`, `xprotect_scan`, `sleep`) leave Xcode, simulators, codesign,
  keychains, networking and the agent alone. `launchctl disable` persists only
  with SIP off, as in supported baselines. On macOS 27,
  `softwareupdate --schedule off` has no effect, so update checking stays on;
  automatic downloads and installs are off. Only a prepared target may be replaced,
  never an imported baseline.

### Windows host foundation

- **Daemon lock:** a nonblocking `LockFileEx` byte-range lock, released by the
  kernel on exit. Stale lock files are never unlinked and PID files never
  decide ownership, so a crash before PID persistence cannot admit a second
  controller. CLI liveness probes take a shared lock as a hint only, and call
  `UnlockFileEx` before closing because release on close may be delayed.
- **State files:** readers open with `FILE_SHARE_DELETE` and replacement uses
  `os.Root.Rename` POSIX semantics. A reader without delete sharing can still
  block replacement: report it, clean the temporary file and keep the committed
  record; never delete the destination first.
- **Credentials:** Credential Manager generic items `bivouac/<item>`,
  persisted for the same user on this computer, through pure-Go `Cred*` calls
  with no subprocess or plaintext file. Blobs are limited to 2,560 bytes;
  larger keys fail rather than being split or written to disk. Install under
  the credential owner's account.

### Windows guests through HCS

Bivouac drives the Host Compute Service (`internal/hcs`) directly and reaches
guests only through its own guest agent over HvSocket: no SSH, App Sandbox
protocol, PowerShell readiness path or host-key pin. HCS synthetic video
supplies the desktop display alongside GPU-PV rendering. Old images are
unsupported; the manager, VM host service and image change together, and
rollback uses the previous three together.

#### Privilege split

HCS and Windows networking refuse ordinary tokens, so the work splits in two:

- The **manager** stays unprivileged. It holds GitHub credentials and budgets
  and handles everything a guest can influence: transport, runner status,
  cache traffic and diagnostics.
- A small elevated **VM host** creates and removes compute systems, per-job
  differencing disks, each guest's network and its guard. Its ownership journal
  lives in an administrator-only `%ProgramData%` directory. It never receives
  GitHub credentials, job data or guest output.
- Each HvSocket service descriptor admits SYSTEM, Administrators and the
  creating manager's account, so the manager connects to guests itself and
  guest traffic never passes through the elevated process. Every process of an
  admitted account can run commands as the guest administrator: account
  identity is the authentication boundary, as with the macOS agent's 0600
  socket.

The pipe `\\.\pipe\bivouac-vmhost` carries one bounded JSON request per
connection (info, create, status, destroy, list):

- The VM host impersonates the client at identification level on a dedicated
  thread and refuses accounts outside its administrator-protected
  configuration, and anonymous callers. The DACL grants those accounts read and
  write data only, never create-instance, so nobody else can serve the name.
- The client refuses a pipe whose owner is neither SYSTEM nor Administrators,
  so a squatter is not trusted; only an elevated or SYSTEM token (or
  SeRestorePrivilege) can assign that owner.
- Each guest belongs to its creating account; status, destroy and list see
  only that account's guests. A create names a configured image, not a path.
- Instance, CPU and memory are reserved against the VM host's limits before
  any HCS call, and Info reports shared totals so every manager budgets against
  one host. An unknown create outcome or unfinished cleanup keeps its
  reservation until a later Recover (bounded to 2 minutes) settles it.

Guests are created with `ShouldTerminateOnLastHandleClosed` and the VM host
holds the handles: a manager crash leaves guests for adoption, a VM host exit
ends its guests and their network guard, and its next start confirms each
journalled guest absent before removing its disk and network. Upgrading the VM
host therefore requires draining. A system opened by name is touched only once
its ID, owner, VM type and journalled runtime ID prove it ours; the VM host's
own creating handle stays trusted for cleanup, because after a failed start HCS
reports the same system as an unowned `Container` with no runtime ID.

The VM host runs as an optional service (installed explicitly by an
administrator, no reboot; the configured accounts get start and stop rights on
that service only) or as an elevated foreground `bivouac vmhost run`. The HCS
provider implements `Activator`: it checks image and limits like `doctor` and
starts the service if the pipe is absent. Off stops the service only after
Info reports zero guest reservations from every caller; otherwise it logs why
and leaves it running. A foreground VM host is never stopped. Bivouac never
enables Windows features, installs host drivers, changes boot configuration or
reboots.

#### Guest agent and adapter

`guest-agent --user <account>` serves protocol version 1 on
`guestagent.ServiceID` with a parent-only HvSocket listener and no IP
listener. At startup and per connection it requires the configured account's
SID, the active console session and an elevated token. Each command runs in a
hidden kill-on-close job without breakaway, so descendants die with it. Guest
logs hold fixed categories and numbers only (1 MiB plus one rotation).
Listener failures re-listen in process with backoff; repeated session refusals
over 10 s end the agent, and the logon task's retries are only a backstop.

- **Receive:** accepts only the helper, configuration and runner archive names
  in the protected guest directory, verifies size and SHA-256 (up to 1 GiB),
  refuses links, alternate streams and the `launched` marker, and publishes
  atomically.
- **Contract:** `guestagent.WindowsContract` numbers the agent CLI, receiver
  and adapter-mode semantics, separately from the shared framing `Version`.
  Change it when those semantics change. The factory manifest records it; the
  VM host reports each image's contract and `doctor` and activation require an
  exact match. Host adapter and provider come from one build, with no legacy
  compatibility.
- **`preflight`:** checks identity, console ownership, completed OOBE and
  Explorer in the console session on the Default desktop, five consecutive
  times 500 ms apart within ten minutes.
- **`prepare`:** under the receiver lock, refuses another recorded instance or
  an existing launch marker, installs the helper and config, sets static IPv4
  and public DNS on exactly one MAC with fixed netsh argv, and extracts the
  runner archive only into a fresh directory with size, entry and path checks.
- **`start`:** validates the runner task definition and single-use state,
  publishes `launch-mode`, creates and flushes `launched`, then runs
  `schtasks /Run /TN bivouac-guest-runner`. Uncertain dispatch keeps the marker
  and is never replayed. It waits at most 45 s for a recorded live listener
  identity; scheduler acceptance alone is not enough.
- **`stop`:** takes no receive lock, creates the `cancelled` record first,
  then signals the recorded listener after rechecking PID, creation time, path
  and console. The trampoline and helper check cancellation before and after
  creating the listener, so at least one side sees the other in either order.
- **Trampoline (`guest windows detached`):** validates the autologon account
  from the image's Winlogon configuration (never delivered config), its
  elevation, console session and `WinSta0\Default` desktop; claims
  `detached.claim` exclusively; and starts the helper's listener mode detached
  and hidden. The listener, worker and job steps belong to the runner task's
  tree, independent of the agent task and command jobs. An interactive logon
  by another account breaks autologon and runner start.
- **`clock`:** sets UTC directly from one bounded RFC3339 line. The guest RTC
  holds host local time and has no time-sync channel, so `WaitReady` sends host
  UTC and refuses a guest still more than 5 s off; GitHub rejects tokens from a
  skewed clock.
- **`cache-listen`:** binds `127.0.0.1:0` and reports its port; the host
  relays each connection (limit 64) to the TLS cache handler.

The runner launcher sets a process-scope `RemoteSigned` policy when no scope
allows local scripts, because the runner dot-sources hook and step scripts;
Group Policy still wins.

#### Provider (`hcs`)

- **Create** asks the VM host to create, start and GPU-assign the guest,
  labelled with controller and instance IDs that Status and List check. Stop
  and Delete both destroy it. Create refuses a spec that disagrees with the
  configured image or size.
- **Commands:** each owns one agent connection, so closing it kills the
  command. Transport failures get the manager's grace; a protocol refusal is
  terminal. Adoption repeats ownership and running proof and dials again.
- **Readiness** proves the agent with `version` (3 s dial attempts, 15 s per
  proof), delivers config, helper and optional runner archive, runs preflight
  and prepare, then sets the clock. Status is one agent command per poll.
- **JIT** bytes travel only on agent stdin; neither delivery nor start is
  replayed after an uncertain outcome.
- **Cache:** after readiness and before JIT, a dedicated Duplex command exports
  a guest-loopback listener without the guest NIC or relaxing isolation.
- **Timings:** each readiness call logs fixed numeric spans and a failure stage;
  field semantics are in operations.md.
- The runner starts once through the runner task, with a rebuilt PATH. Stop
  requests official runner shutdown, which reports a failed job; off lets work
  finish. Diagnostics use bounded base64 and checked ZIP extraction. No host
  directory is mounted.

#### Guest network

Each guest gets its own HCN ICS switch and an endpoint on a dedicated /28 from
10.251.0.0/16, with a MAC derived from its name. An owned stateless VFP layer
on its port denies the host's interface prefixes and all IPv6 and allows
public IPv4. It is separate from the service-owned firewall layer, whose
automatic host-loopback rules overrode explicit blocks. Native NAT alone does
not isolate the host or LAN.

- **Plan:** fresh native IDs, the subnet and a snapshot of the host's effective
  denial are journalled before any native mutation.
- **Create:** the switch and endpoint exist before the compute system, and the
  endpoint is its only NIC.
- **Protect:** the layer is installed and verified before start if the port
  exists, otherwise right after start; the runtime ID must match the endpoint's
  VM binding. So far the port appears only at start, so a guest runs for about
  a second before its layer is in place.
- **Invariant:** nothing untrusted reaches a guest before its layer is
  verified, by ordering rather than timing: the VM host reports a create only
  after verification, the provider sends nothing earlier, and until then only
  the pinned image runs from a fresh disk and firmware state. A guest that
  fell back to network boot never becomes ready. Pinning the boot entry
  (`BootThis` with `StopOnBootFailure`) made HCS refuse to start, so it is not
  used. Any change that lets untrusted input in earlier (reusing a guest or
  disk, an agent taking input before readiness) must close this window first.
- **Teardown:** endpoint and switch are deleted only after the compute system
  is absent and its port disconnected; a network that does not match its plan
  is retained.
- **Guard:** every 10 s the VM host reproves each guest's switch, endpoint,
  binding, port, VFP rules and host denial. A failing guest is quarantined
  (port blocked, or the guest destroyed) and reports stopped; admission stays
  closed until a full pass succeeds. The guard polls; it is not atomic.

#### Image factory

`bivouac image build --config FILE` (elevated, foreground) builds one
standalone VHDX from a pinned Windows install ISO. At runtime images are pinned
by file identity, protected ACL and deny-write handles, not hashed per job.
The VM host does not compare the host GPU driver with the image's: rebuild
after a host driver update. Time zone and execution policy come from the media.

- **Inputs:** the ISO, runner ZIP, render probe and factory executable need no
  protected ACL: the factory hashes exactly the bytes it copies into its
  protected workspace and refuses a mismatch, holding deny-write handles
  meanwhile. Only that copy is mounted, read-only without a drive letter. A
  bounded pure-Go UDF and WIM XML reader picks one x64 Client image by
  `edition_id` (default `Professional`) or `image_index`; localized DISM text is
  never parsed.
- **Disk:** a dynamic VHDX (default 127 GiB) with a 200 MiB ESP, 16 MiB MSR
  and NTFS Windows partition, no recovery partition, verified as exactly that
  table with the recorded GUIDs; a drive letter assigned to the ESP or Windows
  volume fails the build. DISM applies with `/CheckIntegrity`. The factory
  registers no WinRE; setup may.
- **Boot generation:** a validly signed UEFI CA 2023 `bootmgfw_EX.efi` in the
  applied image selects the 2023 boot manager; its absence selects PCA 2011;
  any other signer refuses. Signatures are verified with WinVerifyTrust without
  catalogs, revocation or network. The runtime host's Secure Boot template must
  trust UEFI CA 2023 to boot such an image.
- **BCD:** BCDBoot is not used: on the tested host it collided with the host's
  `BCD00000000` hive. BCDEdit `/createstore` and `/store` build a minimal store
  in the owned ESP (bootmgr plus one loader, settings set directly, no template
  inheritance, no resume or memdiag object). BCDEdit writes no device elements,
  because on a host-attached VHD they encode the host's VHD path; offreg writes
  plain GPT partition devices and marks the hive as a system store, which
  Windows specialize requires. A read-only offreg pass verifies the exact
  objects, elements and bytes; nested VHD devices refuse.
- **Staging:** before boot the child must be generalized to OOBE with no answer
  file, runner, agent, tasks or job state. The factory installs its own
  executable at `guestagent.WindowsPath` (SYSTEM, Administrators and
  TrustedInstaller full control, Users read/execute), copies verified GPU
  driver trees into the guest's HostDriverStore, and sets
  `PreventDeviceEncryption=1` offline. Directories it creates inherit the guest
  parent's DACL, never host ACLs.
- **Build:** one elevated process boots the child with GPU-PV, no NIC or
  shares, and the agent service only. Validation uses bounded agent commands
  with fixed PowerShell argv; JSON output is decoded strictly and failures
  report only numeric facts, never guest text. The build checks hardware
  D3D11, presentation and pixel readback, requires graceful shutdown, flattens
  the child and writes the manifest last. Admission and cancellation use
  memory and commit-headroom floors.
- **Setup:** specialize removes legacy agent, VDD and OpenSSH MSI components;
  FirstLogon removes the `OpenSSH.Server` capability through servicing (a
  requested reboot fails the build for review), keeps the inbox client, turns
  hibernation and fast startup off, and restarts only `vrd.inf` GPU-PV
  displays at error 43. D3D11 validation does not cover GL, Vulkan or vendor
  runtimes.
- **Tasks:** `bivouac-guest-agent` runs the agent at the configured user's
  logon (Interactive, Highest, normal priority, three restarts). The on-demand
  `bivouac-guest-runner` task runs the trampoline with no trigger, IgnoreNew
  and no restart policy. Its DACL is SYSTEM and Administrators only, registered
  with `TASK_DONT_ADD_PRINCIPAL_ACE`: Task Scheduler otherwise grants the
  principal read access, and a task's own user may run a task it can read even
  from a filtered token. The agent task keeps that default entry, which only
  lets the account start the fixed, already-running agent. Self-tests verify
  both definitions and the runner task's descriptor at preparation and
  publication; at runtime `start` validates the task XML only, since a clone
  runs an immutable image and only bivouac code runs before start.
- **Sanitation:** rotates the console password into the LSA autologon secret,
  removes setup residue, probes, agent logs and launch records, keeps both
  tasks, and requires the runner task to be Ready.
- **Publication** requires Secure Boot on, a TPM present, C: BitLocker
  conversion and protection status 0 when reported (missing or unavailable
  diagnostics do not block), exactly one primary display on Hyper-V synthetic video with no
  VDD nodes, and an autologon account whose SID matches the runner task
  principal and the agent token. TPM-bound BitLocker protectors are not
  supported. The manifest records media, asset and agent hashes, boot
  generation, the Windows contract and public task facts, never account
  identifiers or answer-file values.
- **Ownership:** ISO mounts, attachments and access paths have durable intents
  before creation, and helper, DISM and BCDEdit processes run in a named
  kill-on-close job (WMI and storage-service operations run outside it).
  Cleanup proves guest absence, removes only recorded access paths, confirms
  detach and keeps the workspace on any uncertainty, including uncertain
  detach after the guest is gone.
  `--retain-failed` keeps a failed workspace for offline inspection; it holds
  the build-time guest password, so it stays administrator-only.

### Windows Sandbox (`winsandbox`)

The Windows Sandbox tier serves hosts that cannot run an elevated process. The
manager drives Microsoft's `wsb` CLI as the ordinary user; an administrator
only enables the Windows Sandbox feature once. It cannot run a job yet: staging,
the mailbox and JIT handoff are unbuilt, so the daemon refuses the type. Hosts that can run the VM host
should use HCS instead, because this tier gives up several guarantees:

- **Network.** Guests get NAT through the Hyper-V Default Switch and reach the
  host, its LAN and anything else the host reaches. There is no network guard.
  Use the tier only for trusted repositories and workflows, never for fork
  pull requests.
- **Image.** The guest is the Sandbox package's own Windows build, not a pinned
  image, and the Store updates the client independently of bivouac.
- **Concurrency.** One sandbox per host. A sandbox the user starts holds the
  slot; bivouac never stops it and admits nothing until it is gone.
- **Session.** Sandboxes live in the user's logon session. They survive lock
  and disconnect and are assumed to end at sign-out.
- **Host memory.** Each sandbox session leaks host kernel pool until reboot, so
  admission (`Admitter`) gates on kernel paged plus nonpaged pool: it warns
  above `kernel_pool_warn_percent` of physical memory (default 25) and admits
  nothing above `kernel_pool_limit_percent` (default 50).

`[providers.<name>.winsandbox]` also sets `experimental`, `memory_gb` and
`gpu`; networking is always on.

Ownership. The provider records a fresh GUID in `winsandbox/<provider>/`
beside the state file before `wsb start --id` uses it.
`wsb` keeps no metadata, so an unrecorded sandbox is foreign. `wsb stop`
succeeds for unknown IDs, so Stop confirms absence through `wsb list`, and
Delete removes the record only after that. A `wsb start` that is interrupted,
or still running when the daemon dies, can leave a sandbox under a GUID whose
record is already gone; it is then foreign and holds the slot until someone
closes it. `wsb`
also ignores unknown configuration elements: bivouac generates the
configuration from typed, validated fields and disables clipboard, audio,
video and printer redirection. A host reboot discards every sandbox, and
recovery then removes the records.

Transport is a shared-folder mailbox. Each instance's staging directory holds a
read-only share (runner, tools, bootstrap) and one writable outbox.
`wsb exec -r System` starts guest programs and returns only their exit code. Its
command line reaches no shell, but bivouac still builds it from an argument
array with a restricted character set. Outbox content is guest-controlled and
validated like guest archives. With no stdin, the JIT config is a per-instance
file readable only by SYSTEM and the manager's account; the manager removes it
once the guest acknowledges it or startup fails. An HvSocket agent transport
would need the VM's HCS ID, which only elevated callers can read, so it does not
belong to this tier.

### Optional containers on macOS

`providers.<name>.vz.containers` opts a macOS runner into a disposable
Linux/arm64 engine VM (Docker or Podman) for the same job, a sibling of the
runner on the physical host, so M1 needs no nested virtualization. Only
bivouac's own VM runtime is supported: Lima, Docker Desktop, Podman machine
and QEMU defaults mount host directories or forward API sockets to the host,
and lack bivouac's ownership and guest-agent lifecycle.

The manager records both names, the engine and the total pair reservation
before cloning. The companion is `<runner-name>-engine`, with the same
controller and instance IDs plus a parent link in its marker, and no GitHub
registration. The Linux baseline must provide `bivouac guest-agent` and a
rootful Docker or Podman API socket; the macOS baseline must provide the
client. Bivouac installs nothing in either; the Linux helper is cross-built
with the host binary and sent over stdin.

Both guests get their own rootless network stack, no host shares or extra
disks, no audio, clipboard or input, and DHCP virtual DNS. Launch failure never
falls back to NAT; host caching is disabled for pairs. Engine members stay at
MTU 1500 until their DHCP MTU adoption is validated.

The container relay carries only bounded opaque API streams over VSOCK. Its
supervisor verifies the record and both markers before connecting, before each
new engine stream, and before stopping anything, polling VM presence and
rootless proof once per second. Transport loss, engine loss or failed proof
retires the pair; it never reconnects to another daemon. Address changes alone
do not end jobs; socket admission handles them.

Controller crashes leave the pair for adoption. Status reports existence until
both VMs are absent. Stop and delete require the prefix, recorded pair and
matching IDs and links in every marker; partial deletion keeps capacity and
retries. A pair without its record is unmanaged and never swept as an orphan.
Changing topology or engine with retained records is refused.

Remote-engine semantics apply: build contexts and `docker cp` go through the
API, bind paths are inside the Linux guest, and published ports stay there. No
macOS workspace mounts, port forwarding, x86 emulation or GitHub container-job
semantics are promised.

### Linux GPU provider on Windows (experimental)

The `crosvm` provider launches a Linux/amd64 WHPX guest with gfxstream behind
the shared manager, state, budget and GitHub interfaces. Procedures are in
`docs/crosvm.md`.

- **Ownership:** it freezes the raw baseline path, explicit CPU/memory, a
  random loopback SSH port and the host network snapshot before creating a QCOW
  overlay. Two independent markers and native backing metadata authorize
  lifecycle operations.
- **Process lifetime:** a detached Go supervisor holds every VM and device
  process in a named kill-on-close job, assigned atomically at creation
  (`PROC_THREAD_ATTRIBUTE_JOB_LIST`) after its journal entry. Controller loss
  permits adoption; supervisor loss retires the guest. Recovery confirms the
  recorded supervisor is gone (the same PID with another creation time proves
  exit), terminates only its journalled job, and verifies child absence before
  deleting the disk. Uncertain launches, contradictory identities (same PID and
  creation time, another image),
  unmarked directories or unknown files keep the record and reservation and are
  listed as unmanaged.
- **Disk admission** reserves full raw-sized overlay growth, metadata, capped
  native logs and host headroom. The raw baseline is not hashed per job (that
  read 100 GiB twice per job); runtime, kernel and initrd digests are checked
  by `doctor`.
- **Block path:** Crosvm serves the overlay from one thread under one file
  lock, so a throttled cached write or a large host flush stalled every guest
  read for seconds. The overlay is opened write-through (runtime patch,
  `FILE_FLAG_WRITE_THROUGH`), the guest gets one eight-entry virtio-blk queue,
  and guest preparation sets `mq-deadline` with 128 KiB requests, failing if
  either does not read back. Each measure alone was worse or insufficient,
  more pool threads do not help, and `direct=true` cannot open an unaligned
  QCOW.
- **Network:** the pinned Slirp build filters Ethernet before creating host
  sockets: private/reserved IPv4, connected host prefixes and IPv6 are denied;
  only observed loopback-originated SSH reply tuples get a bounded gateway
  exception. The snapshot is the canonical set of effective IPv4 deny prefixes
  (prefixes inside broader denials are dropped, so private VM NIC churn does
  not change it); each supervisor rechecks it every second and retires the
  guest on change. This is not atomic. Guests use fixed public DNS, with
  NetworkManager ignoring DHCP DNS. No arbitrary flags, shares, port publishing
  or cache exception exist.
- **Guest runtime:** the immutable baseline supplies an unconfigured official
  runner and generic Docker/virtio/CDI. JIT input arrives once over
  authenticated SSH stdin and is never staged on the host. Readiness
  fingerprints `/usr/local/libexec/bivouac-guest` without executing it: only a
  root-owned, link-free exact SHA-256 match is reused, otherwise the helper is
  uploaded. Public DNS is checked before repair and each repair re-read.
- **Image factory:** requires a fresh bootstrap bound to the exact guest,
  controller, boot and helper hash; refuses enrollment, job work, worker logs,
  links and unknown runner diagnostics; removes SSH host keys and the random
  seed, and empties machine-id. Capture requires a clean natural shutdown,
  current ownership and supervisor/VM absence; the manifest is published last
  after geometry checks and flush. Host private keys and GitHub credentials
  never enter the image. Only fresh cold clones establish distinct identities.
- Windowed jobs run their own compositor in the guest; hardware rendering with
  wl_shm presentation implies no direct scanout or desktop session.

### Shared Linux guest runtime

`internal/linuxguest` owns Linux runner preparation, JIT, listener status,
cancellation, diagnostics, cache setup, helper fingerprinting and image
sanitation; providers own transport and VM lifetime. A required execution
profile travels in preparation stdin, is saved with the per-boot identity and
recorded in prepared-image provenance; every later command and any reused
helper must match it, failing closed otherwise.

- `crosvm-public-dns-ssh`: fixed public resolvers on `eth0`, GPU/CDI checks,
  SSH host-key regeneration; old helpers fall back to upload.
- `vz-dhcp`: DNS from the virtual DHCP lease, no resolver edits or SSH units,
  used over the guest agent. Bounds: JIT 128 KiB, status 4 KiB, diagnostics
  32 MiB compressed. Linux runners are headless and need `/opt/actions-runner`.

## Optional download caching

The daemon runs a bounded opaque-object store and an authenticated TLS cache
service. Guests reach it through a provider transport, and every cache path
falls back to direct upstream access through the guest's normal isolation.
`cache.enabled` and `cache.release_proxy` default on wherever a transport
exists (not Windows Sandbox or container pairs). The store and service are pure
Go on portable APIs.

### Store

- Bytes live under the platform cache directory, apart from ownership state.
  Each completed object has a SHA-256 descriptor, checked before serving (except
  by readers of the fill that just hashed it). Archives are never extracted on
  the host, and no host directory is shared with a guest.
- A fill reserves exactly the length its upstream HEAD declared; unknown or
  oversized lengths are not stored. Committed plus reserved bytes never exceed
  the limit, active readers keep their reservation, and metadata is bounded to
  4096 objects. Interrupted or corrupt objects are discarded.
- Eviction ranks idle objects by reuse (greedy-dual size-frequency with aging):
  each fill, save or read adds `1 + 16 MiB/size` to the object's priority above
  a persisted floor, and each capacity eviction raises the floor. Objects used
  in the last hour go last, capped at the newest half of the budget, so a save
  is likely still present when later jobs of its run restore it.
- Descriptors are replaced by rename; on Windows a crash can lose a descriptor
  and its object.
- Fills belong to the service: a plain GET that starts one streams bytes as
  they arrive (the last byte waits for the declared length); ranged and
  concurrent readers wait for the verified object. A guest that disconnects
  leaves the fill running. An attempt ends after a minute without upstream
  progress and resumes from its offset (If-Match range) up to three times.
  Shutdown cancels and joins fills, readers, relays and commits.

### Grants and transports

Each guest gets a capability (grant) recording its endpoint and its release
authority at issuance, bounded by `cache.release_proxy`; enabling a feature
later never upgrades an issued grant. Without the manifest's sudo contract a
guest gets an archive-only grant and the host rejects its proxy requests.

- **vz (macOS and Linux guests):** the guest-loopback listener and fixed
  virtual endpoint described under macOS; bootstrap goes over the guest agent.
- **HCS:** an agent Duplex command exports a guest-loopback listener; the host
  relays each connection in process to the TLS handler.
- **Crosvm:** SSH channels on guest loopback with the pinned host key. The SSH
  library (`golang.org/x/crypto`) lacks channel deadlines, so a bounded local
  pipe supplies them for CONNECT hijacking.

The host terminates TLS and serves only the cache handler; it never relays
arbitrary guest connections to host sockets. Host cache configuration must use
literal IPv4 loopback. Each provider repeats its admission proof before cache
setup and JIT. Setup failure revokes the grant and requires confirmed removal
of the guest adapter before the job falls back to direct downloads; failed
removal refuses launch. Confirmed guest deletion revokes the grant and closes
its transport; manager or service loss closes transports and leaves guests on
upstream fallback. Grants are never persisted or reattached after a restart.

TLS keys, capabilities and signed URLs exist only in host memory; private
bootstrap files exist only in the disposable guest and are excluded from
diagnostics. TLS identities rotate on daemon restart.

### Actions archives

A Node preload, shared by every guest adapter, observes successful Actions v2
download lookups and rewrites them to a lease on the host. GitHub keeps
authentication, key matching, versions and metadata; bivouac stores archives,
not a key database.

- Every read, including a local hit, validates its fresh signed URL with an
  upstream HEAD (bounded at 5 s), so expired or denied capabilities never get
  cached bytes. Object identity excludes URL query credentials.
- The bootstrap's `claim_timeout_ms` (10 s) bounds the guest's whole lease or
  upload claim. The preload keeps each original signed URL only in Node memory
  (at most 4096; when full, new lookups stay public). A failed local request,
  body or lease sends that download's retries upstream, preserving ranges and
  dropping cache authentication and private trust.
- Once per fallback the guest posts a fixed `{kind, reason}` report to
  `/fallback`, counted as `guest_fallbacks`, separately from host `bypasses`.
  Reports are best effort: 2 s bound, at most 64 per grant.

### Release proxy

A loopback bridge in the guest accepts standard HTTP proxy clients and carries
the capability over TLS to the host, only in CONNECT headers or plain-HTTP
forward requests, never inside a tunnel or on direct fallback. Bootstrap
installs a temporary root in the clone's system trust and trust bundles for
curl, Git and Node; host and baseline trust stores are untouched. The root is
name-constrained (non-critically) to the intercepted hosts and the service
address, and its key never leaves host memory. Tools with their own trust
stores, and containers with their own environments, need explicit integration.

- CONNECT to `github.com`, `release-assets.githubusercontent.com` and
  `objects.githubusercontent.com` terminates TLS with fixed-host leaves; other
  HTTPS hosts get opaque tunnels (at most 32 per guest, closed on revocation,
  expiry or shutdown). Headers and bodies are never persisted.
- Host-side dials refuse a destination unless every resolved answer is public
  and every IPv4 answer passes host policy (outside the host's own interface
  prefixes, and routed prefixes on macOS); IPv6 answers are skipped and an
  admitted IPv4 answer is required. They use normal certificate validation
  and recheck the connected peer before each request, pooled connections
  included; long streams and tunnels recheck the policy on every I/O. Routing
  changes still have a non-atomic window.
- Cache candidates are release-asset GETs without `Authorization`, cookies,
  ranges, conditions or caller cache directives. Signed `release-assets` and
  `objects` URLs qualify even for private repositories, so those bytes reach
  host disk, but every read needs its own fresh signed URL to pass the upstream
  HEAD. The HEAD's strong ETag and length identify the bytes; private,
  no-store, varying, encoded, cookie-setting or unidentifiable responses pass
  through. Fills use If-Match and verify identity and length before commit.
- The guest bridge goes direct when the host is unavailable before CONNECT
  and retries failed idempotent downloads directly; it never replays
  ambiguous uploads. A fill that fails before its first byte sends the guest
  upstream; later, the response ends early like a failed direct download.
- Windows guests get temporary machine root trust in the clone; leaf
  certificates name a `/ca.crl` endpoint on the same transport so Schannel
  keeps its default revocation checks. Linux guests use the system bundle.

### Container images

`cache.container_images` (requires `release_proxy`) caches registry blobs for
Linux guests (vz and Crosvm). The adapter gives Docker the guest bridge as
its HTTPS proxy in a systemd drop-in and restarts it before the runner starts,
then requires `docker info` to show that both registries go through the
bridge; otherwise it removes the drop-in and restarts Docker so pulls go
direct, and if Docker stays down the runner does not start.

- Only these grants decrypt `ghcr.io` and `registry-1.docker.io`, and only
  plain `/v2/<name>/blobs/sha256:<hex>` GETs are candidates. Each, hit or
  miss, first sends the registry a HEAD with the guest's own credentials and
  needs a direct 200 with a length and matching `Docker-Content-Digest`, so a
  guest gets stored bytes only for repositories it can pull.
- Blobs are keyed by digest alone, shared across repositories and registries,
  and committed only when their SHA-256 matches. A fill follows redirects only
  to that registry's own storage origins, dropping the credential across hosts
  and sending no Referer; any other host sends the pull
  upstream. Manifests, tags and tokens pass upstream uncached.

### Upload storage

`cache.store_uploads` (default on when every provider is vz) keeps a copy of
each Actions save so the next restore can be local. The preload replaces the
creation response's signed upload URL with a host relay URL; the host sends
each Put Blob, Put Block and Put Block List to Azure itself and stages the
bytes it sent. When Azure accepts the commit, the staged blocks in committed
order become the object. A block list Azure accepts before the host has all of
it, or a failed local commit, stores nothing while the save still succeeds.

- A guest can still write its entry's blocks directly, so the copy can differ
  from Azure's blob, but only for an entry that guest can write, whose readers
  already accept its bytes. A read-only guest cannot place an entry locally.
- Relay requests need the guest's own token; the relay ID is not a capability.
- Staging counts against capacity; an upload that does not fit is relayed
  without a copy. Any relay failure returns a 503 marker or connection error,
  and the preload sends that upload's retries straight to Azure.
- The relay depends on undocumented details: the `CreateCacheEntry` field
  names, the SDK's three upload operations and its retries on 503. A change
  shows as fewer `relayed` saves or more `fallbacks`, not failed saves.

### Counters

The service keeps constant-space numeric counters per grant and per session
for archives, the release proxy, container blobs and uploads; a fixed
`/metrics` read returns the caller's own. Completed-job hooks print one cache
summary line, and the controller logs session and store totals about once a
minute. Events carry fixed reasons, statuses, byte counts and a per-session
HMAC object label, never URLs, keys, hashes or raw errors. Bytes are delivered
response bytes, not unique stored bytes or upstream traffic. Log vocabulary is
in operations.md, "Investigating unexpected misses".

Deferred: npm, Cargo and rustup cache policies and shared writable package
directories.

## Security model

- No provider is ready for untrusted workloads such as fork pull requests
  ([#67](https://github.com/GomerPiles/bivouac/issues/67)).
- No secrets in config, state, logs, or diagnostics. The App private key
  lives in the credential store under the item the config names.
- JIT configs are generated per guest, delivered over stdin, consumed once,
  never on a command line or in a file that outlives startup.
- Every log and diagnostics sink passes through `redact`: GitHub tokens,
  JWTs, PEM blocks, authorization headers, signed URL parameters, and long
  base64 runs. Streams hold at most 64 KiB without a newline, then flush at
  whitespace, quote, `<`, `>` or `&`; an unbroken longer run is masked whole.
  The macOS launch log is the exception: the VM helper, which must outlive the
  daemon, writes fixed host-side status and numeric counters there through an
  inherited descriptor, unredacted and capped at 1 MiB. The guest console is
  never attached.
- Host credentials never enter a guest. Guests see no host files, except
  read-only bootstrap shares that ordinary macOS runners may opt into;
  container pairs prohibit them.
- With `cache.container_images`, Linux guests' registry credentials reach host
  memory on decrypted registry requests, used only for that request's HEAD and
  fill, never stored or logged.
- With `cache.store_uploads`, a guest's signed upload URLs reach host memory;
  the host stores only what it sent and Azure committed, and needs the guest's
  token on every relay request.
- Cleanup deletes only prefixed guests carrying our marker; baselines,
  Tartelet's clones, and unrelated VMs are never touched.
- The GitHub App needs only organization "Self-hosted runners: Read and
  write" (scale sets, JIT configs, runner removal).

## Decisions

- Factory Linux baselines boot the kernel directly (`VZLinuxBootLoader`)
  instead of EFI and GRUB, initrd-free when the root drivers are built in,
  with `cloud-init=disabled`: it reaches the agent about 40% sooner. Kernel
  decompression uses `klauspost/compress` (pure Go zstd).
- Bivouac runs macOS guests itself (purego bindings to
  Virtualization.framework, no cgo) instead of through the Tart CLI, so users
  install no VM tool. The provider is named `vz`; "Tart-format" names only an
  import format. Bivouac's manifest, not Tart's `config.json`, describes each
  VM, so other tools' images need only a manifest. Tart's guest agent exits on
  non-Tart hosts, so baselines carry `bivouac guest-agent` as an Aqua
  LaunchAgent.
- Control through files and a signal rather than a socket, until the
  localhost API milestone.
- `security` CLI for Keychain instead of cgo bindings: one static binary.
  Reads parse `find-generic-password -g`, whose `0x` marker separates
  hex-rendered values from literals; `-w` prints unmarked hex for values
  with nonprintable bytes, which makes a hex-looking secret ambiguous.
- `actions/scaleset`'s listener package is not used because the manager
  needs to acquire jobs itself.
- Actions saves are kept by relaying them (`store_uploads`). Reading each
  archive back after the save doubled the transfer and gave up on slow links;
  a copy sent by the guest could differ from what it uploaded. GitHub remains
  the authority for every entry; local copies only avoid a download.
- Container images go through the release proxy rather than registry mirrors:
  Docker's `registry-mirrors` covers only Docker Hub, and the slow pulls
  observed were from ghcr.io. Blobs are content-addressed, so they are cached by
  digest without a key database and checked against it before commit.
- The cache stays at its configured budget and eviction ranks by reuse:
  production logs showed a full store held mostly saves never restored.
- Deferred: localhost management HTTP API and UI, Linux host provider,
  reducing GitHub-side Actions cache storage.
