# Design

Bivouac runs each GitHub Actions job in a disposable guest on a personal
machine and discards the guest afterwards.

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
internal/runner      verified Actions runner releases, retirement and local version selection
internal/pins        embedded SHA-256 catalog of pinned upstream OS images, bootstrap runners and tools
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
internal/driverimage Windows GPU driver discovery and immutable derived-image cache
internal/hvsock      cancellable, deadline-aware Hyper-V socket dialer
internal/vmhost      privileged VM host core: HCS guests, differencing disks, ownership journal
internal/winrunner   Windows guest runner adapter (`guest windows`), fixed Go modes
internal/perf        bounded numeric host/guest performance sampling
internal/presence    opt-in interactive host-use detection (macOS CoreGraphics/IOKit; Windows Win32/WTS/Shell)
internal/cache       bounded objects, authenticated download service, guest client
internal/redact      credential redaction applied at every sink
internal/install     optional launchd LaunchAgent (macOS) / limited per-user login task (Windows)
internal/selfupdate  signed bivouac release verification, contract checks, binary replacement and rollback
```

The daemon (`bivouac run`) and CLI share a durable `mode` file, a lock and
`daemon.pid` for wakeups, and a `status.json` snapshot. A PID alone never
authorizes a signal. See `internal/control`.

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

- **Optional host-presence auto-pause (`[presence]`).** Disabled by default.
  When enabled and the durable operator mode is `on`, the manager runs at most
  one asynchronous host-use probe at a time (macOS: CoreGraphics console
  ownership, session lock, and HID idle + IOKit display-sleep assertions via
  purego; Windows: `WTSGetActiveConsoleSessionId`, `GetLastInputInfo`,
  `WTSQuerySessionInformationW`, and `SHQueryUserNotificationState`). Positive
  interactive use (or another user owning the console) applies `on_active`
  (`drain` or `stop`); initialization, `lock_grace`, and sustained probe
  failures hold new admissions (`pending` → `drain`) without cancelling adopted
  jobs. Admission resumes when locked (after `lock_grace`, if `resume_on_lock`)
  or idle for `idle_after` with a known non-busy state. Explicit manual
  `drain`, `stop`, and `off` never block on sampling and always take
  precedence. See `internal/presence`.

The daemon and `vz cleanup` take the same exclusive state-directory lock.

Login startup requires an explicit choice in setup or `install`. Installation
preserves the mode. Both macOS/Unix and Windows serialize `start`, `shutdown`
and `restart` through CLI lifecycle locks, manager acknowledgement and daemon
lock release. Forced shutdown (`shutdown --force`) signals cancellation during
off, including an existing drain. Restart checks that a replacement can launch
before shutdown and refuses retained guest records.

- **macOS LaunchAgent.** The daemon exits at once when off, and `start` or `on`
  kickstarts it (or spawns a detached `setsid` background daemon when no
  LaunchAgent is installed). VM helpers survive a controller crash. Default
  homes use `com.gomerpiles.bivouac`; `BIVOUAC_HOME` installs derive an
  isolated label from the home path and pass `BIVOUAC_HOME` in the plist
  environment without touching the default login item. See
  `internal/install/launchd_darwin.go` and `internal/control/lock_unix.go`.
- **Windows task:** the installing user's interactive `LeastPrivilege` token,
  a user logon trigger, no time limit, three one-minute retries. Names derive
  from the user SID and state directory. A durable ownership record and the
  native definition must agree before update, start or removal. The action
  carries `BIVOUAC_HOME` explicitly and refuses an elevated manager; the VM host
  service is installed separately by an administrator.
- **Windows background launch.** A manager inherits its launcher's Windows job, so
  a development app closing that job would kill the manager while native
  guests survive. Without a verified task, `start` and `Control.ps1`
  refuse to start a manager from a contained or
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

Poll results drive convergence. Capacity changes and return to On can retry
unserved assignments during a poll. Only a fresh poll result can recount
demand. A failed launch delays retries that lack a fresh demand signal.
See `internal/manager/poller.go`.

### Routing

Jobs queued against nonzero reported capacity can arrive as `JobAssigned`
without an acquire step, including jobs queued while off.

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

## Actions runner versions

Each GitHub.com provider keeps its own current, previous and pending archives
outside the job cache. The manager checks official stable release metadata,
size and SHA-256 on the host. Only retirement queries use App credentials.
An unavailable schedule preserves known registration and execution cutoffs.
Either cutoff stops new admissions for the affected version. Automatic
discovery can advance to the latest stable release during a schedule outage.
Explicit pins require a successful live schedule check. Offline rollback
requires a cached successful check, including an explicit pair of null dates.

A validation guest reserves normal capacity and follows the usual ownership,
readiness and cleanup rules. Container-pair providers validate the macOS
runner alone without launching an engine companion. It never registers, counts
toward GitHub demand or gets adopted. Readiness verifies the installed listener
version before promotion. Each new guest keeps its selection through startup.
Providers extract to private guest storage via the Sandbox input mapping, HCS
agent, SSH or VZ agent. No writable host runner directory is shared.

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
shutdown does not cancel a teardown in progress. The runner’s exit ends the
instance. JIT runners run exactly one job.
Stop gives the official runner up to 30 s to report cancellation before
proceeding with deletion. See `internal/manager`.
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

After a typed status transport failure, the watcher retries within the
readiness or job budget and at most 60 s from the first failed probe (15 min,
with 60 s probes, while GitHub reports an unfinished job on the runner). Each
retry repeats current provider proof. Native guards and Stop remain effective.
Guest absence or exit, ownership or isolation failure, invalid status, SSH
authentication or configuration failure, and unknown errors retire the guest.
A successful probe restores watching. Adoption still requires positive
live-runner proof. The grace never permits replay of JIT or another mutation.
See `internal/manager/runner_probe.go` and `internal/command/command.go`.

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

The controller logs `host performance` summaries. Guest hooks print resource
and cache summaries in job setup and completion, and bounded
`performance.json` reports accompany diagnostics. Crosvm also reports
supervisor peaks from `host-performance.json`. See `internal/perf` and the
provider diagnostics adapters.

Whole-host and whole-guest samples can miss short spikes and cannot attribute
usage to steps or prove OOM. Windows can exhaust commit with RAM free. Linux
overcommit accounting is outside this report.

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

Only active providers admit guests. Polling and other providers continue
during activation. Drain and Stop leave runtimes up. Each transition into On
and a failed inventory require fresh activation proof. Status reports
`starting host runtimes` and retains the last error until activation succeeds.

Off stops pollers, joins lifecycles and workers, and releases every Activator,
including ones it did not start. Status reports `releasing host runtimes`
until release finishes, so `off --wait` includes release. Release errors are
logged and do not prevent exit. Context cancellation joins workers without
deactivation, preserving guests for adoption. See `internal/manager/runtime.go`.

The optional `provider.Admitter` interface reports host limits the budgets
cannot see. The manager asks it on every capacity check; a blocked verdict
makes capacity zero and appears in status like an activation error. Each
change of verdict, including a warning, is logged once.

### macOS (`vz` provider)

#### Rootless network

Managed guests use a private `VZFileHandleNetworkDeviceAttachment` to a
rootless gVisor stack in a dedicated Seatbelt child. This creates no host
interface and needs no vmnet or privileged host service. Link or child failure
ends the VM. The separate trusted lab NAT control receives no credentials.

- **Sandbox and delegation.** The child activates deny-by-default Seatbelt
  before reading frames. It may open outbound IPv4 TCP/UDP sockets and read
  routes. Local destinations, files, exec, listeners and Mach services
  (including Keychain) are denied. Missing or failed Seatbelt proof closes
  launch and adoption. Repeat sandbox and guest gates after macOS upgrades
  because the APIs are deprecated. The child remains trusted admission code.
  It receives only attachment, lifetime and numeric-report FDs, a fixed cache
  descriptor broker and a separate DNS capability. The owner starts it before
  boot and owns its lifetime. A controller crash leaves both for adoption.
  See `internal/vm/network_darwin.go`, `internal/rootnet` and `internal/cachelink`.
- **Link.** Each guest has its own fixed MAC and IPv4 lease. `192.0.2.1` and
  `192.0.2.2` are virtual gateway and lease identities. IPv6, VLANs,
  unknown L2, IPv4 fragments and outbound ICMP are dropped.
- **Admission.** Special and private IPv4, host interface prefixes, gateways
  and non-default routed prefixes are denied. Unknown policy denies. Flow
  revalidation is non-atomic. Split-default VPNs may deny public access.
  Public NAT, reverse proxies and tunnels can expose otherwise local services.
  `internal/netpolicy` owns the reserved list shared with the native Rust copy.
  See `internal/macnetwork` and `internal/rootnet`.
- **DNS.** Only the parent selects resolvers. It uses primary
  `/etc/resolv.conf` nameservers or explicit `dns_servers`. Scoped resolvers,
  `/etc/resolver/*` and public fallback are unsupported. The child filters
  answers through current IPv4 policy. Guests may see internal DNS metadata,
  so operators can select public resolvers. Socket admission is the isolation
  boundary. Baselines use DHCP and its DNS. The cache uses system resolution
  unless overridden, and vz providers must agree on DNS overrides.
  See `internal/dnsproxy` and `internal/rootnet/dns.go`.
- **Limits.** `max_flows` (4096) covers TCP/UDP and cache payload streams,
  with separate DNS and CRL capacity. TCP and UDP idle defaults are 24 h
  and 60 s. `memory_mb` (1024) sizes TCP payload buffers and can be exceeded
  by their minimum size. It is not an RSS limit. MTU is 1500–65535 (default
  16384). Values above 1500 require macOS 13. See `internal/config/network.go`,
  `internal/rootnet` and `internal/vm/network_socket_darwin.go`.
- **Cache endpoint.** The broker accepts a closed service enum and returns
  connected streams, without a destination, path or command. TCP
  `192.0.2.1:7443` selects the per-VM TLS handler and accepts only that guest’s
  grants, bounded by `cache.max_connections` (256). Port 7444 serves only
  `/ca.crl` with separate capacity. Vsock announces the guest port and
  ties it to the transport lifetime.
- **Proof.** Before credentials, JIT, status or adoption, state, provider
  metadata and the live helper must prove `--rootless-network` and the policy
  ID for every pair member. Legacy NAT and unsandboxed helpers are refused.
  Ownership-proven cleanup still works. Read-only bootstrap shares are opt-in
  for ordinary runners and forbidden for pairs.

#### VM store and lifecycle

`internal/vm` owns the VM store, disk and boot inputs, and versioned
`vm.json`. The manifest defines the machine, guest OS and agent protocol,
runner directory and passwordless-sudo contract. The operator vouches for the
contract on Tart-format import. Clones are siblings on APFS for copy-on-write.
The helper holds the manifest lock for the VM’s lifetime, and the placed
manifest is never rewritten.

- **Admission.** Startup requires sufficient socket path space, the signed
  virtualization entitlement, rootless policy and any requested nested
  virtualization support. Bad baselines or helpers block new admission only.
  Create, container preflight and `doctor` check the manifest, guest OS and
  agent version. Runner baselines also need a runner directory and preinstalled
  runner. `vz.guest_os` defaults to `darwin`. Linux requires explicit CPU and
  memory and a static ARM64 ELF `vz.helper`, forbids Darwin display, share,
  slot and engine options, and defaults to `ubuntu-24.04-arm64-vz-runner`.
  A stale prepared helper or image needs a rebuild. `doctor` reports the
  runner version and the build command for a stale factory baseline.
- **Ownership.** Clone from a stopped baseline. The guest name has a
  provider prefix and `bivouac.json` names its provider, controller and
  instance. Reconciliation checks the retained clone’s OS, independent of
  its baseline. Linux clones release their Apple slot reservation only
  after manifest proof.
- **Run.** The signed `bivouac vm run` helper survives controller exit.
  Darwin runners get keyboard and pointer input. Guests have no attached
  console, audio or clipboard. Direct boot uses pinned kernel and optional
  initrd files and receives host time on the command line. See
  `internal/vm/helper_darwin.go` and `internal/vm/boot.go`.
- **Agent and runner.** A 0600 host socket bridges to the host-only guest
  vsock agent. Each connection owns a command, and closing it kills that
  command. The agent’s service can restart without killing the listener.
  Normal command callers discard stderr, bound stdout and exclude guest
  output from errors. Readiness proves current isolation before setup. Darwin
  requires Aqua for the listener. Linux proves Linux/arm64, an unprivileged
  agent, a clock within 5 s and the root-owned helper’s hash before executing
  it. Linux runtime commands use the `vz-dhcp` profile and repeat ownership
  and isolation proof. See `internal/guestagent` and `internal/provider/vz`.
- **Stop and delete.** Signal only the argv-proven lock holder for that
  directory. Deletion requires a stopped, prefixed, ownership-proven clone
  distinct from the baseline.
- **Machine options.** `[providers.*.vz.machine]` and
  `[providers.*.vz.containers.machine]` are typed. `disk_sync` defaults to
  `none` for disposable clones and uses `full` for builds.
  `nested_virtualization` is Linux-only and needs M3 or newer and macOS 15.
- **Diagnostics.** Runner logs and `_diag` stream through the agent as a
  bounded tar and are redacted before disk. `startup stage` logs fixed
  names, duration and success. See `internal/provider/vz/diagnostics.go`.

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

- **Ownership and publication.** Factory journals precede creation and boot.
  Recovery stops only recorded argv-proven helpers and removes only expected
  or recorded files. Unknown state is retained. Daemon-stopped `--replace`
  holds the daemon lock; `bivouac image refresh` (and `--live`) builds and
  gates while the daemon serves jobs, then swaps atomically under the store's
  shared/exclusive baseline lock (`vm.Store.LockBaseline`) and retains the
  previous generation at `.previous-<target>` for instant `image rollback`.
  Both accept only factory targets of the same kind; imported baselines are
  never replaced. Optional `[providers.<name>.image]` fields `max_age`,
  `auto_refresh` (Linux `vz` only, idle-only) and `refresh_interval` control
  age warnings and scheduled background refreshes.
  See `internal/vzbuild/factory_darwin.go` and `internal/manager/image_refresh.go`.
- **Linux.** HTTPS inputs and overrides share exact size and SHA-256 pins.
  The factory builds sparse raw disks from supported qcow2 inputs (16–512
  GiB, default 64) outside the daemon budget. Provisioning uses factory-only
  media and emits a bounded receipt and pinned direct-boot artifacts. A
  disposable clone proves cold boot without factory disks before publication.
  The runner user has passwordless sudo, as on hosted runners, so the manifest
  records the sudo contract and grants carry release-proxy authority.
  Admission checks recipe, agent, helper and boot pins and the sudo contract.
  See `internal/vzbuild` and `internal/provider/vz/linux.go`.
- **Profiles.** Linux masks background units, preserving package management,
  Docker, networking and the agent. macOS prepares an APFS clone with the
  rootless network, checks service state on a second boot, and shuts each
  boot down from within the guest. Overrides can leave SIP-protected
  services running. The profile preserves Xcode, simulators, codesign,
  keychains, networking and the agent. See `internal/guesttune` and
  `internal/vzbuild/prepare_darwin.go`.

- **Setup and pool sharing.** `bivouac setup` supports guided and unattended
  onboarding on Apple Silicon macOS and Windows x64 (`internal/setup`,
  `cmd/bivouac/setup_common.go`). One `pool.toml` can carry shared GitHub App
  routing and optional per-OS label sets (`windows_labels`, `linux_labels`,
  `macos_labels`, `linux_arm64_labels`) without credentials. Setup verifies
  offline guest readiness and runner delivery before saving with CI off,
  seeds `runner.Store` from tested archives, and writes `state/setup.sha256`
  for safe resume. Packaged macOS (`tools/macos/package`) and Windows
  (`tools/windows/package`) bundles pin companion binaries by SHA-256.

### Windows host foundation

The kernel lock, rather than the PID file, owns daemon exclusivity. State
replacement preserves the committed record on failure. See
`internal/control/lock_windows.go` and `internal/state/replace_windows.go`.

Windows setup selects Windows, Linux or both for one job slot.
The Windows release CLI pins the bundled VM host, Linux helper and Linux
runtime tree. Setup verifies the runtime before importing it into a private
directory named by digest. The signed Windows asset identifies that digest.
Setup marks bundled tools as managed. The CLI selects immutable copies by
its embedded pins, so rollback restores the previous selection without
rewriting the setup receipt. Factory checks keep the image's original
helper. An external Crosvm requires coordinated replacement when its
command interface changes in either direction. Managed runtime switches
hold the empty instance roots locked after drain. A forced repair may
replace damaged managed copies from the verified release. A backup of an
unusable installation supports interrupted file recovery only.
See `internal/winruntime`, `internal/setup` and `internal/selfupdate`.

Install under the credential owner’s account. Credential Manager stores
same-user generic items `bivouac/<item>` without a subprocess or plaintext
file, with a 2,560-byte limit. See `internal/secret/credential_windows.go`.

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
  Info exposes the guest computer name and account from the protected
  image manifest for setup. Image paths stay on the VM host.
- Windows setup elevates only prerequisite repair and VM host installation.
  The latter grants access to the same Windows identity, installs only the
  VM host bytes pinned in the CLI, and accepts only administrator-protected
  factory outputs. The elevated installer rechecks the selected local source
  and chooses its own destination. Imported disk bytes are verified before
  VHDX inspection.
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

`guest-agent --user <account>` accepts only the parent over
`guestagent.ServiceID`, with no IP listener. Startup and every connection
require the configured SID, active console session and an elevated token.
Each command owns a hidden kill-on-close job without breakaway. Listener
recovery happens in process, with logon task retries as a backstop.

Task Scheduler's background job slows cached writes. Its interactive task
jobs trap descendants, while its SYSTEM jobs allow silent breakaway.
`guest-launch` requires the installed path and LocalSystem, then starts only
the fixed payload as the elevated active-console autologon user on
`WinSta0\Default`. The agent's configured local account must match that SID.
The launcher reports the payload's exit code. Ending the task ends the
launcher while its payload keeps running.

`guestagent.WindowsContract` versions the tasks, agent CLI, receiver and
adapter independently of the framing `Version`. The factory records it and
the VM host exposes it. `doctor` and activation require an exact match.

- **Receive and prepare.** Only the helper, configuration and runner archive
  may enter the protected guest directory. Verify size and digest, reject
  links and streams, and publish atomically. Preparation requires completed
  OOBE and Explorer on the console’s Default desktop. It checks instance
  identity, configures IPv4 and public DNS on the selected NIC, and limits
  extraction to a fresh runner directory.
- **Start and stop.** Flush the single-use launch marker before dispatch. An
  uncertain dispatch is never replayed. Scheduler acceptance alone is
  insufficient. Cancellation is recorded before signalling a proven listener. The trampoline and helper check it on both sides of listener creation.
- **Trampoline.** Use the image’s autologon account, elevated in
  `WinSta0\Default`. The listener, worker and steps descend from the
  trampoline outside Scheduler's job and independently of agent commands.
  The listener owns its hidden console for cancellation.
- **Clock and cache.** The RTC holds host local time without a time-sync
  channel. The provider sets UTC and checks skew before JIT. The cache
  listener is guest-loopback only.

The runner uses process-scope `RemoteSigned` when needed because it
dot-sources hooks and steps. Group Policy still wins. See
`internal/guestagent` and `internal/winrunner`.

#### Provider (`hcs`)

The VM host and image factory select one GPU-PV interface from Hyper-V's
current inventory, preferring Windows' high-performance order unless an
administrator pins a device. HCS allocates a free partition. The manager
requests a GPU by boolean and never supplies an interface.

The provider checks controller and instance IDs for status and inventory. Stop
and Delete both destroy the guest. Adoption repeats ownership and live
agent proof. Transport failure can get status grace. A protocol refusal
is terminal.

Readiness proves the agent, sends the config, helper and any runner archive,
prepares the guest and sets its clock. A GPU guest must first create a
hardware (non-WARP) D3D12 device in its interactive session. This proves
device creation only. GPU assignment and proof failures pause admission on
that provider until its retry deadline. Cache setup follows before JIT.
JIT travels only on agent stdin and is never replayed. Diagnostics use a
bounded archive and there is no host mount. Startup timings are fixed
numeric spans documented in operations.md. See `internal/provider/hcsvm`.

#### Guest network

Each guest gets one HCN ICS switch and NIC on its own /28 from 10.251.0.0/16.
An owned VFP layer blocks host interface prefixes and IPv6 and allows public
IPv4. Native NAT alone provides no such isolation. The owned layer is separate
from the service firewall layer, whose automatic loopback rules overrode
explicit blocks.

Only the pinned image with fresh disk and firmware state can run before VFP
proof. The port can appear only after boot has started, so the VM host
reports creation and the provider sends input only after proving the layer
and its runtime binding. A fallback network boot never becomes ready.
`BootThis` with `StopOnBootFailure` made HCS refuse to start. Reusing a disk
or accepting input earlier requires closing this boot window first.

Journal the network plan before native mutations. Teardown requires proven
compute-system absence, a disconnected port and a matching network plan.
The VM host rechecks isolation every 10 s, quarantines failures by blocking
the port or destroying the guest, and keeps admission closed until a full
pass succeeds. The guard is non-atomic. See `internal/hostnet` and
`internal/vmhost`.

#### GPU image generations

With `gpu_driver_cache`, the VM host derives an immutable parent for each new
GPU guest from the configured base and the host's active display packages, so
a host driver update needs no image rebuild. No host driver directory is shared
with a guest; the privileged process reads only the trusted base and host
driver files. See `internal/driverimage`.

- The base is pinned against its factory manifest once per service lifetime.
  Each creation rediscovers the packages and hashes their bounded payload; the
  key covers the base, package paths and contents, and the preparation script,
  so same-size replacements invalidate it.
- A miss copies the packages offline into a private differencing VHDX's
  HostDriverStore, removes the temporary host payload copies after confirmed
  detach and hashing, and publishes by rename only after an unchanged second
  inventory. Failed workspaces never become hits.
- A hit verifies its receipt and disk checksum. The VM host automatically
  prunes older unused published generations beyond the newest two per base,
  preserving any parent referenced by a retained guest journal, the latest
  generation per base, and any VHDX that cannot be opened exclusively.
  Cleanup preserves unknown files and keeps ownership metadata until the
  disk and recorded payload have been removed. Only operators clean failed
  workspaces with
  `vmhost gpu-cache --prune --include-failed`. Running jobs are not protected
  from a driver update.

#### Image factory

`bivouac image build --config FILE` (elevated, foreground) builds one
standalone VHDX from a pinned Windows install ISO. At runtime images are pinned
by file identity, protected ACL and deny-write handles, not hashed per job.
An omitted `drivers` list discovers the active display packages through
SetupAPI. Without the GPU image cache above, rebuild after a host driver
update. Time zone and execution policy come from the media.

- **Media and boot.** Hash inputs while copying to the protected workspace
  and mount only the verified read-only copy. Select a single x64 Client
  image by `edition_id` (default `Professional`) or `image_index`, using
  media metadata since DISM text is localized. Build a dynamic GPT VHDX
  (default 127 GiB) and refuse unexpected volumes or drive letters.
  Select the Secure Boot generation by the applied boot manager’s verified
  signer. A 2023 image requires the corresponding host template trust.
- **BCD.** BCDBoot collides with the host’s `BCD00000000` hive. Use an explicit
  BCDEdit store in the owned ESP. BCDEdit device elements would encode the
  host’s VHD path, so offreg writes and verifies plain GPT devices and marks
  the hive as a system store for specialize.
- **Tool catalog.** Opt-in, source-pinned tools are fetched and verified on
  the host, staged on an administrator-only NTFS VHDX that is re-verified
  against the host's inventory, attached read-only during the build, and
  verified after reboot. Layout root certificates are pinned.
  Enabling a tool accepts its license. Visual Studio Build Tools entitlement
  belongs to the operator.
- **Build and publication.** Start from generalized OOBE with no runner,
  agent, tasks or job residue. Stage the protected agent and pinned drivers.
  Boot with GPU-PV and the agent service only, without networking or shares.
  Require D3D11 rendering, presentation and pixel readback, graceful shutdown
  and a flattened disk. GL, Vulkan and vendor runtimes are outside the gate.
  Specialize, OOBE, FirstLogon, CI policy, tools, one settle reboot, quiescence,
  validation, sanitation and shutdown run in order, each under a host
  deadline within `timeout_seconds`. A failed phase ends the build; builds
  never resume.
  The settle reboot counts only when the guest reports a new per-boot nonce
  on the same HCS runtime ID (see `internal/imagefactory/setup_windows.go`).
  Publication requires Secure Boot, TPM, an unencrypted runtime volume where
  BitLocker status is available, a single primary synthetic display, no
  OpenSSH Server service, capability or listener, a parsed runner version,
  and matching autologon, agent and runner account
  identities. TPM-bound BitLocker is unsupported. The manifest is written
  last and records provenance, the Windows contract and public task facts,
  without account identifiers or answer-file values.
- **CI policy.** Defender excludes the root of every lettered fixed volume,
  each proved with `MpCmdRun -CheckExclusion` before and after the settle
  reboot. `defender` mode `exclusions-tamper` (default) also attempts an
  unsupported offline `TamperProtection=4` write before first boot, then
  disables real-time and scheduled scanning only if Defender reports Tamper
  Protection off; `exclusions` does neither. Search must be stopped and
  disabled, with High performance power and UTC. Update, Store, Edge and
  OneDrive background settings and Tamper Protection state are read back
  and recorded, not gated. Quiescence then requires no pending reboot, PnP
  install, device problem, RunOnce or NGen work and a warm PowerShell
  module cache. See `internal/imagefactory/guest_*.ps1`.
- **Tasks.** Both tasks use the SYSTEM service account and IgnoreNew. The
  agent triggers at its configured user's logon and retries on failure. The
  runner is on-demand without restarts. Both task DACLs admit only SYSTEM and
  Administrators, with `TASK_DONT_ADD_PRINCIPAL_ACE` at registration. The
  factory verifies both definitions and DACLs. Runtime checks runner task XML
  on the immutable image.
- **Sanitation and ownership.** FirstLogon rotates the console password into
  the LSA autologon secret. Sanitation verifies that autologon, zero-fills
  and deletes answer files, refuses any answer or password element left in
  Panther or Sysprep, and clears setup and launch residue, leaving both tasks
  and a Ready runner task. Freed NTFS space and LSA `OldVal` may retain the
  answer-file password; its invalidation at rotation is the accepted control.
  Journal mount, attachment and access intents before mutation. Cleanup
  proves guest absence, removes only recorded access paths and confirms
  detach. Uncertain state stays in the protected workspace. `--retain-failed`
  also preserves the build-time guest password.

See `internal/imagefactory` for the media, setup and publication gates.

### Windows Sandbox (`winsandbox`)

New Windows setups default to Sandbox for trusted jobs. The manager uses
Microsoft's `wsb` CLI from an ordinary interactive session. An administrator
enables the feature once. Use HCS for guarded networking or a pinned image.

- **Network.** Guests get NAT through the Hyper-V Default Switch and reach the
  host, its LAN and anything else the host reaches. There is no network guard.
  Use the tier only for trusted repositories and workflows, never for fork
  pull requests.
- **Image.** The guest is the Sandbox package's own Windows build, not a pinned
  image, and the Store updates the client independently of bivouac.
- **Concurrency.** One sandbox per host. A sandbox the user starts holds the
  slot; bivouac never stops it and admits nothing until it is gone.
- **Session.** Sandboxes live in the user's logon session. They survive lock
  and disconnect and are assumed to end at sign-out. The host window setting
  leaves the interactive desktop connected. Bivouac changes only a Sandbox
  client window whose session ID matches the recorded guest GUID.
- **Host memory.** Each sandbox session leaks host kernel pool until reboot, so
  admission (`Admitter`) gates on kernel paged plus nonpaged pool: it warns
  above `kernel_pool_warn_percent` of physical memory (default 25) and admits
  nothing above `kernel_pool_limit_percent` (default 50).

`[providers.<name>.winsandbox]` requires `experimental` and `trusted` consent,
an absolute `runner_archive` and its `runner_sha256`. It also sets
`memory_gb` and `gpu`. Jobs require networking. The offline check disables it.

The recorded GUID is the only ownership proof because `wsb` has no metadata.
Stop and deletion confirm absence through `wsb list`. After an uncertain
start the manager retains the GUID without reserving a slot while absent.
If that GUID appears later, reconciliation can identify the orphan. The provider uses
typed configuration and disables clipboard, audio, video and printer
redirection because `wsb` ignores unknown elements.

A per-instance read-only mapping carries the CLI, pinned runner and a
single encrypted delivery. SYSTEM provisions the runner and starts a
scheduled task on the Sandbox desktop. Before registration it checks the
listener and requires hardware D3D12 device creation for GPU guests.
The task holds an ephemeral HPKE private key in memory. The manager
reads the public key over the recorded session via bounded `wsb exec` exit
codes. Only ciphertext crosses the mapping. The task passes the decrypted
configuration to the official listener in its process environment.

Status carries listener state and exit code. GitHub supplies job identity.
Cancellation signals the listener in its own desktop session. No guest
diagnostics or cache writes cross into the host. See
`internal/provider/winsandbox`, `internal/winrunner` and `internal/wsb`.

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
falls back to NAT. Host caching is disabled for pairs, and engine members use
MTU 1500.

The container relay carries only bounded opaque API streams over VSOCK. Its
supervisor verifies the record and both markers before connecting, before each
new engine stream, and before stopping anything. Transport loss, engine loss
or failed proof retires the pair without reconnecting to another daemon.
Address changes alone do not end jobs. See `internal/provider/vz/relay.go`.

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

- The Windows stock factory uses a digest-pinned runtime and Ubuntu cloud
  inputs. Its first boot alone gets a read-only NoCloud disk with a public
  SSH key. The private key stays in the user's local home. The vda1 root
  selection survives capture and transfer, the seed does not. Both the
  factory and ordinary guests use the same supervised network policy.
- A trusted pool profile can pin a Linux ZIP for first install. Setup verifies
  the archive before extraction and the files before use. Credentials and
  controller identity stay outside the transfer. Factory and cold boots use
  isolated storage under the manager lock. Both cold boots must clean up
  and produce different machine and SSH host identities before first save.
- **GPU mappings:** the in-process backend maps native pages without Win32
  export, which can exclude every CPU-visible memory type. The
  [renderer patch](../tools/crosvm/gfxstream-windows.patch) bounds each
  mapping by its Vulkan allocation and retains the allocation, device and
  instance until both Vulkan and the virtio resource release them. Crosvm
  must keep the resource and its offset reserved if unmapping fails. A
  separate GPU process cannot use these pointers.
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
- **Disk admission** reserves full raw-sized overlay growth, metadata, the
  whole scratch disk, capped native logs and host headroom. Full baseline
  hashing on each job would reread the image. `doctor` checks executable,
  gfxstream DLL, kernel and initrd digests. The DLL pin also gates creation
  and supervisor launch, independently of the executable pin.
- **Block path:** An overlay file lock serializes Crosvm reads and writes, so
  throttled cached writes or large host flushes stall guest reads. The runtime
  uses `FILE_FLAG_WRITE_THROUGH`, advertises no discard (see `plan.go`), one
  eight-entry virtio-blk queue, and guest `mq-deadline` with 128 KiB requests.
  Preparation verifies both guest settings by readback. More pool threads
  cannot bypass the lock, and `direct=true` cannot open an unaligned QCOW. See
  `internal/linuxguest/blockqueue_linux.go`.
- **Scratch disk:** job work, Docker and containerd storage live on a second,
  sparse raw disk (`scratch.raw`, vdb) with its own block worker, recorded in
  the envelope and deleted with the instance. Preparation formats and mounts it
  on every boot and proves the mounts before the runner starts
  (`internal/linuxguest/scratch_linux.go`).
- **Network:** the pinned Slirp build filters Ethernet before creating host
  sockets: private/reserved IPv4, connected host prefixes and IPv6 are denied;
  only observed loopback-originated SSH reply tuples get a bounded gateway
  exception. The snapshot is the canonical set of effective IPv4 deny prefixes
  (prefixes inside broader denials are dropped, so private VM NIC churn does
  not change it); each supervisor rechecks it every second and retires the
  guest on change. This is not atomic. Guests use fixed public DNS, with
  NetworkManager ignoring DHCP DNS. The provider admits no arbitrary flags,
  shares or port publishing. Cache uses the SSH transport below without a
  separate NIC exception.
- **Guest runtime:** the immutable baseline supplies an unconfigured official
  runner and generic Docker/virtio/CDI. JIT input arrives once over
  authenticated SSH stdin and is never staged on the host. Readiness
  fingerprints `/usr/local/libexec/bivouac-guest` without executing it: only a
  root-owned, link-free exact SHA-256 match is reused, otherwise the helper is
  uploaded. Public DNS is checked before repair and each repair re-read.
  Preparation moves the journal to `/run` so SSH logins never wait on the
  guest disk (`internal/linuxguest/journal_linux.go`).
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
service. Guests reach it through a provider transport and fall back upstream
through their normal isolation. Caching defaults on when every configured
provider has a transport. Windows Sandbox and container pairs lack one.
`cache.release_proxy` defaults on when caching is enabled.

### Store

The cache directory is separate from ownership state. The store holds opaque
archives and verifies checksums before serving. No archive is extracted on
the host or shared as a directory. Active reads and staged writes retain
their reservations. Eviction ranks idle objects by reuse and protects recent
saves for later jobs. Fills outlive an individual request and end with service
shutdown. See `internal/cache/store.go` and `internal/cache/fill.go`.

### Grants and transports

Each guest gets a capability (grant) recording its endpoint and its release
authority at issuance, bounded by `cache.release_proxy`; enabling a feature
later never upgrades an issued grant. Without the manifest's sudo contract a
guest gets an archive-only grant and the host rejects its proxy requests.

- **vz (macOS and Linux guests):** the guest-loopback listener and fixed
  virtual endpoint described under macOS; bootstrap goes over the guest agent.
- **HCS:** an agent Duplex command exports a guest-loopback listener; the host
  relays each connection in process to the TLS handler.
- **Crosvm:** SSH channels on guest loopback with the pinned host key. See
  `internal/cache/ssh.go` for channel deadlines.

The host terminates TLS and serves only the cache handler; it never relays
arbitrary guest connections to host sockets. Host cache configuration must use
literal IPv4 loopback. Each provider repeats its admission proof before cache
setup and JIT. Setup failure revokes the grant and requires confirmed removal
of the guest adapter before the job falls back to direct downloads; failed
removal refuses launch. Confirmed guest deletion revokes the grant and closes
its transport; manager or service loss closes transports and leaves guests on
upstream fallback. Grants are never persisted or reattached after a restart.

The host keeps TLS private keys, grant tokens and signed URLs in memory only.
The disposable guest’s private bootstrap carries its grant token and is
excluded from diagnostics. TLS identities rotate on daemon restart.

### Actions archives

The shared Node preload rewrites successful Actions v2 lookups to host leases.
GitHub retains authentication, key matching, versions and metadata. Every
read, including a hit, uses a fresh signed URL validated by upstream HEAD.
Object identity excludes URL credentials. A failed lease or transfer sends
retries upstream with ranges preserved and private trust and authorization
removed. See `internal/cache/service.go` and `internal/cache/actions-preload.cjs`.

### Release proxy

A loopback bridge in the guest accepts standard HTTP proxy clients and carries
the capability over TLS to the host, only in CONNECT headers or plain-HTTP
forward requests, never inside a tunnel or on direct fallback. Bootstrap
installs a temporary root in the clone's system trust and trust bundles for
curl, Git and Node; host and baseline trust stores are untouched. The root is
name-constrained (non-critically) to the intercepted hosts and the service
address, and its key never leaves host memory. Tools with their own trust
stores, and containers with their own environments, need explicit integration.

- Fixed-host leaves intercept `github.com`, `release-assets.githubusercontent.com`
  and `objects.githubusercontent.com`. Other HTTPS uses bounded opaque tunnels
  tied to grant lifetime. Headers and bodies are never persisted as metadata.
- Host dials require public DNS answers and an admitted IPv4 peer outside
  interface prefixes and, on macOS, non-default routed prefixes. The host
  validates certificates and rechecks pooled connections and long streams.
  Routing changes have a non-atomic observation window.
- Release caching applies to eligible unsigned requests or signed asset URLs.
  Private release bytes may reach host disk. Every read still requires
  upstream approval of its own fresh URL. Strong ETag and length identify
  the bytes and the fill verifies that identity before commit.
- Before a response starts, proxy failure can fall back to direct upstream.
  The bridge retries failed idempotent downloads directly and never replays
  ambiguous uploads. Mid-transfer failure can reach the caller.
- Windows installs temporary machine trust in the clone and serves `/ca.crl`
  so Schannel keeps its default revocation checks. Linux uses the system bundle.

See `internal/cache/proxy.go`, `internal/cache/admission.go` and
`internal/cache/guest_proxy.go`.

### Container images

`cache.container_images` requires `release_proxy` and a Linux guest (vz or
Crosvm). Docker must report the bridge as its effective HTTPS proxy. On setup
failure the adapter restores direct pulls. If Docker cannot be recovered the
runner does not start.

Only enabled grants decrypt `ghcr.io` and `registry-1.docker.io`. Blob reads
always need a direct HEAD authorizing the guest’s credentials for that
repository and digest. The store shares blobs by digest and verifies content
before commit. Redirects admit only that registry’s storage origins, without
forwarding credentials across hosts. Manifests, tags and tokens are uncached.
See `internal/cache/registry.go` and `internal/cache/guest_linux.go`.

### Upload storage

`cache.store_uploads` defaults on with caching. A guest-authenticated relay
stores only bytes it sent and Azure committed. Local failure never changes an
upstream success. A guest can also write blocks upstream directly, so the copy
may differ only for an entry that guest can write. Read-only guests cannot
place entries.

Staging shares the cache budget. A save that does not fit still goes upstream.
Relay failure sends retries directly to Azure. The relay depends on the
Actions creation response, Azure storage protocol and SDK retry behavior.
See `internal/cache/upload.go` and `internal/cache/actions-preload.cjs`.

### Counters

Guests read their own counters and print one completion summary. The
controller publishes session and store totals. Fixed reasons and per-session
HMAC labels permit correlation without exposing URLs, keys, digests or raw
errors. Transfer totals count delivered bytes, including partial transfers.
See operations.md, “Investigating unexpected misses”, and
`internal/cache/metrics.go`.

## Security model

- Provider isolation is for trusted workloads. Fork pull requests are outside
  that security boundary ([#67](https://github.com/GomerPiles/bivouac/issues/67)).
- No secrets in config, state, logs, or diagnostics. The App private key
  lives in the credential store under the item the config names.
- JIT configs are generated per guest, delivered over stdin, consumed once,
  never on a command line or in a file that outlives startup.
- Log and diagnostics sinks use `internal/redact` for GitHub tokens, JWTs,
  PEM blocks, authorization headers, signed URL parameters and long base64
  runs. The macOS VM helper outlives the daemon and writes an unredacted,
  1 MiB-capped launch log of host-side status and numbers through an inherited
  descriptor. The guest console is never attached.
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
  with `cloud-init=disabled` to shorten the path to agent readiness. See
  `internal/vzbuild/boot.go`.
- Bivouac runs macOS guests itself (purego bindings to
  Virtualization.framework, no cgo) instead of through the Tart CLI, so users
  install no VM tool. The provider is named `vz`; "Tart-format" names only an
  import format. Bivouac's manifest, not Tart's `config.json`, describes each
  VM, so other tools' images need only a manifest. Tart's guest agent exits on
  non-Tart hosts, so baselines carry `bivouac guest-agent` as an Aqua
  LaunchAgent.
- Files and a signal provide local controller IPC without a socket service.
- Keychain uses the system `security` CLI to keep the binary cgo-free.
  See `internal/secret/keychain_darwin.go` for unambiguous value decoding.
- `actions/scaleset`'s listener package is not used because the manager
  needs to acquire jobs itself.
- Actions saves are kept by relaying them (`store_uploads`). Reading each
  archive back after the save doubled the transfer and gave up on slow links;
  a copy sent by the guest could differ from what it uploaded. GitHub remains
  the authority for every entry; local copies only avoid a download.
- Container images use the release proxy for Docker Hub and ghcr.io because
  Docker’s `registry-mirrors` covers only Docker Hub. Content-addressed blobs
  need no key database.
