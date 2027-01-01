# Operations

## Day to day

| Command | Effect |
| --- | --- |
| `biv start` | start or resume the background manager and accept jobs |
| `biv shutdown` | finish active jobs, dispose of guests, and exit |
| `biv shutdown --force` | cancel active jobs, destroy owned guests, and exit |
| `biv restart` | finish active jobs, exit, and start again |
| `biv on` | accept jobs; scale-set demand or the configured REST idle pool |
| `biv drain` | no new jobs; active jobs finish; guests disposed; idle |
| `biv stop` | cancel now; guests destroyed; idle |
| `biv off` | drain, then the daemon exits and stays off across reboots |
| `biv status` | mode, phase, guests, pending runner cleanup, capacity, recent errors |
| `biv vz list` | guests bivouac owns, orphans, and foreign guests |
| `biv vz cleanup` | delete orphans carrying bivouac's marker (daemon stopped) |
| `biv doctor` | host, config, credential, engine, login item checks |

Logs: `~/Library/Logs/bivouac/bivouac.log`, per-guest `<name>.launch.log`,
and `diagnostics/<time>-<name>/` with `instance.json`, the runner log, and
`_diag`. The daemon log and diagnostics are redacted at the sink; the launch
log holds only fixed helper status and numeric network counters.

The daemon log carries `host performance` and `cache summary` records at
startup and about once a minute. Job logs show guest CPU, memory and disk
summaries in "Set up runner" and "Complete runner", plus a cache line when
caching is set up; diagnostics keep `guest/performance.json`. Controller cache
counters reset at manager restart. Updating the binary needs the normal drain;
existing clones keep their bootstrap.

### Auto-pause while using the host

Add `[presence]` to `config.toml` (macOS or Windows) and restart bivouac so
jobs run only while the machine is idle or locked:

```toml
[presence]
enabled = true
idle_after = "10m"     # "0s" for lock-only
resume_on_lock = true
lock_grace = "30s"
on_active = "drain"    # "drain" (finish active job) or "stop" (cancel now)
```

`bivouac doctor` verifies the host presence probe; `bivouac status` reports
`presence:` and phase `paused` while held. Keep system sleep disabled while
allowing the display to sleep so CI can run while locked or idle. Explicit
`drain`, `stop`, and `off` override auto-resume.

## Actions runner updates

Each GitHub.com host checks at startup in On mode and roughly every six
hours. The manager tests a pending release in a spare guest slot before using
it for new jobs. Existing jobs keep their runner. No restart is needed.

| Command | Effect |
| --- | --- |
| `bivouac runner status` | Inspect local versions, pins, validation and GitHub retirement dates offline. |
| `bivouac runner update` | Queue a check with the active manager or check locally when off. Retry a failed validation in On mode. |
| `bivouac runner pin 2.339.1` | Request an exact stable release after verifying eligibility with the GitHub App. |
| `bivouac runner rollback` | Pin the previous verified version offline if its last successful schedule check permits it. |
| `bivouac runner unpin` | Return to automatic selection. |

Append `--provider NAME` to change one provider. After a failed validation,
inspect `bivouac status` and the manager log. The previous selection stays
in use while eligible. A retired pin requires `runner unpin` or a newer pin.
Allow access to api.github.com, github.com and release-assets.githubusercontent.com.

Keep the configured bootstrap runner available until the first promotion.
Sandbox also checks its configured ZIP at activation. Existing prepared Linux
images may need a one-time rebuild with the helper supporting runner delivery.
After refreshing the helper, run `bivouac runner update` to resume validation.
Runner releases alone do not change the helper. Guest OS dependencies still
come from the image.

## Run, with optional login startup

Startup is uninstalled by default. For Apple Silicon macOS onboarding, prefer
the packaged bundle and guided setup wizard:

```bash
go run ./tools/macos/package            # builds signed darwin/arm64 + pinned linux/arm64 helper
tar -xzf dist/bivouac-darwin-arm64.tar.gz -C ~/.local/bivouac
cd ~/.local/bivouac
./bivouac setup --plan                  # read-only preflight, sizing, Tartelet & VM discovery
./bivouac setup                         # guided Linux ARM64, macOS ARM64, or both
```

`bivouac setup` supports creating the first GitHub runner pool interactively or
joining an existing Windows or macOS pool with `--pool pool.toml` (exported
without credentials via `bivouac setup --export-pool pool.toml`). Test
baselines offline before enrolling with `bivouac setup --check-linux` or
`bivouac setup --check-macos`. Unattended Linux ARM64 example:

```bash
./bivouac setup --non-interactive --runners linux --pool pool.toml \
  --app-key-file /path/to/app.pem --save --enroll --start-at-login --accept-jobs
```

For manual builds without `setup`:

```bash
go build -o bin/bivouac ./cmd/bivouac
codesign --force --sign - --entitlements tools/macos/bivouac.entitlements bin/bivouac
cp bin/bivouac /usr/local/bin/bivouac      # or anywhere on PATH
bivouac config example > "$(bivouac config path)"   # edit: url, app ids, baseline
bivouac config validate
bivouac doctor --github                    # creates the scale set
bivouac install                            # optional LaunchAgent; does not change mode
bivouac start
```

The daemon runs every VM through `bivouac vm run` from its own executable, so
that copy must carry the virtualization entitlement; `doctor` checks it. The
LaunchAgent's executable path is fixed at installation; reinstall after
changing its template. `BIVOUAC_HOME` installs use an isolated LaunchAgent
label without affecting the default home. An optional `biv` symlink is the
operator's to create.

To replace an installed binary manually, keep workflow dispatches paused, build
and sign the replacement under a staging name, run `bivouac shutdown` (waits
until the daemon releases its lock and leaves no retained guests), move the
staged binary over the executable the LaunchAgent runs (its `ProgramArguments`
path), then `bivouac start`. Never stop the daemon by process name.

For signed GitHub Releases, use `bivouac update`:

| Command | Effect |
| --- | --- |
| `bivouac update status` | Show current version, contracts, last check, and rollback backup offline. |
| `bivouac update check` | Fetch and verify `release.json` + ML-DSA-87 signature and report contract compatibility. |
| `bivouac update apply` | Verify bundle checksums/entitlements, drain active jobs, swap binaries atomically, and restart. |
| `bivouac update rollback` | Drain active jobs and restore the backed-up previous binaries offline. |

`update apply` refuses releases that change `guest_agent_version` or
`windows_contract` unless `--allow-breaking` is passed. Breaking updates and
`--no-restart` leave the saved mode off. Run `bivouac on` after cutover.
If recovery is pending, run `bivouac update rollback` before enabling jobs.

On Windows, `update apply` stages the release runtime beside the CLI and
refreshes the private copies selected by `managed_runtime` and
`managed_helper`. Keep the digest directories and the original image helper
for rollback and export. Old tool directories are retained.

If an update reports damaged installed files, run `bivouac update apply
--force` with the desired `--version`. This still verifies the download.
After draining, it moves damaged runtime directories aside as
`<digest>.damaged-*` and installs verified replacements. Check `update status`
for rollback availability. A damaged previous installation cannot be used
for ordinary rollback. If a runtime switch reports retained directories,
inspect `vz list` and `vz cleanup --dry-run` before retrying.

Explicit runtime paths stay fixed. If `update check` reports a Crosvm
contract change, prepare compatible external tools before using
`--allow-breaking`. A rollback across an external Crosvm contract change
also leaves the host off until compatible tools are restored.
Verify the installation with `setup --check-runtime`
and `doctor` before resuming jobs.

Update the separate Windows VM host service using the
[coordinated HCS cutover](#coordinated-hcs-cutover-and-rollback).
Replacing the running manager requires hard links. The next apply or
rollback removes its recorded `.bivouac-prev-*` link after exit.

`.github/workflows/release.yml` builds release bundles and signs the
manifest with a FIPS 204 ML-DSA-87 key
(`tools/release-manifest keygen`, stored in `BIVOUAC_RELEASE_SIGNING_KEY` and
`BIVOUAC_RELEASE_PUBLIC_KEY`).

A missing, changed or invalid baseline or Linux helper blocks only new
admissions; reconciliation still adopts retained runners and cleans recorded
clones. An unreadable retained manifest or guest-OS mismatch parks that record
with its reservation. Restore the clone's original manifest or `guest_os` from
trusted evidence (never substitute baseline metadata) and restart; without
evidence, keep the record for owner recovery rather than erasing it.

## Baselines on vz

Baselines and clones live in bivouac's VM store
(`~/Library/Application Support/bivouac/vms`, or `vms` under `BIVOUAC_HOME`).
`doctor` names it, checks the baseline manifest, and checks the path fits
agent sockets (103 bytes). Bivouac does not see other tools' VMs, so
`foreign_slots` must reserve Apple's guest slots for any other manager.

**Import** a stopped Tart-format VM (cloned when on the same volume):

```bash
bivouac vz import --runner-dir /Users/admin/actions-runner --sudo <stopped-image-directory> <baseline>
```

Pass `--sudo` only if the guest user has passwordless sudo (the release proxy
needs it). Import records this binary's agent protocol, so import again after
installing a new agent. A Linux engine baseline needs no `--runner-dir`.

**macOS baseline:** inside a stopped-after-setup macOS VM with automatic login,
run `sudo /path/to/bivouac guest macos install-agent` (for example after
sharing the host folder with `tart run <vm> --dir=bivouac:<dir>`). It
atomically installs `/usr/local/bin/bivouac` (`root:wheel`, `0755`),
[`dev.bivouac.guest-agent.plist`](../tools/macos/dev.bivouac.guest-agent.plist)
in `/Library/LaunchAgents` (`root:wheel`, `0644`), and a writable runner
directory, then reports auto-login, passwordless `sudo`, and SIP status. Shut
down cleanly and import via `bivouac setup` (which auto-detects `sudo` and
seeds the latest official `osx-arm64` Actions runner) or `bivouac vz import`.
Reinstall the agent when its protocol or plist changes; rebuilding the host
binary updates neither.

**Prepared macOS baseline:** fresh clones of an imported baseline spend their
first minutes reindexing and running Siri, media and update agents. Derive a
CI-tuned copy from an imported baseline with recorded passwordless sudo
(`vz import --sudo`):

```bash
bivouac image build --source ci-macos ci-macos-ci
```

Then set `baseline = "ci-macos-ci"` and restart. The build boots the copy
twice (about 5 minutes) using one macOS VM slot; the daemon may keep running. `[providers.<name>.image]` takes `keep` (groups listed by
`bivouac config example`), `disable_services`/`enable_services`
(`user/<label>` or `system/<label>`) and `settle_timeout` (default 15m). When
`doctor` warns after a profile or source change, `bivouac off`, then
`bivouac image build --replace ci-macos-ci`. The guest needs SIP off.

**Linux ARM64 runners:** build the matching static helper and the pinned
default image with the signed host binary; no other host installs are needed:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o linux-arm64 ./cmd/bivouac
bivouac image build --provider linux   # or --helper ./linux-arm64 without a config
```

With a config, `--provider` may be omitted only when exactly one provider
takes images (a Linux and a macOS vz provider together need it); `--helper`
builds without a config. Append a name
for a custom baseline. Inputs are verified by size and SHA-256 and cached by
digest in the home's `baseline-inputs`; `--image FILE` and
`--runner-archive FILE` supply local copies. Packages come from Ubuntu's
repositories, so builds are verified, not reproducible. Defaults: 64 GiB
sparse disk (`--disk-gb` 16..512), 4 CPU/4 GiB build VM outside the daemon
budget. Free space must cover one full target disk, the inputs, the seed and
1 GiB headroom. Provisioning is bounded to 45 minutes and the cold gate to 10. The
image profile's groups (`updates`, `snap`, `telemetry`, `indexing`,
`firmware`, `maintenance`, `hardware`) take `keep` and
`disable_services`/`enable_services` (`system/<unit>`).

After changing the helper, recipe, or profile, or to reinstall the provisioned
packages against current Ubuntu package indexes, run
`bivouac image refresh --provider linux` for a zero-downtime blue/green
rebuild (or stop the daemon and run `bivouac image build --replace`). Base OS
image updates advance when the pinned cloud image in `internal/vzrecipe` is
updated or `--image FILE` is supplied. Only a factory-built or prepared
baseline is replaced; imported baselines stay untouched. Blue/green refreshes
retain the previous generation so `bivouac image rollback --provider linux`
restores it offline (and pauses `auto_refresh` until the next explicit refresh).
Inspect baseline age, drift and rollback availability with `bivouac image status`.
To schedule unattended idle refreshes on Linux `vz` providers, set
`auto_refresh = true` (and optionally `refresh_interval = "336h"`,
`max_age = "720h"`) under `[providers.<name>.image]`. Every build first recovers
recorded factory staging; a failed build names its preserved
`factory-<id>-provision.log` or `-gate.log`. Configure:

```toml
[providers.linux]
type = "vz"
scaleset = "bivouac-linux-validation"
[providers.linux.vz]
guest_os = "linux"
helper = "/opt/bivouac/linux-arm64"
# baseline = "custom-linux"  # default: ubuntu-24.04-arm64-vz-runner
cpu = 4
memory_gb = 4
```

Omit macOS slot, display, share and engine settings. Factory baselines record
guest sudo; one built without it is stale. To use your own image,
stage the helper and a verified runner archive as root-owned files in a
disposable Ubuntu 24.04 ARM64 image, run `guest linux provision` as root with a
`ProvisionRequest` (recipe, archive path, SHA-256) on stdin, shut down cleanly,
and import with `--runner-dir /opt/actions-runner` (add `--sudo` only if the
runner user has passwordless sudo; without it the guest gets archive caching
only). Run `doctor` and the
isolated Linux fixture before using any new baseline.

**Startup timing:** `startup stage` records carry provider, guest, `stage`,
`duration_ms` and `success`; a zero duration can mean under 1 ms, and omitted
stages produce no record.

| Stage | Measurement |
| --- | --- |
| `clone` | Runtime clone call |
| `native_start` | VM-helper process launch, not guest boot |
| `agent_wait` | Agent availability, including OS boot and Aqua login |
| `script_install`, `aqua_session_check` | Bootstrap delivery and desktop-session proof |
| `helper_upload` | Helper upload |
| `cache_setup` | Per-clone cache configuration and trust |
| `jit_generation`, `jit_delivery`, `listener_wait` | Registration request, listener launch, listener readiness (the manager emits the first and last for every provider) |

## Validating with a real workflow

Live validation needs the owner's approval and runs in an isolated
`BIVOUAC_HOME` (its own config, state, VM store and logs), a staged signed
binary, and an isolated `bivouac-` scale set or label. Never use the normal
home, production labels or the production VM and baseline; copy only GitHub
App references, never a key, into the isolated config. Never cancel a
production job to free resources.

On a throwaway branch of a repository that will use bivouac (never merge),
one workflow:

```yaml
name: bivouac-validation
on: { workflow_dispatch: {} }
permissions: { contents: read }
jobs:
  macos:
    runs-on: bivouac-macos-experimental
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - run: test ! -e "$HOME/bivouac-sentinel" && touch "$HOME/bivouac-sentinel"
      - run: <the project's usual test command>
```

Dispatch it twice: the sentinel step proves the second guest is fresh.
`bivouac status` shows the guest, its job and its age; `_diag` lands under the
diagnostics directory afterwards. To cancel a validation run, target its exact
run ID with `gh run cancel`, or the run's `force-cancel` API if that hangs, and
wait for `guest gone`, no owned VM in `bivouac vz list` and no instance record.

Validation config while Tartelet keeps production:

```toml
[budget]
max_instances = 1
max_pending_cleanup = 2
[providers.macos]
scaleset = "bivouac-macos-experimental"
[providers.macos.vz]
baseline = "ci-macos27"
foreign_slots = 1     # Tartelet's VM keeps one of Apple's two macOS guest slots
```

### Label arrays on a scale set

Set `scaleset_labels` before the scale set is first created. Never give a
scale set every label of another runner's `runs-on` array: a job runs on any
runner holding all its labels. To change labels: `bivouac off --wait`, delete
the scale set in the organization's runner settings, then
`bivouac doctor --github` recreates it.

## REST JIT fallback

Finish active work with `bivouac off --wait` and have no retained cleanup
record before changing demand mode. In the host config:

```toml
[github]
demand = "jit"
[providers.macos]
labels = ["self-hosted", "macOS", "ARM64", "bivouac-macos-jit-experimental"]
idle_pool = 1
max_instances = 1
```

`bivouac doctor --github` checks REST authentication and runner access without
registering anything. Start with `bivouac on`, wait for `runner listening`, and
route only the throwaway workflow to the same label array. On keeps the idle
pool warm; drain and off deregister idle runners before deleting guests. REST
needs the same organization "Self-hosted runners: Read and write" permission;
custom groups need runner-group access, and repository registration needs
repository Administration write.

To return to scale sets: `bivouac off --wait`, verify no instance records or
owned guests remain, restore `demand = "scaleset"` and the workflow's
scale-set label, then `bivouac on`.

## macOS rootless network: configuration and lab

Managed macOS guests need no Softnet, sudoers, SUID or privileged service.
`doctor` and `engine check-isolation` check host policy availability read-only
(not a successful sandbox activation); a missing resolver fails `doctor`.
Baselines must use DHCP networking and DNS. Endpoint-security and
network-filter software must allow public DNS and HTTPS for the `bivouac`
process, which now originates guest egress.

```toml
[providers.macos.vz.network]
dns_servers = []           # optional IPv4 literals; empty = primary host DNS
memory_mb = 1024           # TCP buffer sizing budget in MiB, not an RSS cap
max_flows = 4096           # public TCP/UDP and cache payload, including pending TCP
tcp_idle_timeout = "24h"
udp_idle_timeout = "60s"
mtu = 16384                # 1500..65535 (non-1500 needs macOS 13+)
[cache]
max_connections = 256      # per-VM host endpoint and parent payload bound
```

All vz providers must agree on `dns_servers`. Choose public `dns_servers` to
keep internal DNS metadata from guests. Restart the controller to load
changes; raising limits needs FD headroom. Repeat the sandbox and guest gates
after every macOS upgrade.

**Before each lab batch**, inspect native VM and controller inventory and
active controller configurations read-only. Reserve other controllers' maximum
CPU and memory even when idle, and Apple's two-guest limit including foreign
slots; an idle status snapshot releases nothing. If capacity cannot be
established, report that instead of starting guests. Choose explicit CPU,
memory and minimum-free-memory bounds for the batch from that inventory.
Copy or import a stopped source into the isolated VM store copy-on-write;
never start, edit, replace or delete the production VM or baseline, and
verify its files are unchanged afterwards. Then stage without replacing the
installed binary:

```sh
CGO_ENABLED=0 go build -trimpath -o bin/bivouac.next ./cmd/bivouac
codesign --force --sign - --entitlements tools/macos/bivouac.entitlements bin/bivouac.next
CGO_ENABLED=0 go build -trimpath -o bin/bivouac-network-probe ./tools/macos/network-probe
# Set BIVOUAC_HOME, BIVOUAC_VZ_BASELINE and BIVOUAC_EXE to isolated resources.
BIVOUAC_VZ_CAPACITY_CONFIRMED=1 go test -tags integration -run '^TestRealGuest$' -v ./internal/provider/vz
```

`BIVOUAC_VZ_CAPACITY_CONFIRMED=1` records the operator's audit; it coordinates
nothing. `TestRealGuest` checks rootless arguments and adoption proof, Aqua,
fresh state, public DNS and HTTPS, denial of fresh owned host listeners with
positive controls, and ownership-checked teardown. Private-peer tests need
`BIVOUAC_VZ_TEST_PEER`, an owner-controlled endpoint with a positive host
control. Never scan a LAN or target production services.

`TestRootlessGuestLab` (`BIVOUAC_ROOTLESS_LAB=1`, same gate) adds:

| Variable | Adds |
| --- | --- |
| `BIVOUAC_LAB_MTU`, `_MEMORY_MB`, `_MAX_FLOWS`, `_TCP_IDLE_TIMEOUT`, `_UDP_IDLE_TIMEOUT`, `_DNS_SERVERS` | Network settings (production defaults otherwise) |
| `BIVOUAC_LAB_LOCAL_TCP=1` | 256 MiB each way through the virtual endpoint, with child counters |
| `BIVOUAC_LAB_PUBLIC_ASSET=<https://github.com/…/releases/download/… URL, no query or fragment>` | Public download, cold/warm release caching, metrics, fallback after service shutdown, network-child kill |
| `BIVOUAC_LAB_DNS_PROBES=1` | A, empty AAAA, TXT and NXDOMAIN through DHCP DNS (needs `dig` or `host`, and `BIVOUAC_LAB_DNS_SERVERS` unset) |
| `BIVOUAC_LAB_LIMIT_PROBES=1` | Flow ceiling (default 256 flows): excess connects refused as `flow_limit` while DNS answers |
| `BIVOUAC_LAB_PACKET_PROBE=<probe>` | Spoofed MAC/IP, UDP, mDNS, ICMP and IPv6 frames as guest root (needs guest `sudo -n`); `--metal` GPU copy |
| `BIVOUAC_LAB_PUBLIC_PROBES=1` | Benign public/denial matrix |
| `BIVOUAC_ROOTLESS_LAB_ROUNDS=2` | Repeated fresh clones |
| `BIVOUAC_LAB_CACHE_FIXTURE=<cache test binary>` | Local TLS upstream: raw TCP, bidirectional transfers, release hits with 1–32 readers (`go test -c -tags integration -o bin/cache-lab.test ./internal/cache`) |
| `BIVOUAC_LAB_CACHE_CONCURRENCY`, `BIVOUAC_LAB_BURST_PROBES=1` | Cache admission and a 32-socket burst during public probes |
| `BIVOUAC_LAB_DESKTOP_PROBE=tools/macos/desktop-probe.swift` | Window, focus, Metal readback and AppKit-path input (not host hardware input) |
| `BIVOUAC_ROOTLESS_NAT_BENCHMARK=1` | A trusted NAT control clone with no runner credentials |

Public throughput samples are noisy and do not establish speed.
`BIVOUAC_SANDBOX_PUBLIC_DNS_TEST=1 go test -run TestNetworkSandbox ./internal/rootnet`
adds the public-DNS sandbox probe. Host-only microbenchmarks:

```sh
GOMAXPROCS=2 go test -run '^$' -bench '^BenchmarkDownload$' -benchtime=3x ./internal/rootnet
GOMAXPROCS=2 go test -run '^$' -bench '^BenchmarkCacheEndpointDownload$' -benchtime=2x ./internal/cache
```

For Linux guests set `BIVOUAC_EXE`, `BIVOUAC_LINUX_HELPER`,
`BIVOUAC_VZ_LINUX_BASELINE` and `BIVOUAC_VZ_CAPACITY_CONFIRMED=1`:
`TestRealLinuxGuest` checks two recorded clones for virtual DNS, public access,
host-listener denial and privileged-container isolation, and registers no
runner. With guest sudo it also fetches a public GitHub release through the
release bridge with curl, Python and Git default trust and expects a local
hit. `TestRealLinuxBootTiming` with `BIVOUAC_VZ_BOOT_BASELINES`
(comma-separated) times interleaved fresh clones (`BIVOUAC_VZ_BOOT_ROUNDS`,
default 5; `BIVOUAC_VZ_BOOT_DIAG=1` adds systemd milestones).

## Optional containers: preparation and validation

Experimental and not live-validated: leave it disabled on the installed
controller. Use an isolated home, label and a one-job budget, and never change
Tartelet, production labels or personal Docker, Podman or Lima configuration.

Prepare a local Linux/arm64 Tart-format VM, shut it down and import it with
`bivouac vz import`; keep it immutable. It needs the linux/arm64 `bivouac` at
`/usr/local/bin/bivouac` with
[`bivouac-guest-agent.service`](../tools/linux/bivouac-guest-agent.service)
enabled, and a rootful Docker socket at `/var/run/docker.sock` or Podman API at
`/run/podman/podman.sock` that guest exec can reach. Both baselines use DHCP;
neither holds registry credentials, configured runners, shares or personal
keys. The macOS baseline needs the selected client. Build the helper from the
same source:

```sh
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o ./bivouac-linux-arm64 ./cmd/bivouac
CGO_ENABLED=0 go build -trimpath -o ./bivouac ./cmd/bivouac
codesign --force --sign - --entitlements tools/macos/bivouac.entitlements ./bivouac
```

```toml
[providers.macos.vz.containers]
engine = "docker"            # or "podman"
baseline = "ci-linux-engine"
cpu = 2
memory_gb = 2
helper = "/opt/bivouac/bivouac-linux-arm64"
```

Size the macOS guest explicitly too; admission reserves both VMs. Leave
`bootstrap_share` empty and `cache.enabled = false`, and do not change topology
or engine while any record remains. Run `config validate`, `doctor` and
`engine check-isolation`. Then validate disposable recorded pairs:

1. Run one throwaway job. Confirm both clones, IDs and parent links in state
   and markers, that both helpers prove `--rootless-network` without `--share`
   or `--input`, and both markers identify `rootless-sandbox-public-ipv4`.
2. From each guest and a privileged container, public DNS and HTTPS work while
   host, LAN, peer, link-local and IPv6 destinations do not, using benign
   explicit endpoints.
3. The client uses only the guest socket: version, pull, build, `cp`,
   concurrent requests, exec and attach.
4. Controller crash and adoption, supervisor loss, each VM stopping, partial
   deletion: both VMs retire and capacity stays reserved until both are gone.
5. A second job gets fresh engine state. Leave the controller drained with
   both VMs, the registration and the record gone.

Never erase a pair record to force cleanup: without it the pair is unmanaged
and excluded from orphan cleanup.

## Optional transparent caching

Caching, the release proxy and upload storage are on by default unless a
provider is Windows Sandbox or a container pair, which have no cache transport.
Spelled out, with smaller limits:

```toml
[cache]
enabled = true
release_proxy = true
store_uploads = true
listen = "127.0.0.1:0"     # literal loopback required
guest_host = "127.0.0.1"   # TLS identity, never a guest NIC route
max_gb = 4
max_object_mb = 512
```

Validation rejects a gateway `guest_host` or wildcard `listen`. Defaults are
20 GiB total and 2048 MiB per object (at most 1024 GiB); all object classes
share the budget. A full store with mostly `evicted_unread` evictions (in
`cache store summary`) does not need a larger `max_gb`. Restart to load
changes.

- `release_proxy` gives each clone temporary root trust and proxy settings for
  curl, Git, Node and tools honoring `SSL_CERT_FILE`; runtimes with their own
  trust stores need provider setup. Private assets fetched through signed URLs
  are cached, but each read needs upstream approval of its own fresh URL.
- `store_uploads` relays each save to GitHub's storage and keeps what it sent,
  so once its background commit succeeds the next restore can be served
  locally (it still needs a fresh authorized upstream HEAD). A save larger than `max_object_mb`, or than
  idle objects can make room for, is relayed without a copy, and any relay
  failure sends the rest of that save directly.
- `container_images = true` (needs `release_proxy`) caches ghcr.io and Docker
  Hub blobs for Docker in Linux guests. The guest's `runner.log` records
  Docker's proxy setup time, or that pulls go upstream; if Docker cannot be
  recovered the runner does not start.
- When the host service is unavailable, guests go upstream directly; a
  transfer already in progress can fail and needs the caller's retry. Do not
  make workflows depend on the proxy for network availability.

Bytes live in `~/Library/Caches/bivouac` on macOS,
`%LOCALAPPDATA%\bivouac\cache` on Windows and the XDG cache directory on
Linux, or under `BIVOUAC_HOME`. They are expendable: the directory can be
removed while off; keep the ownership state directory intact.

To turn caching off, `bivouac off --wait`, set `cache.enabled = false` and
remove or set false any explicit `release_proxy`, `store_uploads` and
`container_images` (validation rejects them without `enabled`), then restart.
`store_uploads = false` or `container_images = false` turn off one feature;
`release_proxy = false` (with `container_images` off) keeps only Actions
archive caching, plus upload storage if `store_uploads` is on.

### Investigating unexpected misses

A GitHub cache-key hit can still be a local miss: GitHub found the archive and
bivouac downloaded its bytes. Archive `bypasses` with `failures` mean a failed
local fill was redirected to GitHub. Release downloads appear under
`release proxy`.

In controller logs, follow the miss's `object` label (valid for one manager
session) through `cache object discarded` (`reason=capacity` or `invalid`),
`cache object validation failed`, `cache fill unavailable`,
`release cache bypass` and `cache response incomplete`. `cache store opened`
shows what survived a restart; `cache store summary` totals losses each minute.
Fill reasons are `capacity`, `object_limit`, `upstream_status`,
`upstream_identity`, `upstream_body`, `upstream_transport`, `upstream_idle`
(a minute waiting on upstream), `upstream_resume` (the object changed or ranges
are unsupported), `length_mismatch`, `timeout`, `canceled`, and `store_*` for
local filesystem failures; container blobs add `digest_mismatch`, and
`registry cache bypass` replaces `release cache bypass`. `cache fill resumed` names each resume's reason and
offset. `cache reader left during fill` is a guest that stopped waiting for
another request's fill, which continues.
`cache SSH transport ended during requests` names a guest whose transport
dropped mid-transfer.
A restore without a `cache object served` line probably went straight to
GitHub. Clues: `cache lease unavailable` (host refusal, with `reason` and
`elapsed_ms`), `cache lease abandoned by guest` (with `stage` and
`elapsed_ms`), `cache lease expired before read`, and `cache lease bypassed by
guest` (the guest's report, with `reason`). Guest reports count as archive
`guest_fallbacks`, apart from host `bypasses` (failed fills redirected); one
event both sides saw appears in each. Reports can be lost during an outage or
after 64 per guest. When a local request failed, the report adds the `stage` it
reached (`connect`, `tls`, `request` for no answer yet, `body`), its `cause` (a
socket error code, `status`, `aborted`, `closed`, `timeout`, `certificate` or
`other`) and `elapsed_ms`. On vz, match it with `cache connection ended before
request` (the host dropped or lost it during `tls` or while awaiting a
`request`) or `cache connection refused`. With neither, suspect the hops
between: `dial_failed`, `accept_failed` and `flow_limit` in the guest's launch
log, else the guest's own relay. `cache lease slow` marks a lease claim over a second, before
any object read. Keep the cache while investigating; it is evidence.

A relayed save logs `cache upload relayed` with its `guest`, then
`cache upload stored` (with `object`), `cache upload not stored` with a
`reason`, or `cache upload sent directly upstream`. Fallback reasons are
`unsupported_request`, `concurrency`, `expired`, `revoked`, `guest_body` and the
upstream transport reasons above. Repeated `unsupported_request` or
`concurrency` means the official action changed how it uploads.
Not-stored reasons include `block_list` (unparseable) and
`block_list_incomplete` (Azure accepted it before the host had all of it).
`cache upload not relayed` (`upload_limit`, `expired`) means the save went
directly; `cache uploads abandoned` counts relays open at revocation or shutdown.

### Cache validation fixture

`tools/cache-validation` runs the official Actions cache code, pinned to a
commit, in a guest. Credentials and action output stay there; it prints only
fixed outcomes and numbers. It needs self-hosted runners, so this public
repository has no workflow for it. Run one from a private repository on
isolated scale sets, for example:

```yaml
on:
  workflow_dispatch:
    inputs: {mode: {required: true}, nonce: {required: true}}
jobs:
  validate:
    strategy:
      fail-fast: false
      matrix:
        scaleset: [bivouac-cache-validation-macos, bivouac-cache-validation-windows, bivouac-cache-validation-linux]
    runs-on: '${{ matrix.scaleset }}'
    timeout-minutes: 20
    steps:
      - uses: <owner>/bivouac/tools/cache-validation@<commit>
        with: {mode: '${{ inputs.mode }}', nonce: '${{ inputs.nonce }}'}
```

Set each isolated provider's `scaleset` to its matching matrix entry. Scale-set
routing uses that single name, without a `self-hosted` or OS label array. For
REST JIT mode instead, set `[github].demand = "jit"`, give each provider a
positive `idle_pool` and an isolated label array, and use that same array in
`runs-on`, as described in "REST JIT fallback" above.

Use a separate validation home on each host (a Windows one may hold both
Windows and Linux providers), never two homes with the same controller or
root at once. Keep the provider's cache transport settings and enable the
following for `save`, `restore`, `mixed`, `outage` and `interrupt`:

```toml
[cache]
enabled = true
release_proxy = true
store_uploads = true
# Omit max_object_mb and max_gb: defaults are 2 GiB per object and 20 GiB total.
```

- `save` uploads 24 and 192 MiB archives under a fresh nonce, covering a
  single-request and a block upload. With `store_uploads`, the host must relay
  and store both, with no fallbacks. `restore` in a later job with that nonce must then hit locally twice
  with no misses; without `store_uploads`, both restores fill upstream.
- `mixed` overlaps restores with new uploads.
- `limited` requires `store_uploads = true` and a deliberately small limit:
  set `[cache].max_object_mb = 16` only for this mode. Saves and restores still
  pass, and both saves must increment the relayed-without-a-copy counter with
  no stored uploads. Disabled upload storage fails validation. Finish the
  isolated home's work with `bivouac off --wait` before changing the limit,
  then restart it to load the new value. Remove the override and restart before
  returning to normal validation with the default 2 GiB limit.
- `outage` checks release hits, then waits up to two minutes for the isolated
  controller to stop. Saves, restores and releases must still pass directly.
  Stop only the isolated controller, after confirming its process. The fixture
  publishes only a fixed stage enum in `RUNNER_TEMP/bivouac-cache-validation/stage.json`;
  `awaiting-outage` is the injection point. It contains no credentials or job
  identity, and is safe for a bounded ownership-checked host probe.
- `interrupt` requires `store_uploads`. It starts both saves through the relay
  and waits for the isolated controller to stop; stop it once the controller
  logs two `cache upload relayed` lines. At least one save must still be open
  then, and both must finish directly and restore intact.
- `images` runs on the Linux scale set only and needs `container_images = true`.
  For each of a pinned public image from ghcr.io and one from Docker Hub, it
  pulls, removes and pulls again: every blob of the pulled platform (its config
  and each layer) must go through the cache with no bypass, and the repeat must
  be all local hits. It prints each pull's time and misses. For cold
  misses, first run it against an isolated home whose cache holds neither
  image. Check the guest's `runner.log` line for Docker's setup time. On Linux
  with `container_images`, `outage` also pulls both images before the outage
  and again after it, directly.
- `fallback` expects caching disabled.
- Every mode checks release downloads through fresh signed URLs.

## Interrupted jobs and recovery

A dead VM cannot report a result, so GitHub may reject deregistration with
"job still running" until the job's own timeout ends it, about five minutes
after `timeout-minutes`. Keep an explicit workflow `timeout-minutes`; the
host's `job_timeout` cannot cancel a job whose runner is dead. Status lists
the pending registration separately and its VM capacity is already free
(see design.md, "Instance lifecycle"). Do not treat `guest gone` alone as
proof: verify no record, owned clone, or runner registration remains, then
verify queued work resumes.

Never delete instance records: that loses registration cleanup ownership.
To make admission conservative while registrations are pending, set
`budget.max_pending_cleanup = 1` and restart the daemon.

With the LaunchAgent installed and loaded, launchd restarts a SIGKILLed controller and
it adopts the live runner; a foreground controller must be restarted by hand. A replacement scale-set session can return 409 for about two minutes
until GitHub expires the dead session; the controller retries on its own.
Do not restart the controller or delete the scale set to resolve it.


## Upgrade prerequisite

The installed controller's move to rootless macOS networking is gated by
[#52](https://github.com/GomerPiles/bivouac/issues/52); the new controller
cannot adopt older clones.

Drain before deploying: finish standalone and container-pair vz guests with
the installed binary and confirm empty records and registrations. Pre-upgrade
markers without the exact provider field become foreign: never adopted or
cleaned, while running clones still consume host slots. Crosvm images from an
older helper need rebuilding with `require_prepared`; otherwise a helper-hash
mismatch uses the upload fallback.

## Cutover (owner only)

Production macOS routing moves from Tartelet to bivouac with no Tartelet
fallback. The owner performs the routing merge and retires Tartelet; agents
prepare and validate only. Prerequisites are tracked in
[#54](https://github.com/GomerPiles/bivouac/issues/54); host reboot validation
needs an owner-arranged window and login after restart when FileVault is on.
Missing checks are not passes.

1. `bivouac off --wait`; set `scaleset = "bivouac-macos"`, keeping
   `max_instances = 1` and `foreign_slots = 1` while Tartelet runs.
   `bivouac doctor --github` creates the scale set. `bivouac on`; confirm a
   `polling scale set` log and nonzero poll capacity before changing routing.
2. In each workflow, change the macOS jobs' `runs-on` from
   `[self-hosted, macOS, ARM64, tartelet]` to `bivouac-macos` and merge
   through the normal CI gate.
3. Confirm a production macOS job passes on a fresh guest, then quit Tartelet
   and remove it from login items. Keep its label and the shared App. Set
   `foreign_slots = 0` only once its VM has stopped.
4. Delete the experimental scale set once nothing references it.

If bivouac fails afterwards, `bivouac drain --wait` (or `stop --wait` when
cancelling is necessary), then `bivouac off --wait`, keeping records until
runner cleanup completes. Jobs stay queued on `bivouac-macos` while it is
repaired. Do not restore the `tartelet` labels or revoke the shared App.

## GitHub App

Both demand modes use the existing shared App; never revoke it. A dedicated
App is optional, for independent revocation:

1. Organization settings → Developer settings → GitHub Apps → New GitHub
   App. Name `gomerpiles-bivouac`. Any homepage URL. Uncheck Webhook.
2. Permissions: Organization → **Self-hosted runners: Read and write**.
   Nothing else. Installable only on this account.
3. Create, then generate a private key (downloads a `.pem`).
4. Install it on the organization, limited to the repositories that use
   bivouac. The installation ID ends the installation settings URL.
5. Note the App's **Client ID** (the `Iv1.` string on the App page).

```bash
bivouac secret set github-app-key --file ~/Downloads/<app>.private-key.pem
```

Then delete the downloaded `.pem`. On macOS the key passes once on the command
line of the system `security` tool; nothing else records it.

## Windows host

Windows providers are experimental; never point them at existing production
VMs. Use a separate checkout and `BIVOUAC_HOME` for validation. Shared cache
and login setup is in [`windows.md`](windows.md), Linux GPU guests in
[`crosvm.md`](crosvm.md). Keep production controllers and labels unchanged
until the owner approves a cutover.

### Join a pool from Windows x64

Choose `--runners windows`, `--runners linux` or `--runners both` (default).
Setup creates one scale set per selected OS with one job at a time per PC.
A shared profile can include labels for additional operating systems.
Windows-only skips the Windows Hypervisor Platform API, Linux tools and OpenSSH. Linux-only skips Windows guest
services, images and Sandbox. The default Windows
Sandbox needs no Windows image or VM host service. **Only accept trusted
jobs.** Sandbox permits access to the host and LAN. Exclude untrusted pull
requests before enrollment. Selecting Sandbox disables shared caching on this host.

1. Use an existing trusted `pool.toml` or create one with
   `bivouac setup --export-pool pool.toml` on a configured member.
   Transfer it privately. It shares GitHub App identifiers, runner group and
   routing labels. Each host gets unique set names, so workflows must target
   shared labels. Each host contacts GitHub independently. Supply the App
   PEM separately. Prefer a [distinct key per PC](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/managing-private-keys-for-github-apps)
   for independent revocation. Never copy controller state.
2. Extract the [Windows release ZIP](../README.md#windows-x64-setup) to a private folder such as
   `%LOCALAPPDATA%\bivouac-bin` on each PC. Keep the `bivouac-runtime` folder
   and companion files beside the CLI. `setup --check-runtime` verifies
   these files offline without creating a home or starting a guest.
   Setup requires a private local home. If using `BIVOUAC_HOME`, choose a
   dedicated directory inside your profile away from shared folders and links.
   From the extracted folder in a normal PowerShell window run
   `.\bivouac.exe setup --pool PATH` with the path to the pool file.
   Add `--plan` for a read-only preview. Flags skip matching questions.
3. Choose the runner operating systems. For Windows, choose Sandbox or [HCS](#hcs-setup).
   If setup cannot confirm firmware virtualization, follow its UEFI
   instructions and check AMD SVM Mode or
   Intel VT-x. Review Windows changes before approving elevation. Restart
   if prompted and repeat the command. If `wsb.exe` remains unavailable,
   update Windows Sandbox in Microsoft Store and check its app execution alias.
4. For Linux, accept Ubuntu for a fresh CI guest or select [existing inputs](#linux-setup-inputs).
   Two sequential cold boots check readiness, unique machine
   IDs and SSH host keys. For Sandbox, Enter approves the pinned runner
   download. An offline guest checks desktop access, hardware D3D12,
   encrypted delivery and listener startup.
5. Choose [auto-pause](#auto-pause-while-using-the-host) on a shared PC or
   leave it off on a dedicated runner. Supply the App PEM path to save locally.
   Job trust, saving, enrollment, login startup and accepting jobs each default to no. Rerun setup with
   CI off and the manager stopped to resume an unchanged saved configuration.

Use `setup --check-sandbox` with an empty Sandbox slot to test Windows
alone. Keep the interactive Windows session signed in for Sandbox CI.

Setup minimizes the Sandbox window by default. Restore it from the taskbar
during a job. Choose `--sandbox-window hidden` for a dedicated PC or
`--sandbox-window visible` for troubleshooting. Windows may briefly show the
window during startup or shutdown. To change the setting later, edit
`window` under `[providers.windows.winsandbox]` in `config.toml` and run
`bivouac restart`. Try a mode once with
`bivouac setup --check-sandbox --sandbox-window visible`.

### Check a Windows pool member

Run `setup --plan --pool .\pool.toml` on a configured PC to compare the
App settings, runner group and selected labels without contacting GitHub
or stopping jobs. Use `status` for jobs, `runner status` for Actions runners
and `update status` for the host CLI. [Update](#run-with-optional-login-startup)
one PC at a time and check `doctor` before moving to the next.

### Linux setup inputs

Use `setup --check-linux` to prepare and test Linux without GitHub credentials.
Only use trusted inputs. Setup executes the supplied runtime.
Use `setup --plan` to check current memory headroom. Ubuntu preparation
uses 2–4 GiB and reserves 5 GiB of available physical memory for Windows.
If setup reports memory pressure, close other applications and retry.

- **Ubuntu** (default) downloads a pinned Ubuntu Server 24.04 LTS amd64
  cloud image, kernel and initrd. It provisions Git, build tools, Docker,
  graphics and an unregistered runner on a disposable clone. Setup creates
  the guest SSH key locally. Allow 24 GiB for the expanded root, space for
  capture and [guest storage](crosvm.md), and public internet access.
  Run `setup --check-linux --linux ubuntu` from the release ZIP.
  For a separate runtime supply `--linux-runtime DIR --runtime-sha256 HASH`
  with the directory containing `runtime` and `qemu` and the digest from
  its builder. The release ZIP places these under `bivouac-runtime/<digest>`.
- **Custom cloud image** uses `--linux-cloud cloud.json`. Supply a trusted
  JSON object with `Disk`, `Kernel`, `Initrd` (absolute local paths or
  plain HTTPS URLs), `DiskSHA256`, `KernelSHA256` and `InitrdSHA256`.
  Use the same Ubuntu version and architecture, standalone QCOW2 up to
  24 GiB, root on vda1, cloud-init NoCloud, OpenSSH and matching boot files.
- **Paired export** combines `--export-pool pool.toml` with
  `--pack-linux bivouac-linux.zip` on a host with a prepared image.
  For a credential-free generic disk safe to share in full, add
  `--prepare-linux` while CI is off and the manager is stopped.
  Setup discovers the ZIP beside the profile and verifies its digest.
  Provide the matching guest SSH key separately with `--ssh-key PATH`.
- For a separate ZIP, run `setup --pack-linux bivouac-linux.zip` on the
  source host. Supply `--linux PATH --linux-sha256 HASH` using the hash from
  that host. An HTTPS URL without credentials, query or fragment also works.
  Allow space for the ZIP, expanded disk and [guest storage](crosvm.md).
- To build locally, type `build` at the Linux prompt or pass
  `--linux-source native-options.json`. Supply a credential-free bootable
  [generic source and patched runtime](crosvm.md#prepared-images).
  Setup prepares a disposable overlay, sanitizes it and captures a raw
  disk after clean shutdown. Allow space for one additional full disk.
  This path requires a working guest with GPU and runner prerequisites.
- For existing local files, use `--linux prepared-options.json` (disk size
  check only) or a trusted `bivouac-linux.json`. To create that manifest,
  run `setup --export-linux DIR` with all image inputs under one directory
  and the SSH key elsewhere. Transfer only the manifest and listed files
  at their relative paths. Native and prepared options accept `--linux-user`
  and `--linux-helper`. A ZIP or portable manifest supplies both.

### HCS setup

Prefer HCS for dedicated Windows CI, guarded networking and preinstalled
tools. All providers require trusted jobs. See
[untrusted workflow readiness](https://github.com/GomerPiles/bivouac/issues/67).
Preview with `setup --plan --windows hcs`. Setup selects the sole compatible
image on a running VM host. With several choices use `--windows-image NAME`.

For a new service, bring trusted [factory output](#direct-hcs-image-factory).
On a 16 GiB host use an image built elsewhere. The default factory requires
18 GiB available. As administrator, stage `disk.vhdx` and `manifest.json`
in a local directory with administrator-only write access. Pass the absolute
directory to `setup --hcs-image-dir DIR` or choose it when prompted.
Automatic discovery checks `%ProgramFiles%\bivouac\vmhost\images` first,
then its sibling `incoming`. Allow room for the copy plus 5 GiB. Approve
installation under the same account running setup.

### Unattended Windows setup

Use a normal signed-in session on a prepared host. `--non-interactive`
never reads stdin or requests elevation. Use interactive setup for missing
Windows features or VM host installation. From the release ZIP,
this saves a trusted Sandbox configuration locally.

```powershell
.\bivouac.exe setup --non-interactive --pool .\pool.toml `
  --trust-sandbox --download-runner --linux ubuntu `
  --app-key-file D:\Keys\app.pem --save
```

For Windows alone add `--runners windows` and omit `--linux ubuntu`.
For Linux alone add `--runners linux` and omit `--trust-sandbox --download-runner`.
Add `--auto-pause` to pause intake while using the PC.
Add `--enroll` to create or verify the selected scale sets. For a dedicated
host, also add `--start-at-login` and, once routing is verified,
`--accept-jobs`. To enroll an unchanged saved Sandbox setup later, use
`setup --non-interactive --trust-sandbox --enroll` with CI off and the
manager stopped. Omit first-install paths on resume.

For HCS, replace `--trust-sandbox --download-runner` with `--windows hcs`.
Use `--start-vmhost` to allow starting a stopped service. See
`setup --help` for all flags.

### Windows background controls

Run these commands from a normal desktop terminal in the configured
home. Choose startup at sign-in in setup or run `bivouac install` later.
Use `bivouac uninstall` to remove login startup.

| Command | Effect |
| --- | --- |
| `bivouac start` | Launch or resume the manager and accept jobs. |
| `bivouac shutdown` | Stop intake, wait for current jobs and exit. |
| `bivouac shutdown --force` | Request cancellation immediately, wait for owned guest cleanup and exit. |
| `bivouac restart` | Finish current jobs, exit, then resume intake. |
| `bivouac status` | Inspect the manager and jobs. |

Shutdown leaves CI off across sign-ins until you start it again. Graceful
shutdown has no time limit. A concurrent `start` waits for shutdown and
guest cleanup. Use `shutdown --force` to cancel jobs during that wait.
These commands affect Bivouac only.

### Portable operation

Copy [`Control.ps1`](../tools/windows/Control.ps1)
into the home beside a `portable.json` naming the immutable CLI and its
SHA-256:

```json
{"binary":"bin\\bivouac-validated.exe","sha256":"<64 hexadecimal digits>"}
```

Run it with PowerShell 7 and `-Action On`, `Off`, `Drain`, `Stop` or `Status`.
`On` checks prerequisites, writes the mode and starts a hidden manager when
absent. Start an absent manager from the ordinary desktop shortcut or the
installed login task: an IDE or agent terminal's process job would kill it, so
the launcher refuses that context. Never stop CI by restarting a development
app; use Off and wait for owned-guest cleanup. After an unexpected controller
loss, status snapshots are historical: check native inventory, and restore
runtime prerequisites before recovery.

Liveness comes from the kernel lock, not PIDs; the launcher archives a stale
PID hint only after proving the lock free.

For a combined Windows and Linux JIT home, use a host budget of at least two
with one idle runner per provider, adding existing workflow labels to each
provider beside its `bivouac-` label. Finish with empty controller and native
journals before changing labels, demand mode or controller ownership, and never
run two homes with the same controller or root.

`secret set/check/delete` uses the current user's Credential Manager (values
1–2,560 bytes); run any login item as the same user.
`BIVOUAC_WINDOWS_CREDENTIAL_TEST=1 go test ./internal/secret` round-trips a
random synthetic item.

## Direct HCS VM host

The VM host is the elevated half of the `hcs` provider: an optional service,
installed once by an administrator, or an elevated foreground process with one
UAC prompt per start. Start the compute and network services (`vmcompute`
and `hns`). GPU guests also need Hyper-V Virtual Machine Management (`vmms`)
and Windows PowerShell for WMI. Use administrator-protected directories under
`%ProgramFiles%\bivouac\vmhost` (binary, configuration, journal root, images)
and `%ProgramFiles%\bivouac\image-factory`.

1. Place `bivouac.exe` in `%ProgramFiles%\bivouac\vmhost`; the service runs it
   as SYSTEM, so the ordinary user must not be able to replace it.
2. Write `vmhost.json` beside it. Images must be administrator-protected (the
   factory publishes them so):

   ```json
   {
     "root": "C:\\Program Files\\bivouac\\vmhost\\root",
     "controller": "host-1",
     "accounts": ["<the manager user's SID, from whoami /user>"],
     "images": {"windows": "C:\\Program Files\\bivouac\\vmhost\\images\\<build ID>\\disk.vhdx"},
     "max_instances": 2,
     "max_cpu": 8,
     "max_memory_mb": 16384
   }
   ```

3. Elevated, install the service or run in the foreground:

   ```powershell
   & "$env:ProgramFiles\bivouac\vmhost\bivouac.exe" vmhost install --config "$env:ProgramFiles\bivouac\vmhost\vmhost.json"
   & "$env:ProgramFiles\bivouac\vmhost\bivouac.exe" vmhost run --config "$env:ProgramFiles\bivouac\vmhost\vmhost.json"
   ```

   Installation registers a manual-start service that restarts after a crash.
   A stopped service's binary can be replaced in place; to move it, stop,
   `vmhost uninstall`, and install from the new place.
4. From the ordinary account, `bivouac on` starts the service and
   `bivouac off` stops it once no caller holds guest reservations. A manual
   `bivouac vmhost stop` destroys the service's guests, and while CI is On the
   daemon restarts the service, so for manual lab use run `vmhost run` in the
   foreground or leave the daemon off.
5. To remove it, stop it, then run `bivouac vmhost uninstall` elevated.

The service logs to `vmhost.log` in its root. If Off cannot prove the VM host
empty, it logs why and the daemon still exits; once safe, settle the host with
`bivouac vmhost stop`.

The provider names one of the VM host's images; `guest_name` and `guest_user`
come from the image build's output:

```toml
[providers.windows]
type = "hcs"
labels = ["self-hosted", "Windows", "X64", "bivouac-windows-hcs"]
idle_pool = 1

[providers.windows.hcs]
experimental = true
image = "windows"
guest_name = "<image computer name>"
guest_user = "ciuser"
cpu = 4
memory_gb = 8
gpu = true
runner_dir = 'C:\actions-runner'
```

`bivouac doctor` checks the VM host serves this image within its limits. With
caching, `listen` and `guest_host` must stay literal loopback (the Windows
defaults).

GPU guests automatically use the highest-ranked partitionable adapter in
Windows' high-performance order. If Windows cannot rank any of them, the
first interface in sorted order wins. Guests can share one GPU while HCS
can allocate partitions. Bivouac does not balance load across GPUs.

To pin a GPU, set `gpu_interface` in the protected `vmhost.json` and image
factory JSON. Run this in elevated PowerShell to list the eligible interfaces.

```powershell
Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_PartitionableGpu |
    ForEach-Object { ConvertTo-Json -InputObject $_.Name }
```

Use the entire quoted value. An unavailable pin blocks GPU creation.
Remove the setting to restore automatic selection. After editing `vmhost.json`,
use `bivouac off --wait`, confirm the service has stopped, then `bivouac on`.
Run `bivouac doctor` to check selection through the running service.

If `bivouac status` reports only software adapters, check the selected GPU
and the image's display driver. Retry delays double from 1 minute to 15 minutes
and reset on successful hardware proof or provider reactivation. Status
shows the next eligible time.
For a read-only inventory check, set `BIVOUAC_GPU_INVENTORY_TEST=1` and run
`go test -count=1 -run '^TestNativeGPUInventory$' ./internal/hcs`. Use
`BIVOUAC_LAB_GPU_INTERFACE` for the raw name in this check and the HCS labs.

For an end-to-end check, use a separate home with REST JIT demand, one
isolated label, `idle_pool = 1` and `max_instances = 1`. Run
`bivouac on --wait`, push a throwaway workflow on an orphan branch twice and
confirm the second job gets a fresh guest, then `bivouac off --wait`. Delete
the branch and its runs, and confirm no guest switch adapter remains before
turning production CI On.

**Readiness timings:** each WaitReady logs `hcs readiness timings`. `*_ms`
fields are host-monotonic step durations and `*_since_create_ms` milestones
from Create (absent after adoption); an absent field means the step did not
run. `wait_ready_total_ms` covers the whole call, `agent_dial_retries` counts
failed dials, `clock_skew_ms` is guest minus host UTC after correction, and
`failure_step` names the failed stage. `hcs launch timings` covers cache setup,
JIT delivery and process start; `hcs listening timings` records
`jit_to_listening_ms` once, including poll latency. Do not add milestones to
durations. Compare interleaved cold boots at equal resources and quiet load.

Adoption reconnects over HvSocket with no host-key file. The previous
provider's host-key files under the state directory's `hcs\<provider>` folder
are left for rollback; delete them by hand once rollback is no longer needed.

### Automatic GPU image refresh

Set `"gpu_driver_cache": true` in `vmhost.json`, enabled through the
coordinated cutover below. Keep `images.windows` on the factory base with its
adjacent manifest. Generations live under `<root>\gpu-images`; readiness
timings report `gpu_proof`. Cold preparation needs two copies of the driver
payload plus 5 GiB free. The VM host automatically prunes older unused
published generations beyond the newest two per base while keeping any parent
referenced by retained guests. Failed workspaces (`bivouac-gpu-*`, keeping a
numeric `failure.json`) are never auto-deleted; with the service stopped,
inspect or clean them elevated via `bivouac vmhost gpu-cache --config FILE`
and `--prune --include-failed`.

### Coordinated HCS cutover and rollback

Production runs the previous HCS runtime; contract-2 images need the matching
manager and VM host ([#59](https://github.com/GomerPiles/bivouac/issues/59)).
Doctor and activation refuse an image whose `windows_contract` differs. With CI
Off (`bivouac off --wait`), confirm no HCS guests or reservations remain, stop
the empty VM host service, switch manager binary, VM host binary and image
together, and check doctor and activation before enabling CI. Never replace a
running binary or erase ownership journals. Rollback is the previous three
together. This procedure authorizes neither a cutover nor a live run.

## Direct HCS image factory

`bivouac image build --config FILE` builds an agent image for `hcs` from a
SHA-256-pinned Windows ISO; `bivouac image inspect --config FILE` inventories
the ISO as JSON without mounts, disks or HCS. Both run elevated in the
foreground and touch neither the VM host service nor CI mode. Builds need the
owner's live-validation approval.

1. Write the configuration in an administrator-protected directory:

   ```json
   {
     "iso": "D:\\ISOs\\Windows.iso",
     "iso_sha256": "<64 hexadecimal digits>",
     "edition_id": "Professional",
     "disk_gb": 127,
     "guest_user": "ciuser",
     "image_root": "<protected parent>\\Images",
     "render_probe": {"source": "<path>", "sha256": "<hash>"},
     "setup_assets": [{"name": "RUNNER.ZIP", "source": "D:\\Assets\\runner.zip", "sha256": "<hash>"}],
     "drivers": ["C:\\Windows\\System32\\DriverStore\\FileRepository\\<GPU driver dir>"]
   }
   ```

   - `RUNNER.ZIP` (the only setup asset) and the render probe are required.
   - Optional `drivers` names up to eight host FileRepository directories;
     omitted, the active display packages are discovered. Rebuild after host
     driver changes unless the VM host's `gpu_driver_cache` is enabled.
   - Optional `tools` lists catalog names. The factory installs selected tools
     in this order: `zstd` (BSD-3-Clause or GPL-2.0-only), `git` (GPL-2.0-only
     and bundled licenses), `powershell` (MIT), `vs-buildtools` (Microsoft
     Visual Studio Build Tools terms). The protected `.tools` cache under
     `image_root` persists across builds. VS acquisition requires host access
     to Microsoft's layout endpoints. Keep `image_root` under about 50
     characters: the layout path must stay under the installer’s 80-character
     limit. With tools, `timeout_seconds` must cover 1800 s plus each tool’s
     install budget (the default does).
   - `edition_id` defaults to `Professional`; `image_index` overrides it.
     Exactly one matching x64 Client image is required (N editions have their
     own EditionIDs).
   - `disk_gb` defaults to 127 (64–256); the ISO may be at most 32 GiB, and
     the image's TOTALBYTES plus 4 GiB and selected tools must fit the disk.
     Admission reserves 24 GiB for Build Tools and 1 GiB per other tool.
     `cpu` (default 4) and `memory_mb` (8192) size the build guest.
     `timeout_seconds` bounds HCS start and all guest setup phases. Omit it
     to use the base 1800 seconds plus the selected installer deadlines
     (4020 seconds with all four tools).
   - `defender` is `exclusions-tamper` (default) or `exclusions`; see
     design.md's image factory section. The manifest records the offline
     write and live Tamper Protection state for comparing the two.
   - Keep `image_root` outside ISO and instance trees. Free space must cover
     the ISO plus three times 125% of the image's TOTALBYTES and tool
     reserves plus 10 GiB. VS layout acquisition requires 16 GiB free at
     acquisition. Tools add a temporary read-only NTFS VHDX sized from
     the payloads, with 512 MiB for filesystem overhead and copy slack (at most 33 GiB).
   - The runtime host's Secure Boot template must trust Windows UEFI CA 2023
     for images that select the 2023 boot manager.
2. Before a live build, compare `bcdedit /enum firmware` entry counts and
   identifier sets before and after ESP and store preparation, in memory;
   record only that they are unchanged, never the raw enumeration.
3. Inspect, then build, from an elevated shell:

   ```text
   bivouac image inspect --config "<protected parent>\image-factory.json"
   bivouac image build --config "<protected parent>\image-factory.json"
   ```

   Admission waits for the guest's memory plus 10 GiB available and 8 GiB
   commit headroom, and the build cancels below 6 GiB available or 2 GiB
   headroom. A Group Policy
   execution policy can stop the factory's scripts.
4. The result is `<image_root>\<build ID>\disk.vhdx` with `manifest.json`
   written last. Point `vmhost.json` at the disk and set the provider's
   `guest_name` and `guest_user` from the output. A published directory is
   never reused.
5. Failed builds report a numeric step and, for bad guest output, numeric
   shape facts only (the codes are defined in `internal/imagefactory`). Build
   records stay in `<image_root>\.builds` and journal each setup phase with
   its elapsed time, plus the guest checkpoint's last phase and failed step
   from offline inspection. If cleanup cannot confirm guest
   absence or disk detach, it keeps the workspace; settle it later, elevated:

   ```text
   bivouac image cleanup --config "<protected parent>\image-factory.json" --build <build ID>
   ```

   Cleanup refuses a running build or surviving host worker and never removes
   a published image. The worker job covers helper, DISM and BCDEdit
   processes, not WMI or storage-service operations, which may still be in
   flight after cancellation. `image build --retain-failed` keeps a failed workspace
   for offline inspection; it holds the setup ISO and answer files with the
   build-time guest password, so keep it administrator-only and clean it
   promptly.

## Direct HCS lab batch

`TestLabBatch` in `internal/vmhost` cold-boots disposable guests from a
prepared image through the direct HCS code: a baseline guest (2 CPU, 4 GiB),
lazily committed memory, a flattened parent, and two production-sized guests
(4 CPU, 8 GiB). Each run proves the agent and the image's desktop validation:
an unelevated child is refused the ungranted service, guest-loopback HvSocket
is refused, task and ACL facts match, and a probe started through the runner
task and its grandchild survive both an agent task cycle and an agent process
cycle. The task cycle checks agent survival after `schtasks /End`, then kills
the verified agent payload before `/Run`. Every desktop run requires one
primary display on Hyper-V video and a probe window that takes focus and
receives SendInput.
`-lab.only` takes a comma-separated list of run labels and runs only those;
`failed-start`, which runs only when named, attempts to start a guest with a
missing second disk, which HCS refuses, and checks cleanup.

The batch attaches no network adapter and touches no other compute system, so
production CI may keep running. Each boot waits for the guest's memory plus
10 GiB available and 8 GiB commit headroom, and cancels below 6 GiB or 2 GiB.
Use this factory's image and manifest pins, new `-lab.root`,
`-lab.flatten-dir` and `-lab.results` paths under an administrator-protected
parent, never the installed VM host, production images or a controller home.
Build unelevated, launch once through UAC:

```powershell
go test -c -tags integration -o bin\lab\vmhost-lab.test.exe .\internal\vmhost
Start-Process -Verb RunAs -FilePath bin\lab\vmhost-lab.test.exe -ArgumentList @(
  '-test.run=^TestLabBatch$', '-test.timeout=90m',
  '"-lab.root=<protected parent>\VMHost"', '"-lab.flatten-dir=<protected parent>\VMHost-Images"',
  '"-lab.results=<user path>\lab-results.jsonl"', '"-lab.image=<prepared image>.vhdx"',
  '-lab.image-sha256=<hash>', '-lab.guest-name=<computer name>', '-lab.guest-user=<user>',
  '-lab.probe-sha256=<hash>', '-lab.validation-sha256=<hash>', '-lab.autologon-sha256=<hash>')
```

Set `BIVOUAC_LAB_GPU_DRIVER_CACHE=1` in the lab process to boot through a
GPU image generation derived from the current host drivers.

Results are JSON lines (start, image verification, one per run, end) holding
only numbers and fixed vocabulary. If a run retains storage, the batch stops;
rerun the VM host's `Recover` on the same directory, and never delete it by
hand while a guest may exist.

## Direct HCS timing lab

`TestLabTiming` in `internal/vmhost` boots sequential 4 CPU, 8 GiB GPU
clones without a NIC from a factory image and reports boot-to-desktop
timing, activity samples and disk growth as JSON lines. Follow the lab
batch's isolation and elevation rules, with a fresh lab root and results
file per batch:

```powershell
go test -tags integration ./internal/vmhost -run '^TestLabTiming$' -count=1 -timeout 2h -args -lab.timing-runs 5 -lab.root $LabRoot -lab.results $Results -lab.image $Image -lab.image-sha256 $ImageSHA256
```

`-lab.timing-defender-workload` adds a fixed small-file, extract and compile
workload. `internal/vmhost/testdata/measure-windows-boot.ps1` (PowerShell 5.1
`-File`, optional `-DefenderWorkload`) takes the same measurements inside
another guest for comparison.

## Direct HCS network lab batch

`TestLabNetworkBatch` in `internal/provider/hcsvm` runs the real VM host in the
test process and drives it through the `hcs` provider. Each run is a
production-sized cold boot with an isolated network: the guest must reach
public DNS, HTTPS, TCP and UDP DNS and must not reach its gateway's DNS proxy,
public IPv6, or host listeners on the gateway, LAN source address and switch
IPv6 link-local (each listener proves the host can reach it). The guest must
survive two guard intervals, and deletion must leave no guest, reservation or
switch adapter. Without a layer-removed control, a refused host listener could
also be the host firewall; the gateway's DNS proxy is the stronger check.
Sibling-guest denial is outside this batch; remaining isolation gates are in
[#60](https://github.com/GomerPiles/bivouac/issues/60).

**Windows CI must be drained first**, and host resources reserved; each guest
adds a switch and host vEthernet adapter. If Windows offers to allow the test
binary through the firewall, choose Cancel.

1. Turn Windows CI Off (`Control.ps1 -Action Off` or `bivouac off --wait`) and
   wait until no Windows guest remains.
2. Build unelevated:

   ```powershell
   go build -o bin\lab\bivouac.exe .\cmd\bivouac
   go test -c -tags integration -o bin\lab\hcs-network-lab.test.exe .\internal\provider\hcsvm
   ```

3. Launch once through UAC with a matching image and pins. The lab root must
   not exist yet. Add `-lab.runner-archive` and `-lab.runner-sha256` if the
   image has no runner, and `-lab.peer=<ip:port>` for an owner-controlled
   private peer.

   ```powershell
   Start-Process -Verb RunAs -FilePath bin\lab\hcs-network-lab.test.exe -ArgumentList @(
     '-test.run=^TestLabNetworkBatch$', '-test.timeout=60m', '-lab.windows-ci-drained',
     '"-lab.root=<protected parent>\VMHost-Network"',
     '"-lab.results=<user path>\network-results.jsonl"',
     '"-lab.image=<prepared image>.vhdx"', '-lab.image-sha256=<hash>',
     '-lab.guest-name=<computer name>', '-lab.guest-user=<user>',
     "`"-lab.helper=$PWD\bin\lab\bivouac.exe`"")
   ```

4. Turn CI On from its desktop shortcut and watch the first guest become
   ready.

If a run retains a guest, the batch stops. Relaunch with
`-lab.recover-root=<that root>` and a new `-lab.root`; it settles the old root
first and refuses to boot while a guest or network remains. Never delete a
lab root by hand while a guest may exist.
