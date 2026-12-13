//go:build windows

package imagefactory

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/guestagent"
)

const (
	fixtureAgentDisconnect = -1
	fixtureAgentRefusal    = -2
)

func factoryFrame(r io.Reader) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n > 65536 {
		return 0, nil, errors.New("fixture frame bound")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return h[0], b, err
}
func sendFactoryFrame(w io.Writer, kind byte, b []byte) error {
	h := []byte{kind}
	h = binary.BigEndian.AppendUint32(h, uint32(len(b))) // #nosec G115 -- bounded fixture bytes.
	if _, err := w.Write(h); err != nil {
		return err
	}
	_, err := w.Write(b)
	return err
}

// Speak the real framed protocol without executing any guest commands.
func fakeFactoryAgent(respond func([]string, []byte) ([]byte, int)) guestagent.Dialer {
	return fakeFactoryAgentFrames(respond, 32768, 0)
}

func fakeFactoryAgentFrames(respond func([]string, []byte) ([]byte, int), frameSize, writeSize int) guestagent.Dialer {
	return func(context.Context) (net.Conn, error) {
		host, guest := net.Pipe()
		go func() {
			defer func() { _ = guest.Close() }()
			kind, p, err := factoryFrame(guest)
			if err != nil || kind != 'R' {
				return
			}
			var request struct {
				V     int
				Argv  []string
				Stdin bool
			}
			if json.Unmarshal(p, &request) != nil || request.V != guestagent.Version {
				return
			}
			var input []byte
			if request.Stdin {
				for {
					kind, p, err = factoryFrame(guest)
					if err != nil || kind != 'I' {
						return
					}
					if len(p) == 0 {
						break
					}
					input = append(input, p...)
					if len(input) > 65536 {
						return
					}
				}
			}
			output, code := respond(request.Argv, input)
			if code == fixtureAgentRefusal {
				_ = sendFactoryFrame(guest, 'F', output)
				return
			}
			var wire bytes.Buffer
			for len(output) > 0 {
				n := min(len(output), frameSize)
				if sendFactoryFrame(&wire, 'O', output[:n]) != nil {
					return
				}
				output = output[n:]
			}
			if code == fixtureAgentDisconnect {
				_, _ = guest.Write(wire.Bytes())
				return
			}
			if sendFactoryFrame(&wire, 'E', []byte("guest-private-output")) != nil {
				return
			}
			status := binary.BigEndian.AppendUint32(nil, uint32(int32(code))) // #nosec G115 -- fixture signed Windows exit codes, encoded as two's complement.
			if sendFactoryFrame(&wire, 'X', status) != nil {
				return
			}
			if writeSize <= 0 {
				_, _ = guest.Write(wire.Bytes())
				return
			}
			for wire.Len() > 0 {
				if _, err := guest.Write(wire.Next(min(writeSize, wire.Len()))); err != nil {
					return
				}
			}
		}()
		return host, nil
	}
}

// answerInstallation lets a preparation fake pass the installation self-test
// with valid facts and hands every other command to respond.
func answerInstallation(respond func([]string, []byte) ([]byte, int)) func([]string, []byte) ([]byte, int) {
	return func(argv []string, input []byte) ([]byte, int) {
		if slices.Equal(argv, []string{guestagent.WindowsPath, "guest-agent", "selftest", "inspect"}) {
			task := guestagent.TaskFacts{TaskSystem: true, TaskHighest: true, TaskAction: true, TaskPriority: 4, TaskPolicy: true, TaskSecurity: true}
			b, _ := json.Marshal(guestagent.InstallationFacts{AutologonAccountMatches: true, AgentTask: task, OwnerTrusted: true, ACLProtected: true, ACLExpected: true, RunnerTask: task})
			return b, 0
		}
		return respond(argv, input)
	}
}

func TestFactoryAgentConversation(t *testing.T) {
	var stages []string
	r := &record{Name: "bivouac-aaaaaaa", ToolsDiskGUID: "{11111111-1111-1111-1111-111111111111}", Manifest: Manifest{ProbeSHA256: strings.Repeat("a", 64), ValidationSHA256: strings.Repeat("b", 64), AutologonSHA256: strings.Repeat("c", 64), Defender: defenderTamper, OfflineTamperWritten: true}}
	first := setupCheckpoint{Phase: "firstlogon", Boot: fixtureFirstLogonBoot, SpecializeBoot: fixtureSpecializeBoot, Steps: map[string]int64{"specialize": 3, "firstlogon": 3}}
	zero := uint32(0)
	settled := setupCheckpoint{Phase: "settle-reboot", Boot: fixtureSettledBoot, SpecializeBoot: fixtureSpecializeBoot, RebootFrom: fixtureFirstLogonBoot, Reboots: 1, ServicingBefore: &zero, ServicingAfter: &zero}
	var installed []toolOutcome
	dial := fakeFactoryAgent(func(argv []string, input []byte) ([]byte, int) {
		if slices.Equal(argv, []string{guestagent.WindowsPath, "version"}) {
			stages = append(stages, "proof")
			return []byte("version"), 0
		}
		if slices.Equal(argv, []string{guestagent.WindowsPath, "guest-agent", "selftest", "inspect"}) {
			stages = append(stages, "installation")
			task := guestagent.TaskFacts{TaskSystem: true, TaskHighest: true, TaskAction: true, TaskPriority: 4, TaskPolicy: true, TaskSecurity: true}
			f := guestagent.InstallationFacts{AutologonAccountMatches: true, AgentTask: task, OwnerTrusted: true, ACLProtected: true, ACLExpected: true, RunnerTask: task}
			b, _ := json.Marshal(f)
			return b, 0
		}
		want := []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodedPowerShell(guestBootstrap)}
		if !slices.Equal(argv, want) || len(input) < 4 || int(binary.LittleEndian.Uint32(input)) != len(input)-4 {
			return nil, 18
		}
		var payload struct {
			Script string
			Data   map[string]any
		}
		if json.Unmarshal(input[4:], &payload) != nil {
			return nil, 18
		}
		switch {
		case payload.Script == setupPolicyEntry || payload.Script == setupQuiescenceEntry:
			action, _ := payload.Data["action"].(string)
			stages = append(stages, action)
			cp := first
			facts := policyObservation{
				Defender:   &defenderObservation{Requested: &defenderRequested{}, Effective: &defenderEffective{}, FixedVolumes: 1, Exclusions: []exclusionObservation{{RootListed: true, Excluded: true}}},
				Background: &backgroundObservation{SearchStopped: true, SearchDisabled: true, HighPerformance: true, UTC: true},
			}
			protected, live := false, uint32(4)
			if action == "quiescence" {
				cp = settled
				facts.Quiet = &quiescenceObservation{CacheBytes: 4096, FirstMS: 2300, WarmMS: 400}
				protected, live = true, 5
			}
			facts.Defender.TamperProtected, facts.Defender.TamperDWORD = &protected, &live
			if payload.Data["boot"] != cp.Boot || payload.Data["defender"] != defenderTamper || payload.Data["offline_tamper_written"] != true || payload.Data["tools_disk_guid"] != r.ToolsDiskGUID {
				return nil, 40
			}
			cp.Phase, cp.Steps = action, map[string]int64{action: 1}
			b, _ := json.Marshal(map[string]any{"checkpoint": cp, "facts": facts})
			return b, 0
		case payload.Script == setupEntry:
			action, _ := payload.Data["action"].(string)
			stages = append(stages, action)
			switch action {
			case "firstlogon":
				b, _ := json.Marshal(first)
				return b, 0
			case "install-tool":
				if payload.Data["tools_disk_guid"] != r.ToolsDiskGUID {
					return nil, 67
				}
				plan, _ := payload.Data["tool"].(map[string]any)
				name, _ := plan["name"].(string)
				stages[len(stages)-1] += "/" + name
				code := 0
				if name == "powershell" {
					code = 3010
				}
				installed = append(installed, toolOutcome{Name: name, ExitCode: code, RebootRequested: code == 3010})
				cp := first
				cp.Phase, cp.ToolResults = "policy", installed
				b, _ := json.Marshal(cp)
				return b, 0
			case "tools":
				cp := first
				cp.Phase, cp.Steps, cp.ToolResults = "tools", map[string]int64{"tools": 1}, installed
				settled.ToolResults = installed
				b, _ := json.Marshal(cp)
				return b, 0
			case "reboot":
				return []byte("settle-reboot-scheduled"), 0
			case "boot":
				return []byte(fixtureSettledBoot), 0
			case "settled":
				if payload.Data["boot"] != fixtureSettledBoot {
					return nil, 45
				}
				b, _ := json.Marshal(settled)
				return b, 0
			case "validated":
				cp := settled
				cp.Phase = "validate"
				b, _ := json.Marshal(cp)
				return b, 0
			case "shutdown":
				if payload.Data["boot"] != fixtureSettledBoot {
					return nil, 40
				}
				return []byte("shutdown-scheduled"), 0
			}
			return nil, 18
		case payload.Script == validateEntry:
			stages = append(stages, "validate")
			if payload.Data["require_setup"] != true || payload.Data["script_sha256"] != r.Manifest.ValidationSHA256 {
				return nil, 14
			}
			return []byte(`{"ssh_server_absent":true,"secure_boot":true,"tpm_present":true,"tpm_ready":true,"guest_ready":true,"desktop_ready":true,"hardware_d3d11":true,"presented":true,"pixel_readback":true,"stage":7,"hresult":0,"vendor_id":4098,"device_id":1,"adapter_count":2,"hardware_adapter_count":1,"gpu_device_diagnostics_valid":true,"display_device_count":2,"virtual_render_device_count":1,"virtual_render_problem_code":0,"topology_valid":true,"active_display_count":1,"primary_display_count":1,"primary_width":1024,"primary_height":768,"virtual_equals_primary":true,"primary_adapter_kind":1,"hyperv_video_enabled":true,"hyperv_video_started":true}`), 0
		case payload.Script == sanitizeEntry:
			stages = append(stages, "sanitize")
			if payload.Data["boot"] != fixtureSettledBoot {
				return nil, 40
			}
			return []byte("sanitized"), 0
		case strings.Contains(payload.Script, "hcs-runner-check.ps1"):
			stages = append(stages, "runner")
			return []byte("2.300.0"), 0
		default:
			return nil, 18
		}
	})
	config := testConfig()
	config.Defender = defenderTamper
	config.Tools = []string{"powershell", "zstd"}
	session := guestSetupSession{record: r, config: config, dial: dial, bootStart: time.Now(), save: func() error { return nil }}
	if err := session.prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	wait := func(name string, budget time.Duration) func(context.Context) error {
		return func(ctx context.Context) error {
			stages = append(stages, name)
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > budget || time.Until(deadline) < budget-time.Second {
				return errors.New("wrong shutdown stage deadline")
			}
			return nil
		}
	}
	if err := session.shutdown(t.Context(), wait("exit", shutdownExitBudget), wait("absence", shutdownAbsentBudget)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(stages, []string{"proof", "firstlogon", "policy", "install-tool/zstd", "install-tool/powershell", "tools", "reboot", "boot", "settled", "quiescence", "installation", "validate", "runner", "validated", "installation", "sanitize", "shutdown", "exit", "absence"}) || r.Phase != "shutdown" || r.Manifest.Topology == nil || r.Manifest.RunnerVersion != "2.300.0" || !r.Manifest.AutologonAccountMatches {
		t.Fatal("wrong factory conversation")
	}
	if _, ok := r.Manifest.PhaseMS["policy"]; !ok {
		t.Fatal("policy phase timing missing")
	}
	if _, ok := r.Manifest.PhaseMS["quiescence"]; !ok || r.Manifest.Quiescence.Quiet.WarmMS != 400 || r.Manifest.Policy.Defender.uncovered() != 0 {
		t.Fatal("policy or quiescence facts missing")
	}
	before, after := r.Manifest.Policy.Defender, r.Manifest.Quiescence.Defender
	reenabled := r.Manifest.TamperReenabledAfterSettle
	if !r.Manifest.OfflineTamperWritten || *before.TamperProtected || !*after.TamperProtected || *before.TamperDWORD != 4 || *after.TamperDWORD != 5 || reenabled == nil || !*reenabled {
		t.Fatal("offline receipt or live Tamper Protection transition was lost")
	}
}

func TestFactoryInstallationRequiresAutologonAgreement(t *testing.T) {
	goodTask := guestagent.TaskFacts{TaskSystem: true, TaskHighest: true, TaskAction: true, TaskPriority: 4, TaskPolicy: true, TaskSecurity: true}
	for _, mode := range []string{"matching", "mismatch", "missing"} {
		t.Run(mode, func(t *testing.T) {
			f := guestagent.InstallationFacts{AgentTask: goodTask, OwnerTrusted: true, ACLProtected: true, ACLExpected: true, RunnerTask: goodTask, AutologonAccountMatches: mode == "matching"}
			raw, _ := json.Marshal(f)
			if mode == "missing" {
				var fields map[string]any
				_ = json.Unmarshal(raw, &fields)
				delete(fields, "autologon_account_matches")
				raw, _ = json.Marshal(fields)
			}
			dial := fakeFactoryAgent(func(argv []string, input []byte) ([]byte, int) {
				if !slices.Equal(argv, []string{guestagent.WindowsPath, "guest-agent", "selftest", "inspect"}) || len(input) != 0 {
					t.Error("unexpected inspection command")
					return nil, 1
				}
				return raw, 0
			})
			var manifest Manifest
			err := inspectInstallation(t.Context(), dial, &manifest)
			if (err == nil) != (mode == "matching") || manifest.AutologonAccountMatches != (mode == "matching") {
				t.Fatal("installation/manifest accepted missing equality proof")
			}
			if err != nil && !strings.Contains(err.Error(), `"autologon_account_matches":false`) {
				t.Fatal("refusal does not name the failing installation fact")
			}
		})
	}
}

func TestFactoryAgentFailureBounds(t *testing.T) {
	for _, mode := range []string{"step", "oversize"} {
		t.Run(mode, func(t *testing.T) {
			dial := fakeFactoryAgent(func([]string, []byte) ([]byte, int) {
				if mode == "step" {
					return []byte("guest-private-output"), 37
				}
				return []byte(strings.Repeat("x", 8193)), 0
			})
			out, err := guestRun(t.Context(), dial, validateEntry, map[string]string{})
			if err == nil || out != nil || strings.Contains(err.Error(), "guest-private-output") {
				t.Fatal("unbounded guest output or error disclosure")
			}
			if mode == "step" && !strings.Contains(err.Error(), "step 37") {
				t.Fatal("step mapping lost")
			}
		})
	}
}
