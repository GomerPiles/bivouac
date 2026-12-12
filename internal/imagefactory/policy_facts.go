package imagefactory

// Only typed observations cross the guest boundary. Registry property names,
// native output, volume paths, device IDs and command lines stay in the guest.
type policyObservation struct {
	Defender   *defenderObservation   `json:"defender"`
	Background *backgroundObservation `json:"background"`
	Quiet      *quiescenceObservation `json:"quiet,omitempty"`
}

type defenderObservation struct {
	TamperProtected        *bool                  `json:"tamper_protected"`
	TamperSource           *uint32                `json:"tamper_source"`
	TamperDWORD            *uint32                `json:"tamper_protection_dword"`
	TemplateScanRuntimeOff *bool                  `json:"template_scan_runtime_off"`
	ScanAttempted          bool                   `json:"scan_changes_attempted"`
	ScanErrors             uint32                 `json:"scan_change_errors"`
	Requested              *defenderRequested     `json:"requested"`
	Effective              *defenderEffective     `json:"effective"`
	Platform               [4]uint32              `json:"platform_version"`
	Signature              [4]uint32              `json:"signature_version"`
	BlockedChanges         *uint32                `json:"blocked_changes_5013"`
	FixedVolumes           uint32                 `json:"fixed_volumes"`
	Exclusions             []exclusionObservation `json:"exclusions"`
}

type defenderRequested struct {
	RealtimeDisabled *bool   `json:"realtime_disabled"`
	BehaviorDisabled *bool   `json:"behavior_disabled"`
	IOAVDisabled     *bool   `json:"ioav_disabled"`
	ScriptDisabled   *bool   `json:"script_disabled"`
	RegistryMask     uint32  `json:"scan_registry_mask"`
	SignatureDay     *uint32 `json:"signature_day"`
	SignatureMinute  *uint32 `json:"signature_minute_utc"`
	SignatureCatchup *uint32 `json:"signature_catchup_days"`
	SignatureHours   *uint32 `json:"signature_interval_hours"`
	PlatformChannel  *uint32 `json:"platform_channel"`
}

type defenderEffective struct {
	AntivirusEnabled *bool `json:"antivirus_enabled"`
	RealtimeEnabled  *bool `json:"realtime_enabled"`
	BehaviorEnabled  *bool `json:"behavior_enabled"`
	IOAVEnabled      *bool `json:"ioav_enabled"`
	OnAccessEnabled  *bool `json:"on_access_enabled"`
	ScanTaskEnabled  *bool `json:"scheduled_scan_enabled"`
}

type exclusionObservation struct {
	RootListed bool  `json:"root_listed"`
	CheckExit  int32 `json:"check_exit"`
	Excluded   bool  `json:"excluded"`
}

type policyReadback struct {
	RegistryMatches bool  `json:"registry_matches"`
	EffectiveOff    *bool `json:"effective_off"`
}

type backgroundObservation struct {
	SearchStopped        bool           `json:"search_stopped"`
	SearchDisabled       bool           `json:"search_disabled"`
	WindowsUpdate        policyReadback `json:"windows_update"`
	WindowsUpdateLevel   *uint32        `json:"windows_update_notification_level"`
	StoreUpdate          policyReadback `json:"store_update"`
	EdgeStartup          policyReadback `json:"edge_startup"`
	EdgeBackground       policyReadback `json:"edge_background"`
	EdgeUpdate           policyReadback `json:"edge_update"`
	EdgeDomainJoined     *bool          `json:"edge_domain_joined"`
	EdgeUpdateTasks      *uint32        `json:"edge_update_tasks"`
	EdgeUpdateActive     *uint32        `json:"edge_update_active"`
	EdgeUpdateServices   *uint32        `json:"edge_update_services"`
	EdgeProcessCount     uint32         `json:"edge_process_count"`
	OneDrive             policyReadback `json:"onedrive"`
	OneDriveProcessCount uint32         `json:"onedrive_process_count"`
	Maintenance          policyReadback `json:"maintenance"`
	HighPerformance      bool           `json:"high_performance"`
	UTC                  bool           `json:"utc"`
	SignatureTiming      bool           `json:"signature_timing_readback"`
	PlatformTiming       bool           `json:"platform_timing_readback"`
}

type quiescenceObservation struct {
	RebootMask      uint32 `json:"reboot_mask"`
	PnPWait         uint32 `json:"pnp_wait"`
	DeviceProblems  uint32 `json:"device_problems"`
	RunOnce         uint32 `json:"run_once"`
	NGenMask        uint32 `json:"ngen_mask"`
	NGenTimeoutMask uint32 `json:"ngen_timeout_mask"`
	NGenX86DrainMS  int64  `json:"ngen_x86_drain_ms"`
	NGenX64DrainMS  int64  `json:"ngen_x64_drain_ms"`
	CacheBytes      int64  `json:"cache_bytes"`
	FirstMS         int64  `json:"powershell_first_ms"`
	WarmMS          int64  `json:"powershell_warm_ms"`
}
