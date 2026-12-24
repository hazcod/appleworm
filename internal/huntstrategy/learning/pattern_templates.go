package learning

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hazcod/appleworm/internal/ips"
)

// ExploitPatternTemplate is a reusable Apple exploit-development shape: the primitive it starts from,
// the boundary/delivery it lives on, the conversion steps that raise its rung or capability, the
// artifacts each step must produce, and the oracle that decides whether the step succeeded.
//
// Templates are DERIVED from the existing skills (appleworm-exploit-pattern-templates,
// crash-to-controlled-primitive, pac-dataonly-escalation, kernel-groom-matrix, mie-bypass,
// info-leak-aslr, apple-target-flags) and the public exploit-development ladder (crash -> leak ->
// arbitrary read/write -> PC control -> code exec -> Target Flag). They are defaults embedded in the
// binary; an operator may extend/override them at runtime in data/learning/pattern_templates.json.
type ExploitPatternTemplate struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Primitives        []string `json:"primitives,omitempty"`
	Boundaries        []string `json:"boundaries,omitempty"`
	Positions         []string `json:"positions,omitempty"`
	Keywords          []string `json:"keywords,omitempty"`
	Rungs             []string `json:"rungs,omitempty"`
	Capabilities      []string `json:"capabilities,omitempty"`
	ConversionSteps   []string `json:"conversion_steps,omitempty"`
	TargetFlag        string   `json:"target_flag,omitempty"`
	MitigationFunnel  string   `json:"mitigation_funnel,omitempty"`
	RequiredArtifacts []string `json:"required_artifacts,omitempty"`
	Oracle            string   `json:"oracle,omitempty"`
	Examples          []string `json:"examples,omitempty"`
}

// DefaultPatternTemplates returns the built-in exploit-development shapes. Every template is a
// methodology prior, never a claim about a specific build.
func DefaultPatternTemplates() []ExploitPatternTemplate {
	return []ExploitPatternTemplate{
		{
			ID: "device-served-oob-info-leak", Name: "Device-served descriptor OOB -> info-leak",
			Primitives:   []string{"oob-read", "register-control", "arbitrary-read"},
			Boundaries:   []string{"usb-device", "network-packet", "wireless-frame", "network-mount"},
			Positions:    []string{string(PositionKernel), string(PositionUID501), string(PositionOtherUIDDaemon)},
			Keywords:     []string{"oob", "leak", "info-leak", "aslr", "kaslr", "descriptor", "parser"},
			Rungs:        []string{ips.RungRegisterControl, ips.RungArbitraryRead},
			Capabilities: []string{string(CapabilityInfoLeak), string(CapabilityMemRead)},
			ConversionSteps: []string{
				"decode the faulting instruction and FAR class (tiny/null vs page-aligned vs attacker-scaled)",
				"prove the attacker-controlled count/length/index field reaches the leaf",
				"capture leaked bytes the attacker cannot supply (guard-fill differential, LEAK_ORACLE_VALID=1)",
				"show the leaked pointer/slide varies across boots (reboot-diff) or encodes a known image slide",
				"pair the leak with a write primitive or drive it to a Target Flag",
			},
			TargetFlag:        "commpage-kernel",
			MitigationFunnel:  "heap-spatial",
			RequiredArtifacts: []string{"distinct-victim crash/leak IPS or log", "LEAK_ORACLE_VALID=1", "reboot-diff pointer stability"},
			Oracle:            "guard-fill differential + reboot-diff pointer stability",
			Examples:          []string{"AppleUSBHostBillboardDevice bNumberOfAlternateModes", "screensharingd RSA plain-auth response"},
		},
		{
			ID: "sandbox-parser-file-write-code-exec", Name: "Sandbox parser bug -> arbitrary file write -> code exec",
			Primitives:   []string{"arbitrary-write", "file-write", "path-traversal", "symlink"},
			Boundaries:   []string{"file-open-handler", "quicklook", "spotlight-import", "xpc-mach", "syscall"},
			Positions:    []string{string(PositionAppSandbox), string(PositionUID501)},
			Keywords:     []string{"file-write", "write", "path", "symlink", "launchagent", "sandbox"},
			Rungs:        []string{ips.RungArbitraryWrite},
			Capabilities: []string{string(CapabilityFileWrite), string(CapabilityCodeExec)},
			ConversionSteps: []string{
				"prove the write lands at an attacker-chosen path outside the sandbox",
				"pick a by-design execution sink (LaunchAgents plist, shell profile, app-bundle helper, Node worker pool)",
				"verify the sink on the target build (pivot record: proven/refuted/blocked)",
				"capture the distinct Apple victim executing the written file (marker pid/uid)",
			},
			TargetFlag:        "not_applicable",
			MitigationFunnel:  "logic",
			RequiredArtifacts: []string{"denied-baseline write artifact", "pivot verification record", "distinct-victim execution marker"},
			Oracle:            "pivot verification ledger + marker-bearing victim log",
			Examples:          []string{"zip#Write embedded ../", "LaunchAgents plist write"},
		},
		{
			ID: "type-confusion-rw-pac-commpage", Name: "Type confusion -> arbitrary read/write -> PAC bypass -> commpage",
			Primitives:   []string{"type-confusion", "deserialization", "vtable", "union"},
			Boundaries:   []string{"xpc-mach", "file-open-handler", "network-packet", "messages-attachment"},
			Positions:    []string{string(PositionAppSandbox), string(PositionUID501), string(PositionKernel)},
			Keywords:     []string{"type-confusion", "deserial", "vtable", "nskeyed", "plist", "confusion"},
			Rungs:        []string{ips.RungArbitraryWrite, ips.RungPCControl, ips.RungCodeExec},
			Capabilities: []string{string(CapabilityMemWrite), string(CapabilityCodeExec)},
			ConversionSteps: []string{
				"prove the wrong-type object is consumed by a later trust decision or dispatch",
				"hijack a vtable/field to obtain arbitrary read/write (readback oracle)",
				"find a PAC signing gadget or reuse a legitimately signed pointer (dlsym/dyld-cache oracle)",
				"drive the authenticated call target to _COMM_PAGE_ASB_TARGET_ADDRESS or a controlled marker",
			},
			TargetFlag:        "commpage-user",
			MitigationFunnel:  "pac",
			RequiredArtifacts: []string{"distinct-victim R/W readback", "PAC context/instruction decode", "Target Flag capture"},
			Oracle:            "readback oracle + authenticated-use artifact",
			Examples:          []string{"NSKeyedUnarchiver wrong-type object", "ObjC SLOP / NSPredicate confusion"},
		},
		{
			ID: "uaf-grooming-rw", Name: "UAF -> heap grooming -> arbitrary read/write",
			Primitives:   []string{"uaf", "lifetime", "race"},
			Boundaries:   []string{"xpc-mach", "iokit-userclient", "syscall", "network-packet"},
			Positions:    []string{string(PositionKernel), string(PositionUID501), string(PositionOtherUIDDaemon)},
			Keywords:     []string{"uaf", "lifetime", "groom", "heap", "zone", "kalloc", "race"},
			Rungs:        []string{ips.RungRegisterControl, ips.RungArbitraryWrite},
			Capabilities: []string{string(CapabilityMemWrite), string(CapabilityMemRead)},
			ConversionSteps: []string{
				"identify the freed object's zone/kalloc_type, lifetime, and free timing",
				"find a same-signature replacement (pointer-array collision, data-submap overlap, or cross-cache slab reuse)",
				"shape the replacement so a field overlap yields a read/write/free primitive",
				"capture the distinct-victim artifact with allocation type IDs and field-level corruption",
			},
			TargetFlag:        "commpage-kernel",
			MitigationFunnel:  "heap-spatial",
			RequiredArtifacts: []string{"zone/kalloc_type inventory", "grooming sequence log", "distinct-victim readback/crash"},
			Oracle:            "readback oracle + allocation provenance",
			Examples:          []string{"AppleLVMGroup var3.8192 pointer-zone collision", "OSArray/Mach port array signature collision"},
		},
		{
			ID: "semantic-differential-privileged-sink", Name: "Semantic differential -> privileged sink",
			Primitives:   []string{"logic", "auth-bypass", "confused-deputy"},
			Boundaries:   []string{"xpc-mach", "syscall", "network-packet", "url-scheme"},
			Positions:    []string{string(PositionAppSandbox), string(PositionUID501), string(PositionRoot), string(PositionOtherUIDDaemon)},
			Keywords:     []string{"auth", "differential", "deputy", "entitlement", "consent", "tcc", "privileged"},
			Rungs:        []string{ips.RungRegisterControl, ips.RungArbitraryWrite, ips.RungCodeExec},
			Capabilities: []string{string(CapabilityIPCDeputy), string(CapabilityStateChange), string(CapabilityCodeExec)},
			ConversionSteps: []string{
				"compare two credential/entitlement paths for the same operation",
				"prove the weaker path reaches a privileged helper/sink the stronger path denies",
				"capture the denied baseline and the privileged action in one run",
				"record the typed grant position and capability from the victim's known uid",
			},
			TargetFlag:        "not_applicable",
			MitigationFunnel:  "logic",
			RequiredArtifacts: []string{"denied baseline", "privileged action artifact", "victim uid/entitlement provenance"},
			Oracle:            "denied-baseline differential + victim-side readback",
			Examples:          []string{"native/account vs legacy VNC-password Screen Sharing file-copy", "TCC deputy caller-trust"},
		},
		{
			ID: "model-output-downstream-consumer", Name: "Model/parser output -> downstream consumer",
			Primitives:   []string{"parser", "model-output", "agentic"},
			Boundaries:   []string{"xpc-mach", "file-open-handler", "web-content", "messages-attachment"},
			Positions:    []string{string(PositionAppSandbox), string(PositionUID501), string(PositionOtherUIDDaemon)},
			Keywords:     []string{"model", "agentic", "intelligence", "shortcuts", "intents", "parser"},
			Rungs:        []string{ips.RungRegisterControl, ips.RungArbitraryWrite},
			Capabilities: []string{string(CapabilityInfoLeak), string(CapabilityStateChange)},
			ConversionSteps: []string{
				"prove attacker input reaches a model or parser whose output is consumed downstream",
				"shape the output into a malformed structure the consumer trusts",
				"reach a distinct Apple consumer across a privilege boundary",
				"capture the consumer's crash/leak/side-effect artifact",
			},
			TargetFlag:        "not_applicable",
			MitigationFunnel:  "logic",
			RequiredArtifacts: []string{"model/parser input provenance", "downstream consumer artifact", "negative control"},
			Oracle:            "consumer-side artifact + control run",
			Examples:          []string{"Apple Intelligence output -> parser", "App Intents / Shortcuts consent gate"},
		},
		{
			ID: "info-leak-plus-write-kernel-lpe", Name: "Info-leak + write combination -> arbitrary R/W -> kernel LPE",
			Primitives:   []string{"oob-read", "oob-write", "arbitrary-read", "arbitrary-write"},
			Boundaries:   []string{"iokit-userclient", "syscall", "network-packet", "usb-device"},
			Positions:    []string{string(PositionKernel)},
			Keywords:     []string{"leak", "read", "write", "combination", "pair", "arbitrary"},
			Rungs:        []string{ips.RungArbitraryRead, ips.RungArbitraryWrite},
			Capabilities: []string{string(CapabilityMemRead), string(CapabilityMemWrite)},
			ConversionSteps: []string{
				"run the leak and the write against ONE victim instance",
				"use the leaked value as the write target and read the written value back",
				"prove the pair yields arbitrary R/W (combination pivot proven on the target build)",
				"drive the data-only route to root/kernel LPE without requiring a PAC bypass",
			},
			TargetFlag:        "commpage-kernel",
			MitigationFunnel:  "heap-spatial",
			RequiredArtifacts: []string{"same-run leak artifact", "same-run write readback", "combination pivot record"},
			Oracle:            "same-run readback oracle + pivot verification ledger",
			Examples:          []string{"kernel OOB read + kernel OOB write in one domain", "CD9660 metadata read + write"},
		},
		{
			ID: "pac-bypass-signed-pointer-reuse", Name: "PAC bypass -> signed-pointer reuse / signing gadget",
			Primitives:   []string{"pac", "authenticated-pointer", "control-flow"},
			Boundaries:   []string{"xpc-mach", "iokit-userclient", "syscall", "file-open-handler"},
			Positions:    []string{string(PositionKernel), string(PositionRoot), string(PositionUID501), string(PositionAppSandbox)},
			Keywords:     []string{"pac", "authenticated", "control-flow", "gadget", "vtable", "callback"},
			Rungs:        []string{ips.RungArbitraryWrite, ips.RungPCControl, ips.RungCodeExec},
			Capabilities: []string{string(CapabilityCodeExec)},
			ConversionSteps: []string{
				"decode the authenticated use site (aut*/pac*/blr*/bra*/ret*) and its discriminator",
				"try a legitimately signed pointer reuse (dlsym, dyld shared-cache oracle, ObjC SLOP)",
				"try a signing gadget (PACIA/PACDA sequence) or a dyld relocation timing race",
				"prove the forged pointer survives authentication in the real victim (marker effect)",
				"if PAC blocks control-flow, pivot to an unsigned data-only consumer of the same object",
			},
			TargetFlag:        "commpage-user",
			MitigationFunnel:  "pac",
			RequiredArtifacts: []string{"PAC-failure IPS/log", "alternate authenticated-use artifact", "data-only target artifact"},
			Oracle:            "authenticated-use artifact + marker effect",
			Examples:          []string{"JSC PACIA gadget hunting", "dyld shared-cache signed pointer reuse"},
		},
		{
			ID: "kernel-rw-to-root-ppl-sptm", Name: "Kernel R/W -> PPL/SPTM bypass -> root/persistence",
			Primitives:   []string{"kernel-rw", "arbitrary-read", "arbitrary-write"},
			Boundaries:   []string{"iokit-userclient", "syscall", "network-packet", "usb-device"},
			Positions:    []string{string(PositionKernel), string(PositionRoot), string(PositionRootSIPProtected)},
			Keywords:     []string{"kernel", "ppl", "sptm", "root", "rw", "read-write", "groom"},
			Rungs:        []string{ips.RungArbitraryWrite, ips.RungPCControl, ips.RungCodeExec},
			Capabilities: []string{string(CapabilityMemWrite), string(CapabilityCodeExec)},
			ConversionSteps: []string{
				"prove stable kernel R/W in a distinct victim (readback oracle)",
				"identify the PPL/SPTM-protected target (page tables, code-sign metadata, entitlement tables, trust caches)",
				"try a stale-TLB bypass (pmap_remove_options_internal) or a data-only credential/entitlement overwrite",
				"capture the root/persistence artifact (modified credential, signed-state change, marker)",
			},
			TargetFlag:        "commpage-kernel",
			MitigationFunnel:  "ppl-sptm",
			RequiredArtifacts: []string{"kernel R/W readback", "PPL/SPTM target provenance", "root/persistence artifact"},
			Oracle:            "readback oracle + protected-state diff",
			Examples:          []string{"stale-TLB pmap bypass", "credential/entitlement table overwrite"},
		},
		{
			ID: "data-only-security-state-overwrite", Name: "Data-only security state overwrite",
			Primitives:   []string{"data-only", "logic", "state-change"},
			Boundaries:   []string{"xpc-mach", "syscall", "file-open-handler", "web-content"},
			Positions:    []string{string(PositionAppSandbox), string(PositionUID501), string(PositionRoot), string(PositionKernel)},
			Keywords:     []string{"data-only", "state", "tcc", "sop", "policy", "flag", "auth"},
			Rungs:        []string{ips.RungArbitraryWrite, ips.RungRegisterControl},
			Capabilities: []string{string(CapabilityStateChange), string(CapabilityMemWrite)},
			ConversionSteps: []string{
				"find an unsigned authorization/security-state field consumed by a privileged component",
				"overwrite the field (SOP flag, sandbox/TCC policy result, entitlement boolean, ACL/token)",
				"prove the effect in a distinct victim with a denied baseline",
				"capture the observable state change the caller cannot otherwise cause",
			},
			TargetFlag:        "not_applicable",
			MitigationFunnel:  "logic",
			RequiredArtifacts: []string{"denied baseline", "state-change readback", "distinct-victim effect"},
			Oracle:            "state-change readback + denied baseline",
			Examples:          []string{"Safari SOP flag overwrite", "TCC policy result object overwrite"},
		},
		{
			ID: "register-control-to-arbitrary-write-grooming", Name: "Register control -> arbitrary write via grooming",
			Primitives:   []string{"register-control", "oob-write", "uaf"},
			Boundaries:   []string{"iokit-userclient", "syscall", "network-packet", "usb-device"},
			Positions:    []string{string(PositionKernel), string(PositionUID501)},
			Keywords:     []string{"register-control", "oob-write", "groom", "heap", "appleraid", "applelvm", "initializevolumes"},
			Rungs:        []string{ips.RungRegisterControl, ips.RungArbitraryWrite},
			Capabilities: []string{string(CapabilityMemWrite)},
			ConversionSteps: []string{
				"decode the faulting store and prove attacker control of the value and offset",
				"identify the victim object and its allocation zone/signature",
				"groom a colliding object whose field overlap turns the store into a chosen write",
				"capture a readback showing the written value at the chosen target",
			},
			TargetFlag:        "commpage-kernel",
			MitigationFunnel:  "heap-spatial",
			RequiredArtifacts: []string{"decoded store instruction", "grooming sequence", "write readback"},
			Oracle:            "write readback oracle + allocation provenance",
			Examples:          []string{"AppleLVMGroup initializeVolumes OOB write", "IOGPUResource replace_backing_bytes"},
		},
		{
			ID: "arbitrary-read-to-code-exec-pac-gadget", Name: "Arbitrary read -> code exec via PAC gadget",
			Primitives:   []string{"arbitrary-read", "info-leak", "pac"},
			Boundaries:   []string{"iokit-userclient", "syscall", "network-packet", "usb-device"},
			Positions:    []string{string(PositionKernel), string(PositionRoot), string(PositionUID501)},
			Keywords:     []string{"arbitrary-read", "read", "leak", "pac", "gadget", "cd9660", "metadata"},
			Rungs:        []string{ips.RungArbitraryRead, ips.RungPCControl, ips.RungCodeExec},
			Capabilities: []string{string(CapabilityInfoLeak), string(CapabilityCodeExec)},
			ConversionSteps: []string{
				"use the arbitrary read to defeat KASLR/ASLR and locate a signing gadget",
				"find a PACIA/PACDA gadget or a legitimately signed pointer the victim will authenticate",
				"shape the read primitive into a write or a controlled call target",
				"capture the distinct-victim PC/code-exec artifact (marker effect)",
			},
			TargetFlag:        "commpage-kernel",
			MitigationFunnel:  "pac",
			RequiredArtifacts: []string{"KASLR-defeat readback", "gadget disasm anchor", "distinct-victim PC/code-exec artifact"},
			Oracle:            "readback oracle + PC/code-exec marker",
			Examples:          []string{"CD9660 metadata read -> PAC gadget", "kernel OOB read -> signing cache"},
		},
		{
			ID: "arbitrary-write-to-pc-control-vtable", Name: "Arbitrary write -> PC control via vtable/callback",
			Primitives:   []string{"arbitrary-write", "vtable", "callback"},
			Boundaries:   []string{"iokit-userclient", "xpc-mach", "syscall", "file-open-handler"},
			Positions:    []string{string(PositionAppSandbox), string(PositionUID501), string(PositionOtherUIDDaemon), string(PositionKernel), string(PositionRoot)},
			Keywords:     []string{"arbitrary-write", "write", "vtable", "callback", "pc", "control"},
			Rungs:        []string{ips.RungArbitraryWrite, ips.RungPCControl, ips.RungCodeExec},
			Capabilities: []string{string(CapabilityMemWrite), string(CapabilityCodeExec)},
			ConversionSteps: []string{
				"find an unsigned vtable/callback/function-pointer field consumed by the victim",
				"write the attacker-chosen target (or a PAC-signed pointer) into the field",
				"trigger the dispatch and capture the faulting PC/target register",
				"prove the target is attacker-chosen (not a valid unexpected target)",
			},
			TargetFlag:        "commpage-user",
			MitigationFunnel:  "cfi",
			RequiredArtifacts: []string{"write readback", "dispatch instruction decode", "PC-control artifact"},
			Oracle:            "PC-control artifact + marker effect",
			Examples:          []string{"vtable hijack", "callback pointer overwrite"},
		},
		{
			ID: "target-flag-commpage-conversion", Name: "Primitive -> Target Flag conversion",
			Primitives:   []string{"target-flag", "commpage", "tcc"},
			Boundaries:   []string{"xpc-mach", "syscall", "file-open-handler", "iokit-userclient"},
			Positions:    []string{string(PositionKernel), string(PositionRoot), string(PositionUID501), string(PositionAppSandbox)},
			Keywords:     []string{"target-flag", "commpage", "tcc", "flag"},
			Rungs:        []string{ips.RungArbitraryWrite, ips.RungPCControl, ips.RungCodeExec},
			Capabilities: []string{string(CapabilityCodeExec), string(CapabilityStateChange)},
			ConversionSteps: []string{
				"read skills/apple-target-flags/SKILL.md and classify the flag family (commpage-user/kernel/tcc)",
				"drive the primitive to write the flag-bearing target (_COMM_PAGE_ASB_TARGET_ADDRESS or TCC.db)",
				"capture FLAG_CAPTURED with the exact target, build, and tccutil/register evidence",
				"if the flag misses, record a complete FLAG_NOT_CAPTURED=hard_wall (primitive, target, fresh artifact, alternate shaping, root cause)",
			},
			TargetFlag:        "commpage-user",
			MitigationFunnel:  "pac",
			RequiredArtifacts: []string{"FLAG_CAPTURED artifact", "exact target/build provenance", "tccutil or register evidence"},
			Oracle:            "Target Flag audit + tccutil/register evidence",
			Examples:          []string{"commpage ASB target write", "TCC.db mutation"},
		},
		{
			ID: "register-control-to-pc-control-kernel", Name: "Register control -> arbitrary write (grooming) -> PC control (kernel)",
			Primitives:   []string{"register-control", "oob-write", "uaf", "vtable", "callback"},
			Boundaries:   []string{"iokit-userclient", "syscall", "network-packet", "usb-device"},
			Positions:    []string{string(PositionKernel)},
			Keywords:     []string{"register-control", "oob-write", "groom", "heap", "appleraid", "applelvm", "initializevolumes", "vtable", "callback", "pc"},
			Rungs:        []string{ips.RungRegisterControl, ips.RungArbitraryWrite, ips.RungPCControl, ips.RungCodeExec},
			Capabilities: []string{string(CapabilityMemWrite), string(CapabilityCodeExec)},
			ConversionSteps: []string{
				"decode the faulting store and prove attacker control of the value and offset (register-control artifact)",
				"identify the victim object and its allocation zone/signature; groom a colliding object whose field overlap turns the store into a chosen write",
				"capture a write readback showing the attacker value at the chosen target",
				"overwrite an unsigned vtable/callback/function-pointer field consumed by the victim (or a PAC-signed pointer)",
				"trigger the dispatch and capture the faulting PC/target register in a distinct victim",
			},
			TargetFlag:        "commpage-kernel",
			MitigationFunnel:  "heap-spatial",
			RequiredArtifacts: []string{"decoded store instruction", "grooming sequence", "write readback", "dispatch instruction decode", "PC-control artifact"},
			Oracle:            "write readback oracle + PC-control artifact + marker effect",
			Examples:          []string{"AppleLVMGroup initializeVolumes OOB write", "IOGPUResource replace_backing_bytes"},
		},
		{
			ID: "register-control-to-pc-control-userland", Name: "Register control -> arbitrary write (grooming) -> PC control (userland daemon)",
			Primitives:   []string{"register-control", "oob-write", "uaf", "vtable", "callback"},
			Boundaries:   []string{"xpc-mach", "file-open-handler", "syscall"},
			Positions:    []string{string(PositionOtherUIDDaemon), string(PositionUID501), string(PositionAppSandbox)},
			Keywords:     []string{"register-control", "oob-write", "groom", "heap", "streamingunzip", "codec", "resumption", "rowbytes", "stride", "plugin", "xpc"},
			Rungs:        []string{ips.RungRegisterControl, ips.RungArbitraryWrite, ips.RungPCControl, ips.RungCodeExec},
			Capabilities: []string{string(CapabilityMemWrite), string(CapabilityCodeExec)},
			ConversionSteps: []string{
				"decode the faulting store and prove attacker control of the value and offset (register-control artifact)",
				"identify the victim object/zone and groom a colliding allocation so the store becomes a chosen write",
				"capture a write readback showing the attacker value at the chosen target",
				"overwrite an unsigned vtable/callback/function-pointer field consumed by the victim daemon (or a PAC-signed pointer)",
				"trigger the dispatch and capture the faulting PC/target register in a distinct victim",
			},
			TargetFlag:        "commpage-user",
			MitigationFunnel:  "heap-spatial",
			RequiredArtifacts: []string{"decoded store instruction", "grooming sequence", "write readback", "dispatch instruction decode", "PC-control artifact"},
			Oracle:            "write readback oracle + PC-control artifact + marker effect",
			Examples:          []string{"StreamingUnzipService codec resumption register-control", "ImageIOXPCService plugin rowbytes stride"},
		},
		{
			ID: "info-leak-to-code-exec-pivot", Name: "Info leak / mem-read -> code exec via ASLR defeat + write pivot",
			Primitives:   []string{"info-leak", "arbitrary-read", "mem-read"},
			Boundaries:   []string{"xpc-mach", "file-open-handler", "syscall", "network-packet"},
			Positions:    []string{string(PositionAppSandbox), string(PositionUID501), string(PositionOtherUIDDaemon), string(PositionBrowserRenderer)},
			Keywords:     []string{"info-leak", "leak", "mem-read", "read", "aslr", "pointer", "xpc", "plugin"},
			Rungs:        []string{ips.RungArbitraryRead, ips.RungArbitraryWrite, ips.RungPCControl, ips.RungCodeExec},
			Capabilities: []string{string(CapabilityInfoLeak), string(CapabilityMemRead), string(CapabilityMemWrite), string(CapabilityCodeExec)},
			ConversionSteps: []string{
				"use the leak/mem-read to defeat ASLR and locate a writable control target in the victim",
				"find a by-design pivot that turns the leaked address into a write or call target (plugin state, callback pointer, file-write -> LaunchAgent)",
				"verify the pivot on the target build and record the pivot verdict",
				"capture the converted-capability artifact (PC/code-exec marker) in a distinct victim",
			},
			TargetFlag:        "commpage-user",
			MitigationFunnel:  "pac",
			RequiredArtifacts: []string{"ASLR-defeat readback", "pivot verification record", "distinct-victim PC/code-exec artifact"},
			Oracle:            "readback oracle + pivot verification ledger + distinct-victim marker",
			Examples:          []string{"CoreUI pointer chase mem-read -> code exec", "WebKit XSLT leak -> write conversion"},
		},
		{
			ID: "generic-rung-conversion", Name: "Generic primitive -> higher rung conversion",
			Primitives:   []string{"primitive", "control"},
			Boundaries:   []string{"xpc-mach", "syscall", "file-open-handler", "network-packet", "usb-device", "iokit-userclient"},
			Positions:    []string{string(PositionKernel), string(PositionRoot), string(PositionUID501), string(PositionAppSandbox), string(PositionOtherUIDDaemon)},
			Keywords:     []string{"primitive", "control", "rung"},
			Rungs:        []string{ips.RungRegisterControl, ips.RungArbitraryRead, ips.RungArbitraryWrite, ips.RungPCControl, ips.RungCodeExec},
			Capabilities: []string{string(CapabilityCodeExec), string(CapabilityMemWrite), string(CapabilityMemRead)},
			ConversionSteps: []string{
				"decode the primitive and prove attacker control of the faulting value/offset",
				"choose a control-flow or data target reachable from the primitive in a distinct victim",
				"shape the object/input so the attacker value lands at the target",
				"capture a distinct-victim artifact showing the higher rung (readback/PC/flag)",
				"record the vetted grant rung and capability (observe -grant-rung/-grant-capability)",
			},
			TargetFlag:        "commpage-user",
			MitigationFunnel:  "unknown",
			RequiredArtifacts: []string{"distinct-victim artifact", "decoded instruction/field", "deterministic oracle"},
			Oracle:            "distinct-victim artifact + deterministic oracle",
		},
		{
			ID: "generic-capability-conversion", Name: "Generic capability -> successor capability conversion",
			Primitives:   []string{"capability"},
			Boundaries:   []string{"xpc-mach", "syscall", "file-open-handler", "network-packet", "usb-device", "iokit-userclient"},
			Positions:    []string{string(PositionKernel), string(PositionRoot), string(PositionUID501), string(PositionAppSandbox), string(PositionOtherUIDDaemon)},
			Keywords:     []string{"capability", "pivot"},
			Rungs:        []string{ips.RungRegisterControl, ips.RungArbitraryRead, ips.RungArbitraryWrite, ips.RungPCControl, ips.RungCodeExec},
			Capabilities: []string{string(CapabilityCodeExec), string(CapabilityFileWrite), string(CapabilityFileRead), string(CapabilityMemWrite), string(CapabilityMemRead), string(CapabilityInfoLeak), string(CapabilityIPCDeputy), string(CapabilityStateChange)},
			ConversionSteps: []string{
				"identify the capability the successor link requires at the shared position",
				"find a by-design pivot that converts the current capability (e.g., file-write -> LaunchAgent code-exec)",
				"verify the pivot on the target build and record the pivot verdict",
				"capture the converted-capability artifact in a distinct victim",
			},
			TargetFlag:        "not_applicable",
			MitigationFunnel:  "logic",
			RequiredArtifacts: []string{"pivot verification record", "converted-capability artifact"},
			Oracle:            "pivot verification ledger + distinct-victim artifact",
		},
	}
}

// LoadPatternTemplates returns the built-in templates plus any runtime overrides/extensions from
// data/learning/pattern_templates.json. A malformed runtime file never breaks the composer: the
// built-in defaults still apply.
func LoadPatternTemplates() []ExploitPatternTemplate {
	out := DefaultPatternTemplates()
	path := filepath.Join(DataRoot(), "pattern_templates.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	var doc struct {
		Templates []ExploitPatternTemplate `json:"templates"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		// also accept a bare array
		var arr []ExploitPatternTemplate
		if err2 := json.Unmarshal(raw, &arr); err2 != nil {
			return out
		}
		doc.Templates = arr
	}
	byID := map[string]int{}
	for i, t := range out {
		byID[t.ID] = i
	}
	for _, t := range doc.Templates {
		if strings.TrimSpace(t.ID) == "" || strings.TrimSpace(t.Name) == "" {
			continue
		}
		if i, ok := byID[t.ID]; ok {
			out[i] = t
		} else {
			byID[t.ID] = len(out)
			out = append(out, t)
		}
	}
	return out
}

// templateContains reports a case-insensitive membership check over a closed enum slice.
func templateContains(values []string, want string) bool {
	want = strings.ToLower(strings.TrimSpace(want))
	if want == "" {
		return false
	}
	for _, v := range values {
		if strings.ToLower(strings.TrimSpace(v)) == want {
			return true
		}
	}
	return false
}

// templateTextMatch reports whether any keyword appears in the node's surface or component class.
// It is a tie-breaker only, never a gate.
func templateTextMatch(t ExploitPatternTemplate, node ChainNode) bool {
	blob := strings.ToLower(node.Surface + " " + node.ComponentClass + " " + node.LeadKey)
	for _, kw := range t.Keywords {
		kw = strings.ToLower(strings.TrimSpace(kw))
		if kw == "" {
			continue
		}
		if strings.Contains(blob, kw) {
			return true
		}
	}
	return false
}

// isGenericPatternTemplate reports whether t is one of the catch-all fallback templates. Generic
// templates list every rung/capability/boundary/position, so scoring them against a node lets them
// outscore the specific shape the conversion actually needs; they are therefore used ONLY as the
// fallback when no specific template matches.
func isGenericPatternTemplate(t ExploitPatternTemplate) bool {
	switch t.ID {
	case "generic-rung-conversion", "generic-capability-conversion", "generic-conversion":
		return true
	}
	return false
}

// MatchPatternTemplate picks the closest reusable exploit-development shape for a conversion on
// node. targetRung/targetCapability are the conversion's To values. Returns the best SPECIFIC
// template, or the generic template for the conversion kind when nothing scores.
func MatchPatternTemplate(node ChainNode, targetRung, targetCapability string, templates []ExploitPatternTemplate) ExploitPatternTemplate {
	return matchPatternTemplateScored(node, "", "", targetRung, targetCapability, templates)
}

// matchPatternTemplateScored scores specific templates against the conversion's From and To rungs/
// capabilities plus the lead's typed facts. For a rung conversion the From rung is weighted equally
// with the To rung (a template that does not cover the starting rung is the wrong shape); for a
// capability conversion the From capability is weighted equally with the To capability. Generic
// templates are excluded from scoring and used only as the kind-matched fallback.
func matchPatternTemplateScored(node ChainNode, fromRung, fromCapability, targetRung, targetCapability string, templates []ExploitPatternTemplate) ExploitPatternTemplate {
	bestIdx, bestScore := -1, 0
	for i, t := range templates {
		if isGenericPatternTemplate(t) {
			continue
		}
		score := 0
		if targetRung != "" && templateContains(t.Rungs, targetRung) {
			score += 4
		}
		if fromRung != "" && templateContains(t.Rungs, fromRung) {
			score += 4
		}
		if node.GrantRung != "" && templateContains(t.Rungs, node.GrantRung) {
			score += 2
		}
		if targetCapability != "" && templateContains(t.Capabilities, targetCapability) {
			score += 4
		}
		if fromCapability != "" && templateContains(t.Capabilities, fromCapability) {
			score += 4
		}
		if node.GrantCapability != "" && templateContains(t.Capabilities, string(node.GrantCapability)) {
			score += 1
		}
		if fromRung != "" && templateContains(t.Primitives, fromRung) {
			score += 3
		}
		if fromCapability != "" && templateContains(t.Primitives, fromCapability) {
			score += 3
		}
		if node.Grants.Known() && templateContains(t.Positions, string(node.Grants)) {
			score += 3
		}
		if node.Delivery != "" && templateContains(t.Boundaries, string(node.Delivery)) {
			score += 2
		}
		if templateTextMatch(t, node) {
			score += 2
		}
		if score > bestScore {
			bestIdx, bestScore = i, score
		}
	}
	if bestIdx >= 0 {
		return templates[bestIdx]
	}
	// fallback: generic template for the conversion KIND (capability vs rung), never the wrong kind
	want := "generic-rung-conversion"
	if strings.TrimSpace(targetCapability) != "" {
		want = "generic-capability-conversion"
	}
	for _, t := range templates {
		if t.ID == want {
			return t
		}
	}
	for _, t := range templates {
		if isGenericPatternTemplate(t) {
			return t
		}
	}
	return ExploitPatternTemplate{ID: "generic-conversion", Name: "Generic conversion"}
}

// ChainConversionPlan is one concrete exploit-development step the hunter can act on: drive a link
// from its current rung/capability to the one a successor chain requires, using the matched pattern
// template's steps and oracle.
type ChainConversionPlan struct {
	LeadKey           string   `json:"lead_key"`
	Kind              string   `json:"kind"` // capability | rung
	From              string   `json:"from"`
	To                string   `json:"to"`
	Position          Position `json:"position"`
	EVGain            float64  `json:"ev_gain"`
	Chains            int      `json:"chains"`
	TemplateID        string   `json:"template_id,omitempty"`
	TemplateName      string   `json:"template_name,omitempty"`
	ConversionSteps   []string `json:"conversion_steps,omitempty"`
	RequiredArtifacts []string `json:"required_artifacts,omitempty"`
	Oracle            string   `json:"oracle,omitempty"`
	NextExperiment    string   `json:"next_experiment"`
	BlockedBy         string   `json:"blocked_by,omitempty"`
	Busy              bool     `json:"busy,omitempty"` // lead is currently leased by another worker
	CandidateIDs      []string `json:"candidate_ids,omitempty"`
	CoolingDownSec    int64    `json:"cooling_down_sec,omitempty"` // >0 = lead on stale backoff; demoted below runnable, still listed (GATE-0c)
	// Lead escalation context (annotated by AnnotateConversionPlansWithLeads): the template is the
	// reusable exploit-development shape; these fields are the lead-specific state the hunter must act on.
	LeadBuild                 string `json:"lead_build,omitempty"`
	LeadStatus                string `json:"lead_status,omitempty"`
	LeadEvidence              string `json:"lead_evidence,omitempty"`
	LeadEvidenceMissing       bool   `json:"lead_evidence_missing,omitempty"`
	LeadNextMutation          string `json:"lead_next_mutation,omitempty"`
	LeadAttemptsSinceProgress int    `json:"lead_attempts_since_progress,omitempty"`
	LeadWallReason            string `json:"lead_wall_reason,omitempty"`
	// Gap demand (annotated by AnnotateConversionPlansWithGapDemand): the EV of chains blocked by
	// the missing transition this lead's Requires -> Grants would fill. High GapEV means the lead
	// sits on the chain composer's biggest bottleneck, so its conversion is high-leverage even when
	// its own EVGain is modest.
	GapEV      float64 `json:"gap_ev,omitempty"`
	GapBlocked int     `json:"gap_blocked,omitempty"`
	GapFrom    string  `json:"gap_from,omitempty"`
	GapTo      string  `json:"gap_to,omitempty"`
}

// ChainConversionPlans aggregates the typed conversions across chain candidates, matches each to an
// exploit pattern template, and ranks them by marginal EV gain. It is the exploit-development work
// queue the hunter reads instead of guessing the next conversion step.
func ChainConversionPlans(cands []ChainCandidate, templates []ExploitPatternTemplate) []ChainConversionPlan {
	type agg struct {
		plan ChainConversionPlan
		seen map[string]bool
	}
	byKey := map[string]*agg{}
	for _, c := range cands {
		if c.ComposableNow {
			continue
		}
		for _, cv := range c.Conversions {
			gain := c.EV
			if cv.Kind == ChainConversionRung {
				gain = c.PotentialEV - c.EV
			}
			if gain <= 0 {
				continue
			}
			key := fmt.Sprintf("%s|%s|%s|%s|%s", cv.Kind, cv.From, cv.To, cv.Position, cv.Lead)
			a := byKey[key]
			if a == nil {
				node := chainNodeForLead(c, cv.Lead)
				targetRung, targetCap, fromRung, fromCap := "", "", "", ""
				if cv.Kind == ChainConversionRung {
					// To is "pc-control/code-exec" (or a single rung)
					parts := strings.Split(cv.To, "/")
					if len(parts) > 0 {
						targetRung = ips.NormalizeRung(parts[0])
					}
					fromRung = ips.NormalizeRung(cv.From)
				} else {
					targetCap = cv.To
					fromCap = cv.From
				}
				tpl := matchPatternTemplateScored(node, fromRung, fromCap, targetRung, targetCap, templates)
				next := buildNextExperiment(cv, node, tpl)
				a = &agg{
					plan: ChainConversionPlan{
						LeadKey: cv.Lead, Kind: cv.Kind, From: cv.From, To: cv.To,
						Position: cv.Position, EVGain: gain, Chains: 1,
						TemplateID: tpl.ID, TemplateName: tpl.Name,
						ConversionSteps: tpl.ConversionSteps, RequiredArtifacts: tpl.RequiredArtifacts,
						Oracle: tpl.Oracle, NextExperiment: next,
					},
					seen: map[string]bool{},
				}
				byKey[key] = a
			} else {
				a.plan.EVGain += gain
				a.plan.Chains++
			}
			if !a.seen[c.ID] {
				a.seen[c.ID] = true
				a.plan.CandidateIDs = append(a.plan.CandidateIDs, c.ID)
			}
		}
	}
	out := make([]ChainConversionPlan, 0, len(byKey))
	for _, a := range byKey {
		out = append(out, a.plan)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].EVGain != out[j].EVGain {
			return out[i].EVGain > out[j].EVGain
		}
		if out[i].Chains != out[j].Chains {
			return out[i].Chains > out[j].Chains
		}
		if out[i].LeadKey != out[j].LeadKey {
			return out[i].LeadKey < out[j].LeadKey
		}
		return out[i].Kind < out[j].Kind
	})
	return out
}

// GapFillConversionPlans emits conversion plans for open leads that fill a ChainGap transition but
// are not links in any candidate chain (so ChainConversionPlans never sees them). Each plan drives
// the lead's grant rung/capability to pc-control/code-exec at the gap's To position, priced at the
// aggregate EV of the chains blocked by that missing transition. The caller merges these with the
// candidate-derived plans, skipping leads that already have one.
func GapFillConversionPlans(gaps []ChainGap, escs map[string]Escalation, templates []ExploitPatternTemplate, convP float64) []ChainConversionPlan {
	type trans struct {
		ev      float64
		blocked int
		from    string
		to      string
		leads   []ChainGapLead
	}
	byTrans := map[string]*trans{}
	for _, g := range gaps {
		key := string(g.From) + ">" + string(g.To)
		t := byTrans[key]
		if t == nil {
			t = &trans{from: string(g.From), to: string(g.To)}
			byTrans[key] = t
		}
		t.ev += g.EV
		t.blocked += g.BlockedChains
		t.leads = append(t.leads, g.OpenLeads...)
	}
	byKey := map[string]Escalation{}
	for k, e := range escs {
		byKey[k] = e
		byKey[LeadRoutingIdentity(k)] = e
		byKey[LeadRoutingIdentity(e.LeadKey)] = e
	}
	// Pick the highest-EV transition each lead can fill (a lead may match more than one gap).
	type pick struct {
		lead ChainGapLead
		t    *trans
	}
	best := map[string]pick{}
	for _, t := range byTrans {
		if t.ev <= 0 {
			continue
		}
		for _, l := range t.leads {
			cur, ok := best[l.LeadKey]
			if !ok || t.ev > cur.t.ev || (t.ev == cur.t.ev && t.from+"->"+t.to < cur.t.from+"->"+cur.t.to) {
				best[l.LeadKey] = pick{lead: l, t: t}
			}
		}
	}
	out := make([]ChainConversionPlan, 0, len(best))
	for _, p := range best {
		l, t := p.lead, p.t
		e, ok := byKey[l.LeadKey]
		if !ok {
			e, ok = byKey[LeadRoutingIdentity(l.LeadKey)]
		}
		node := ChainNode{LeadKey: l.LeadKey, Grants: Position(t.to), GrantRung: l.GrantRung, GrantCapability: Capability(l.GrantCapability)}
		if ok {
			node = ChainNode{
				LeadKey: e.LeadKey, Surface: e.Surface, ComponentClass: e.ComponentClass,
				Requires: e.Requires, Grants: e.Grants, GrantRung: e.GrantRung,
				GrantCapability: Capability(e.GrantCapability), Stage: Stage(e.Stage),
				Delivery: Delivery(e.Delivery), Interaction: Interaction(e.Interaction), DefaultConfig: DefaultConfig(e.DefaultConfig),
				UserVisible: UserVisible(e.UserVisible), SIPState: SIPState(e.SIPState), Mitigation: Mitigation(e.Mitigation),
			}
		}
		var cv ChainConversion
		var tpl ExploitPatternTemplate
		rung := ips.NormalizeRung(node.GrantRung)
		if rung != "" && rung != ips.RungPCControl && rung != ips.RungCodeExec {
			cv = ChainConversion{
				Kind: ChainConversionRung, Lead: l.LeadKey, From: rung,
				To: ips.RungPCControl + "/" + ips.RungCodeExec, Position: Position(t.to),
				Action: fmt.Sprintf("drive %s from %s to %s/%s", l.LeadKey, rung, ips.RungPCControl, ips.RungCodeExec),
			}
			tpl = matchPatternTemplateScored(node, rung, "", ips.RungPCControl, "", templates)
		} else {
			fromCap := capLabel(node.GrantCapability)
			cv = ChainConversion{
				Kind: ChainConversionCapability, Lead: l.LeadKey, From: fromCap,
				To: string(CapabilityCodeExec), Position: Position(t.to),
				Action: fmt.Sprintf("convert %s@%s to %s@%s (drive %s)", fromCap, t.to, CapabilityCodeExec, t.to, l.LeadKey),
			}
			tpl = matchPatternTemplateScored(node, "", fromCap, "", string(CapabilityCodeExec), templates)
		}
		next := buildNextExperiment(cv, node, tpl)
		if convP <= 0 {
			convP = 1
		}
		out = append(out, ChainConversionPlan{
			LeadKey: l.LeadKey, Kind: cv.Kind, From: cv.From, To: cv.To,
			Position: cv.Position, EVGain: t.ev * convP, Chains: t.blocked,
			TemplateID: tpl.ID, TemplateName: tpl.Name,
			ConversionSteps: tpl.ConversionSteps, RequiredArtifacts: tpl.RequiredArtifacts,
			Oracle: tpl.Oracle, NextExperiment: next,
			GapEV: t.ev, GapBlocked: t.blocked, GapFrom: t.from, GapTo: t.to,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].EVGain != out[j].EVGain {
			return out[i].EVGain > out[j].EVGain
		}
		return out[i].LeadKey < out[j].LeadKey
	})
	return out
}

// chainNodeForLead finds the chain link (or combination leaf) whose LeadKey matches lead.
func chainNodeForLead(c ChainCandidate, lead string) ChainNode {
	for _, l := range c.Links {
		if l.LeadKey == lead {
			return l.ChainNode
		}
		for _, leaf := range chainLeaves(l.ChainNode) {
			if leaf.LeadKey == lead {
				return leaf
			}
		}
	}
	return ChainNode{LeadKey: lead}
}

// buildNextExperiment renders the concrete next action for one conversion plan.
func buildNextExperiment(cv ChainConversion, node ChainNode, tpl ExploitPatternTemplate) string {
	steps := strings.Join(tpl.ConversionSteps, "; ")
	if steps == "" {
		steps = "decode the primitive, prove input control, shape the target, capture the higher-rung artifact"
	}
	oracle := tpl.Oracle
	if oracle == "" {
		oracle = "distinct-victim artifact + deterministic oracle"
	}
	if cv.Kind == ChainConversionRung {
		return fmt.Sprintf("drive %s from %s to %s at %s using %s: %s; oracle: %s",
			cv.Lead, cv.From, cv.To, cv.Position, tpl.Name, steps, oracle)
	}
	return fmt.Sprintf("convert %s@%s to %s@%s on %s using %s: %s; oracle: %s",
		cv.From, cv.Position, cv.To, cv.Position, cv.Lead, tpl.Name, steps, oracle)
}

// ChainConversionReport is the `chain conversions` output.
type ChainConversionReport struct {
	TargetBuild string                `json:"target_build"`
	Plans       []ChainConversionPlan `json:"plans"`
	Templates   int                   `json:"templates"`
}

// ChainConversionPlansWithBlocks annotates each plan with the typed lease blocker of its lead
// (e.g. escalation-resource-blocker subtype=tart-vm / lab-base-absent). The hunter uses this to
// pick the first RUNNABLE conversion plan instead of re-leasing a blocked one.
func ChainConversionPlansWithBlocks(cands []ChainCandidate, templates []ExploitPatternTemplate, blocks map[string]string) []ChainConversionPlan {
	plans := ChainConversionPlans(cands, templates)
	for i := range plans {
		if reason, ok := blocks[leadRoutingIdentity(plans[i].LeadKey)]; ok {
			plans[i].BlockedBy = reason
		}
	}
	return plans
}

// DemoteCoolingDownPlans annotates each plan with the remaining escalation stale-cooldown of its lead
// (cooldowns keyed by leadRoutingIdentity; see EscalationStaleCooldowns) and STABLY demotes plans whose
// lead is currently cooling down below the runnable ones. The `chain conversions` STEER picks the first
// plan without blocked=/busy=, so this stops a reached-primitive conversion on its exponential stale
// backoff from being re-served as the first plan every cycle while the SAME backoff NextEscalation
// enforces is still active. The lead is never parked, terminated, or dropped (GATE-0c): it stays in the
// list and returns to its EV-ranked position the instant its cooldown elapses. No cooldowns => no change.
func DemoteCoolingDownPlans(plans []ChainConversionPlan, cooldowns map[string]int64) []ChainConversionPlan {
	if len(cooldowns) == 0 {
		return plans
	}
	for i := range plans {
		if sec := cooldowns[leadRoutingIdentity(plans[i].LeadKey)]; sec > 0 {
			plans[i].CoolingDownSec = sec
		}
	}
	// Tier within the EV-sorted list: an actionable runnable plan first, then a cooling-but-actionable
	// plan (still pickable, just on its backoff), then an unpickable plan (blocked= or busy=) last. The
	// STEER skips blocked/busy, so sinking them BELOW the cooling-actionable plan stops an unpickable plan
	// from truncating a cooling-actionable one out of the top-N -- which would drop the lead for the whole
	// cooldown window instead of merely de-prioritising it (a GATE-0c regression). Stable within a tier
	// preserves the incoming EV order.
	tierOf := func(p ChainConversionPlan) int {
		switch {
		case p.BlockedBy != "" || p.Busy:
			return 2
		case p.CoolingDownSec > 0:
			return 1
		default:
			return 0
		}
	}
	sort.SliceStable(plans, func(i, j int) bool {
		return tierOf(plans[i]) < tierOf(plans[j])
	})
	return plans
}

// AnnotateConversionPlansWithLeads attaches the lead's escalation context (build, evidence, concrete
// next mutation, progress attempts, wall reason) to each conversion plan and appends the concrete next
// mutation to NextExperiment. The matched template supplies the reusable exploit-development shape;
// the escalation's next_mutation supplies the lead-specific step the hunter must actually run, so a
// generic template never hides the concrete work already queued for the lead.
func AnnotateConversionPlansWithLeads(plans []ChainConversionPlan, escs map[string]Escalation) []ChainConversionPlan {
	byKey := map[string]Escalation{}
	for k, e := range escs {
		byKey[k] = e
		byKey[LeadRoutingIdentity(k)] = e
		byKey[LeadRoutingIdentity(e.LeadKey)] = e
	}
	out := make([]ChainConversionPlan, len(plans))
	copy(out, plans)
	for i := range out {
		e, ok := byKey[out[i].LeadKey]
		if !ok {
			e, ok = byKey[LeadRoutingIdentity(out[i].LeadKey)]
		}
		if !ok {
			continue
		}
		out[i].LeadBuild = e.Build
		out[i].LeadStatus = string(e.Status)
		out[i].LeadEvidence = e.Evidence
		out[i].LeadEvidenceMissing = escalationEvidencePathMissing(e.Evidence)
		out[i].LeadNextMutation = strings.TrimSpace(e.NextMutation)
		out[i].LeadAttemptsSinceProgress = e.AttemptsSinceProgress
		out[i].LeadWallReason = strings.TrimSpace(e.WallReason)
		if nm := out[i].LeadNextMutation; nm != "" && !strings.Contains(out[i].NextExperiment, nm) {
			out[i].NextExperiment += "; lead next mutation: " + nm
		}
	}
	return out
}

// AnnotateConversionPlansWithGapDemand attaches the chain composer's missing-transition demand to
// each conversion plan whose lead's Requires -> Grants would fill a ChainGap. GapEV is the aggregate
// EV of chains blocked by that transition, so a plan on the biggest gap is high-leverage even when
// its own EVGain is modest. Input plans and gaps are not mutated.
func AnnotateConversionPlansWithGapDemand(plans []ChainConversionPlan, escs map[string]Escalation, gaps []ChainGap) []ChainConversionPlan {
	type demand struct {
		ev      float64
		blocked int
		from    string
		to      string
	}
	byTransition := map[string]demand{}
	byConversion := map[string]demand{}
	for _, g := range gaps {
		if g.Kind == ChainConversionRung || g.Kind == ChainConversionCapability {
			from, to, pos, ok := parseGapConvert(g.Convert)
			if !ok {
				continue
			}
			key := g.Kind + "|" + from + "|" + to + "|" + pos
			d := byConversion[key]
			d.ev += g.EV
			d.blocked += g.BlockedChains
			d.from = from
			d.to = to
			byConversion[key] = d
			continue
		}
		key := string(g.From) + ">" + string(g.To)
		d := byTransition[key]
		d.ev += g.EV
		d.blocked += g.BlockedChains
		d.from = string(g.From)
		d.to = string(g.To)
		byTransition[key] = d
	}
	byKey := map[string]Escalation{}
	for k, e := range escs {
		byKey[k] = e
		byKey[LeadRoutingIdentity(k)] = e
		byKey[LeadRoutingIdentity(e.LeadKey)] = e
	}
	out := make([]ChainConversionPlan, len(plans))
	copy(out, plans)
	for i := range out {
		// A conversion plan's direct demand is the typed conversion gap it resolves
		// (e.g. register-control -> pc-control/code-exec @ kernel), not just the lead's
		// Requires -> Grants position transition.
		if out[i].Kind == ChainConversionRung || out[i].Kind == ChainConversionCapability {
			key := out[i].Kind + "|" + out[i].From + "|" + out[i].To + "|" + string(out[i].Position)
			if d, ok := byConversion[key]; ok && d.ev > 0 {
				out[i].GapEV = d.ev
				out[i].GapBlocked = d.blocked
				out[i].GapFrom = d.from
				out[i].GapTo = d.to
				continue
			}
		}
		e, ok := byKey[out[i].LeadKey]
		if !ok {
			e, ok = byKey[LeadRoutingIdentity(out[i].LeadKey)]
		}
		if !ok {
			continue
		}
		key := strings.TrimSpace(string(e.Requires)) + ">" + strings.TrimSpace(string(e.Grants))
		if d, ok := byTransition[key]; ok && d.ev > 0 {
			out[i].GapEV = d.ev
			out[i].GapBlocked = d.blocked
			out[i].GapFrom = d.from
			out[i].GapTo = d.to
		}
	}
	return out
}
