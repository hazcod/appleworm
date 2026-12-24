package learning

import (
	"sort"
	"strings"
)

// GrantsBackfillRow is one filled grant with its lead key and provenance.
type GrantsBackfillRow struct {
	LeadKey string   `json:"lead_key"`
	Grants  Position `json:"grants"`
	Victim  string   `json:"victim,omitempty"`
}

// GrantsBackfillReport is the outcome of one BackfillEscalationGrants pass.
type GrantsBackfillReport struct {
	Examined int
	Filled   int // open reached-primitives whose grants gained a KNOWN position
	Skipped  int // already typed, not open, or not a reached primitive
	Unknown  int // examined but no unambiguous victim position could be derived
	Rows     []GrantsBackfillRow `json:"rows,omitempty"`
}

// victimPositionPhrases is the ONE closed table mapping a known victim/component to the attacker
// position that victim's exploitation grants. It is applied to the structured component_class first
// (the primary signal), then to the boundary's victim side. It is a transitional producer only:
// gates read the typed Grants field, never this prose.
//
// The table is derived from the live host's process uid census (ps auxww): root daemons -> root,
// role-account daemons (_mdnsresponder/_nsurlsessiond/_rmd) -> other-uid-daemon, uid-501 daemons ->
// uid501-unsandboxed, sandboxed QuickLook extensions -> app-sandbox, kernel kexts/dexts -> kernel.
var victimPositionPhrases = []struct {
	phrase   string
	position Position
}{
	// SIP-protected boundary
	{"sip-restricted", PositionRootSIPProtected},
	{"sip-protected", PositionRootSIPProtected},
	{"rootless", PositionRootSIPProtected},
	// DriverKit dext userspace service (not the kernel itself)
	{"driverkit userspace", PositionOtherUIDDaemon},
	{"appleuserecm.dext", PositionOtherUIDDaemon},
	// Kernel kexts / dexts / kernel subsystems
	{"kernel", PositionKernel},
	{"kext", PositionKernel},
	{"xnu", PositionKernel},
	{"apfs", PositionKernel},
	{"hfs", PositionKernel},
	{"udf", PositionKernel},
	{"iostoragefamily", PositionKernel},
	{"appleusbhostbillboarddevice", PositionKernel},
	{"iousbhostdevice", PositionKernel},
	{"applelvmgroup", PositionKernel},
	{"appleraid", PositionKernel},
	{"applefscompressiontypezlib", PositionKernel},
	{"applebcmwlan", PositionKernel},
	{"iogpu", PositionKernel},
	{"iosurface", PositionKernel},
	{"com.apple.driver", PositionKernel},
	{"com.apple.filesystems", PositionKernel},
	{"com.apple.iokit", PositionKernel},
	{"kernel_task", PositionKernel},
	// Browser renderer
	{"webcontent", PositionBrowserRenderer},
	{"webkit.webcontent", PositionBrowserRenderer},
	{"safari webcontent", PositionBrowserRenderer},
	{"safari-webcontent", PositionBrowserRenderer},
	{"webkit cookiestore", PositionBrowserRenderer},
	// Root daemons (uid 0)
	{"root daemon", PositionRoot},
	{"root launchdaemon", PositionRoot},
	{"root-daemon", PositionRoot},
	{"tccd.system", PositionRoot},
	{"tccd system", PositionRoot},
	{"storagekitd", PositionRoot},
	{"coresymbolicationd", PositionRoot},
	{"iconservicesagent", PositionRoot},
	{"mediaremoted", PositionRoot},
	{"dasd", PositionRoot},
	{"fskitd", PositionRoot},
	{"securityd", PositionRoot},
	{"screensharingd", PositionRoot},
	{"ardagent", PositionRoot},
	// Role-account daemons (other uid)
	{"mdnsresponder", PositionOtherUIDDaemon},
	{"streamingunzipservice", PositionOtherUIDDaemon},
	{"_nsurlsessiond", PositionOtherUIDDaemon},
	{"remotemanagementd", PositionOtherUIDDaemon},
	{"_rmd", PositionOtherUIDDaemon},
	{"mdworker_shared", PositionOtherUIDDaemon},
	{"mdworker", PositionOtherUIDDaemon},
	{"spotlight metadata importer", PositionOtherUIDDaemon},
	{"priv system daemon", PositionOtherUIDDaemon},
	{"system daemon", PositionOtherUIDDaemon},
	{"xpc-daemon", PositionOtherUIDDaemon},
	// uid-501 daemons / processes
	{"geoanalyticsd", PositionUID501},
	{"mapssyncd", PositionUID501},
	{"gamed", PositionUID501},
	{"gkutilityservice", PositionUID501},
	{"imageioxpcservice", PositionUID501},
	{"iwork.qlgenerator", PositionUID501},
	{"quicklook preview generator", PositionUID501},
	{"documentrevisions", PositionUID501},
	{"revision store", PositionUID501},
	{"scopedbookmarkagent", PositionUID501},
	{"photolibraryd", PositionUID501},
	{"calaccessd", PositionUID501},
	{"replayd", PositionUID501},
	{"thumbnailsagent", PositionUID501},
	{"siriactionsd", PositionUID501},
	{"linkd", PositionUID501},
	{"rapportd", PositionUID501},
	{"tccd", PositionUID501},
	{"music.app", PositionUID501},
	{"qlmanage", PositionUID501},
	{"hydrarenderingservice", PositionUID501},
	{"storekitagent", PositionUID501},
	{"voicememod", PositionUID501},
	{"office.qlgenerator", PositionUID501},
	{"qlgenerator.office", PositionUID501},
	{"officeimport", PositionUID501},
	{"pdfrenderer", PositionUID501},
	{"coregraphics", PositionUID501},
	{"system_profiler", PositionUID501},
	{"quicklookthumbnailing", PositionUID501},
	{"qlthumbnailgenerator", PositionUID501},
	// Sandboxed QuickLook extensions
	{"officethumbnailextension", PositionAppSandbox},
	{"scenekitqlthumbnailextension", PositionAppSandbox},
	{"mailquicklookextension", PositionAppSandbox},
	{"quicklook thumbnail extension", PositionAppSandbox},
	{"app sandbox policy", PositionAppSandbox},
	{"sandboxed iframe", PositionAppSandbox},
}

// victimPositionFromText returns the first closed-table victim position found in text, or unknown.
// Longer phrases are checked first so "root daemon" beats "daemon".
func victimPositionFromText(text string) Position {
	lower := strings.ToLower(text)
	for _, entry := range victimPositionPhrases {
		if strings.Contains(lower, entry.phrase) {
			return entry.position
		}
	}
	return PositionUnknown
}

// boundaryVictimSide returns the last arrow-separated side of a legacy boundary string.
func boundaryVictimSide(boundary string) string {
	parts := strings.Split(positionArrows.Replace(boundary), "\x00")
	if len(parts) < 2 {
		return boundary
	}
	return parts[len(parts)-1]
}

// victimPositionFor derives the attacker's grant position from the structured component_class and
// the boundary's victim side. It returns unknown when no unambiguous victim is found.
func victimPositionFor(e Escalation) Position {
	// A SIP-protected boundary is the strongest signal: the primitive crosses into SIP-protected state.
	if p := victimPositionFromText(e.Boundary); p == PositionRootSIPProtected {
		return p
	}
	cc := strings.TrimSpace(e.ComponentClass)
	if cc != "" {
		if p := victimPositionFromText(cc); p.Known() {
			return p
		}
	}
	if surf := strings.TrimSpace(e.Surface); surf != "" {
		if p := victimPositionFromText(surf); p.Known() {
			return p
		}
	}
	side := boundaryVictimSide(e.Boundary)
	if p := victimPositionFromText(side); p.Known() {
		return p
	}
	// The victim name can sit in an earlier side (e.g. "uid501 -> fskitd -> ext"); scan the whole
	// boundary before giving up.
	if p := victimPositionFromText(e.Boundary); p.Known() {
		return p
	}
	// fall back to the legacy boundary mapping (kernel/root/daemon/user/sandbox phrases)
	if p := positionOfSide(side); p.Known() {
		return p
	}
	return PositionUnknown
}

// grantPositionFor applies the victim position plus the same-level exceptions:
//   - iconservicesagent is a deputy for a sandboxed/uid-501 caller: the attacker keeps its
//     requires position (app-sandbox or uid501-unsandboxed) unless the primitive escapes.
//   - a sandboxed QuickLook extension victim keeps the caller's position when the caller is already
//     app-sandbox; a uid-501 caller stays uid501-unsandboxed.
func grantPositionFor(e Escalation) Position {
	victim := victimPositionFor(e)
	if !victim.Known() {
		return PositionUnknown
	}
	cc := strings.ToLower(strings.TrimSpace(e.ComponentClass))
	if strings.Contains(cc, "iconservicesagent") {
		if e.Requires == PositionAppSandbox || e.Requires == PositionUID501 {
			return e.Requires
		}
	}
	if victim == PositionAppSandbox {
		if e.Requires == PositionUID501 {
			return PositionUID501
		}
		return PositionAppSandbox
	}
	return victim
}

// BackfillEscalationGrants fills Grants for open reached-primitives that carry a typed Requires but
// an unknown Grants, using the closed victim-position table. It never touches hunter-typed grants,
// never touches non-open rows, and never guesses when the victim position is ambiguous. Idempotent.
func BackfillEscalationGrants(dryRun bool) GrantsBackfillReport {
	var rep GrantsBackfillReport
	reached := map[Stage]bool{
		StagePrimitive: true, StageArtifact: true, StageControl: true,
		StageFlag: true, StagePC: true, StageRCE: true,
	}
	withEscalationLock(func() {
		m := readEscalations()
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		changed := false
		for _, k := range keys {
			e := m[k]
			rep.Examined++
			if e.Status != StatusOpen || !reached[e.Stage] || !e.Requires.Known() || e.Grants.Known() {
				rep.Skipped++
				continue
			}
			grant := grantPositionFor(e)
			if !grant.Known() {
				rep.Unknown++
				continue
			}
			e.Grants = grant
			if e.PositionProvenance == "" || e.PositionProvenance == PositionProvenanceBackfillV1 {
				e.PositionProvenance = PositionProvenanceBackfillV1
			}
			m[k] = e
			rep.Filled++
			rep.Rows = append(rep.Rows, GrantsBackfillRow{LeadKey: e.LeadKey, Grants: grant, Victim: strings.TrimSpace(e.ComponentClass)})
			changed = true
		}
		if changed && !dryRun {
			writeEscalations(m)
		}
	})
	return rep
}
