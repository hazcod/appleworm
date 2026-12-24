package learning

import (
	"strconv"
	"strings"

	"github.com/hazcod/appleworm/internal/labresources"
)

// LatestBetaBuild returns the build of the newest staged validation base that is
// AHEAD of the live host's macOS version — the latest beta staged as a SIP-on
// Tart base so validation is decoupled from a lagging host (beta=max-payout,
// CLAUDE.md). When no staged base is ahead of the host, the host build itself is
// the newest build and is returned. Derived at runtime from the typed lab
// inventory and sw_vers; never hardcoded.
func LatestBetaBuild() string {
	res, ok := LabResourcesInventory()
	hostVersion := labresources.HostMacOSVersion()
	hostBuild := labresources.HostBuild()
	if hostBuild == "" {
		hostBuild = CurrentHostBuild()
	}
	if !ok || hostVersion == "" {
		return hostBuild
	}
	bestVersion, bestBuild := "", ""
	for _, base := range res.Tart.Bases {
		if !strings.EqualFold(strings.TrimSpace(base.SIP), "on") {
			continue
		}
		version := strings.TrimSpace(base.MacOSVersion)
		build := strings.TrimSpace(base.Build)
		if version == "" || build == "" {
			continue
		}
		if !appleVersionOlder(hostVersion, version) {
			continue // base is not ahead of the host
		}
		if bestVersion == "" || appleVersionOlder(bestVersion, version) {
			bestVersion, bestBuild = version, build
		}
	}
	if bestBuild != "" {
		return bestBuild
	}
	return hostBuild
}

// appleVersionOlder reports a < b for dotted numeric macOS versions. Missing
// trailing components compare as zero; unparseable input is not older.
func appleVersionOlder(a, b string) bool {
	left, okLeft := parseDottedVersion(a)
	right, okRight := parseDottedVersion(b)
	if !okLeft || !okRight {
		return false
	}
	for i := 0; i < len(left) || i < len(right); i++ {
		l, r := 0, 0
		if i < len(left) {
			l = left[i]
		}
		if i < len(right) {
			r = right[i]
		}
		if l != r {
			return l < r
		}
	}
	return false
}

func parseDottedVersion(v string) ([]int, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, false
	}
	parts := strings.Split(v, ".")
	out := make([]int, 0, len(parts))
	for _, part := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || n < 0 {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}
