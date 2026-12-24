package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/labresources"
)

func doctorHostSIP() (bool, bool, string) {
	res, err := loadLabResources("")
	if err != nil {
		return true, false, "skipped: lab resources unavailable: " + err.Error()
	}
	out, cmdErr := runDoctorCommand(4*time.Second, "csrutil", "status")
	return doctorHostSIPFromStatus(res, out, cmdErr)
}

func doctorHostSIPFromStatus(res labresources.Resources, csrutilOut string, csrutilErr error) (bool, bool, string) {
	hostID, expected, hostFound := runtimeHostExpectedSIP(res)
	if strings.TrimSpace(hostID) == "" {
		return true, false, "skipped: runtime_host unset"
	}
	if !hostFound || expected == "" {
		return true, false, fmt.Sprintf("runtime_host=%s expected_sip unset; bare-metal SIP capture gate skipped", hostID)
	}
	actual := parseDoctorHostSIPStatus(csrutilOut)
	if actual == "" {
		detail := fmt.Sprintf("runtime_host=%s expected_sip=%s actual_sip=unknown", hostID, expected)
		if csrutilErr != nil {
			detail += "; csrutil status unavailable: " + csrutilErr.Error()
		}
		if out := compactDoctorDetail(csrutilOut, 220); out != "" {
			detail += "; output=" + out
		}
		return false, true, detail + "; cannot prove bare-metal SIP capture state"
	}
	detail := fmt.Sprintf("runtime_host=%s expected_sip=%s actual_sip=%s", hostID, expected, actual)
	if actual == expected {
		return true, false, detail
	}
	detail += "; csrutil status: " + compactDoctorDetail(csrutilOut, 220)
	if expected == "on" && actual == "off" {
		detail += "; bare-metal SIP-on capture is invalid until SIP is enabled from Recovery and the host is rebooted; use verify-vm -sip-on for SIP-dependent claims until fixed"
	}
	return false, true, detail
}

func runtimeHostExpectedSIP(res labresources.Resources) (string, string, bool) {
	// Host-aware: resolve the host this process actually runs on (hostname match
	// against the hosts list) so a node declared with its own expected_sip is
	// judged by its own policy, not the runtime_host default's. Falls back to
	// the runtime_host entry when the hostname matches nothing.
	host := res.ResolveCurrentHost()
	hostID := strings.TrimSpace(host.ID)
	if hostID == "" {
		return "", "", false
	}
	if hostMatchesListedHost(res, host) {
		return hostID, strings.ToLower(strings.TrimSpace(host.ExpectedSIP)), true
	}
	return hostID, "", false
}

func parseDoctorHostSIPStatus(out string) string {
	low := strings.ToLower(out)
	switch {
	case strings.Contains(low, "integrity protection status: disabled"):
		return "off"
	case strings.Contains(low, "integrity protection status: enabled"):
		return "on"
	default:
		return ""
	}
}

func hostMatchesListedHost(res labresources.Resources, host labresources.Host) bool {
	for _, h := range res.Hosts {
		if strings.EqualFold(strings.TrimSpace(h.ID), strings.TrimSpace(host.ID)) {
			return true
		}
	}
	return false
}
