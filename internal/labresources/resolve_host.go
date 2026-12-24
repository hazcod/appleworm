package labresources

import (
	"os"
	"strings"
)

// shortHostname strips everything after the first dot so "totoro.home" and
// "totoro" both match a host declared with name: totoro.home.
func shortHostname(s string) string {
	if i := strings.IndexByte(s, '.'); i >= 0 {
		return s[:i]
	}
	return s
}

// HasCapability reports whether the host declares the named capability.
// Doctor/runner actions that need a per-host capability (tart, gui-session, ...)
// gate on this; absence must surface a skip note, never silently drop the check.
func (h Host) HasCapability(capability string) bool {
	want := strings.ToLower(strings.TrimSpace(capability))
	if want == "" {
		return false
	}
	for _, c := range h.Capabilities {
		if strings.ToLower(strings.TrimSpace(c)) == want {
			return true
		}
	}
	return false
}

// ResolveCurrentHostFromHostname matches hostname against host ID, full Name,
// short Name, and Address, preferring an exact ID/Name/Address match over the
// short-name match, and falls back to the runtime_host entry when nothing
// matches so a config that predates the node's own entry keeps its old
// behavior. This is the single source of "which host am I running on" for
// doctor and runner gates; do not re-derive it from prose or env strings.
func (r Resources) ResolveCurrentHostFromHostname(hostname string) Host {
	hostID := strings.ToLower(strings.TrimSpace(r.RuntimeHost))
	fallback := Host{ID: hostID}
	full := strings.ToLower(strings.TrimSpace(hostname))
	short := shortHostname(full)
	shortMatch := Host{}
	shortFound := false
	for _, h := range r.Hosts {
		id := strings.ToLower(strings.TrimSpace(h.ID))
		name := strings.ToLower(strings.TrimSpace(h.Name))
		nameShort := shortHostname(name)
		addr := strings.ToLower(strings.TrimSpace(h.Address))
		if full != "" && (full == id || full == name || full == addr) {
			return h
		}
		if short != "" && (short == id || short == nameShort || short == addr) && !shortFound {
			shortMatch, shortFound = h, true
		}
	}
	if shortFound {
		return shortMatch
	}
	for _, h := range r.Hosts {
		if strings.ToLower(strings.TrimSpace(h.ID)) == hostID {
			return h
		}
	}
	return fallback
}

// ResolveCurrentHost resolves the running host via os.Hostname().
func (r Resources) ResolveCurrentHost() Host {
	hostname, _ := os.Hostname()
	return r.ResolveCurrentHostFromHostname(hostname)
}
