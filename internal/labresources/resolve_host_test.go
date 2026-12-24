package labresources

import "testing"

func TestResolveCurrentHostMatchesHostnameAndShortName(t *testing.T) {
	// The resolver must match the running hostname against host ID, full Name,
	// and short Name (before the first dot) so a node declared as id: blastoise
	// resolves on a host whose hostname is exactly "blastoise", and the m2 entry
	// (name: totoro.home) still resolves from hostname "totoro".
	res := Resources{
		RuntimeHost: "m2",
		Hosts: []Host{
			{ID: "m2", Name: "totoro.home", ExpectedSIP: "off", Capabilities: []string{"tart"}},
			{ID: "blastoise", Name: "blastoise.home", ExpectedSIP: "on", Capabilities: []string{"mlx"}},
		},
	}
	for hostname, wantID := range map[string]string{
		"blastoise":       "blastoise",
		"blastoise.home":  "blastoise",
		"totoro":          "m2",
		"totoro.home":     "m2",
		"unknown.example": "m2",
	} {
		got := res.ResolveCurrentHostFromHostname(hostname)
		if got.ID != wantID {
			t.Fatalf("hostname %q resolved to %q, want %q", hostname, got.ID, wantID)
		}
	}
}

func TestResolveCurrentHostFallsBackToRuntimeHost(t *testing.T) {
	res := Resources{
		RuntimeHost: "m2",
		Hosts:       []Host{{ID: "m2", Name: "totoro.home", ExpectedSIP: "off"}},
	}
	host := res.ResolveCurrentHostFromHostname("someothernode")
	if host.ID != "m2" {
		t.Fatalf("fallback resolved %q, want runtime_host m2", host.ID)
	}
}

func TestResolveCurrentHostHasCapability(t *testing.T) {
	host := Host{ID: "blastoise", Capabilities: []string{"mlx", "gui-session"}}
	if host.HasCapability("tart") {
		t.Fatalf("host without tart capability reported tart")
	}
	if !host.HasCapability("mlx") {
		t.Fatalf("host with mlx capability did not report mlx")
	}
}
