package learning

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hazcod/appleworm/internal/labresources"
)

func writeValidationTargetConfig(t *testing.T, bases string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "lab-resources.yaml")
	body := `version: 1
runtime_host: test
hosts: []
tart:
  clone_prefix: test-vm-
  managed_sip_bases:
    source: live-host
  protected_bases:
    - macos-27.4-26d5036l-sipon
  bases:
` + bases
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	t.Setenv(labresources.EnvConfigPath, path)
	ResetLabResourcesCache()
	t.Cleanup(ResetLabResourcesCache)
}

func TestLatestBetaBuildPicksStagedBaseAheadOfHost(t *testing.T) {
	writeValidationTargetConfig(t, `    - name: macos-27.4-26d5036l-sipon
      macos_version: "27.4"
      build: 26D5036l
      sip: "on"
      role: cve-victim
      status: protected
`)
	t.Setenv(labresources.EnvHostVersion, "27.3.1")
	t.Setenv(labresources.EnvHostBuild, "26C91")
	if got := LatestBetaBuild(); got != "26D5036l" {
		t.Fatalf("LatestBetaBuild() = %q, want staged beta build 26D5036l", got)
	}
}

func TestLatestBetaBuildFallsBackToHostWhenNoBaseAhead(t *testing.T) {
	writeValidationTargetConfig(t, `    - name: macos-27.4-26d5036l-sipon
      macos_version: "27.4"
      build: 26D5036l
      sip: "on"
      role: cve-victim
      status: protected
`)
	t.Setenv(labresources.EnvHostVersion, "27.5")
	t.Setenv(labresources.EnvHostBuild, "27E123")
	if got := LatestBetaBuild(); got != "27E123" {
		t.Fatalf("LatestBetaBuild() = %q, want host build 27E123", got)
	}
}

func TestLatestBetaBuildIgnoresSIPOffBaseAhead(t *testing.T) {
	writeValidationTargetConfig(t, `    - name: macos-27.4-26d5036l-sipon
      macos_version: "27.4"
      build: 26D5036l
      sip: "on"
      role: cve-victim
      status: protected
    - name: macos-27.5-27e999-sipoff
      macos_version: "27.5"
      build: 27E999
      sip: "off"
      role: cve-victim
      status: protected
`)
	t.Setenv(labresources.EnvHostVersion, "27.3.1")
	t.Setenv(labresources.EnvHostBuild, "26C91")
	if got := LatestBetaBuild(); got != "26D5036l" {
		t.Fatalf("LatestBetaBuild() = %q, want SIP-on beta build 26D5036l", got)
	}
}

func TestLatestBetaBuildPicksHighestAheadBase(t *testing.T) {
	writeValidationTargetConfig(t, `    - name: macos-27.4-26d5036l-sipon
      macos_version: "27.4"
      build: 26D5036l
      sip: "on"
      role: cve-victim
      status: protected
    - name: macos-27.5-27e999-sipon
      macos_version: "27.5"
      build: 27E999
      sip: "on"
      role: cve-victim
      status: protected
`)
	t.Setenv(labresources.EnvHostVersion, "27.3.1")
	t.Setenv(labresources.EnvHostBuild, "26C91")
	if got := LatestBetaBuild(); got != "27E999" {
		t.Fatalf("LatestBetaBuild() = %q, want highest staged build 27E999", got)
	}
}
