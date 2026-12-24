package learning

import (
	"fmt"
	"os"
	"os/exec"
	"testing"
)

func TestActiveLeaseReclaimsDeadPIDHolder(t *testing.T) {
	SetDataRoot(t.TempDir())
	live := fmt.Sprintf("pid-%d", os.Getpid())
	if !LeaseLead("live-key", live, 1800) {
		t.Fatal("should grant live-key to a live pid worker")
	}
	if !ActiveLease("live-key") {
		t.Fatal("a lease held by a LIVE pid must stay active")
	}
	cmd := exec.Command("/usr/bin/true")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadPID := cmd.Process.Pid
	_ = cmd.Wait()
	dead := fmt.Sprintf("pid-%d", deadPID)
	if !LeaseLead("dead-key", dead, 1800) {
		t.Fatal("should grant dead-key (free at acquire time)")
	}
	if ActiveLease("dead-key") {
		t.Fatal("a lease held by a DEAD pid must be reclaimed (ActiveLease=false)")
	}
	if !LeaseLead("dead-key", live, 1800) {
		t.Fatal("a live worker must be able to claim the reclaimed key")
	}
	if !LeaseLead("cyc-key", "cycle-99-123", 1800) {
		t.Fatal("should grant cycle-keyed key")
	}
	if !ActiveLease("cyc-key") {
		t.Fatal("a cycle-keyed unexpired lease must stay active (TTL-governed, not liveness)")
	}
}
