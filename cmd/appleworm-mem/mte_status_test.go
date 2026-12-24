package main

import (
	"io"
	"os"
	"strings"
	"testing"
)

func TestMTEStatusReportsHostBitsAndWorkaround(t *testing.T) {
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	cmdMTEStatus([]string{"-json"})
	w.Close()
	os.Stdout = old
	raw, _ := io.ReadAll(r)
	out := string(raw)
	if !strings.Contains(out, "host_mte") || !strings.Contains(out, "workaround") {
		t.Fatalf("mte-status JSON missing host_mte/workaround: %q", out)
	}
	if !strings.Contains(out, "FEAT_MTE") {
		t.Fatalf("mte-status JSON missing FEAT_MTE feature: %q", out)
	}
	if got := hostMTEFeature("hw.optional.arm.FEAT_MTE"); got == "" {
		t.Fatalf("hostMTEFeature returned empty")
	}
}
