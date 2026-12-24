package main

import (
	"flag"
	"fmt"
	"os/exec"
	"strings"
)

// `mte-status`: report the host's Memory Tagging Extension feature bits and the non-MTE workaround.
// On an MTE host (FEAT_MTE=1, e.g. Apple M5), a userspace OOB/UAF can tag-fault as
// EXC_ARM_MTE_TAGCHECK_FAIL instead of a genuine data abort. The configured Tart VM guest reports
// FEAT_MTE=0 (verified on an M5 Ultra host: macos-27.4-26d5036l-sipon guest FEAT_MTE=0, SIP-on),
// so verify-vm is the non-MTE reproduction lane.

func hostMTEFeature(name string) string {
	out, err := exec.Command("sysctl", "-n", name).Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

func cmdMTEStatus(args []string) {
	fs := flag.NewFlagSet("mte-status", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "emit the host MTE feature bits as JSON")
	_ = fs.Parse(args)
	bits := map[string]string{
		"hw.optional.arm.FEAT_MTE":  hostMTEFeature("hw.optional.arm.FEAT_MTE"),
		"hw.optional.arm.FEAT_MTE2": hostMTEFeature("hw.optional.arm.FEAT_MTE2"),
		"hw.optional.arm.FEAT_MTE3": hostMTEFeature("hw.optional.arm.FEAT_MTE3"),
		"hw.optional.arm.FEAT_MTE4": hostMTEFeature("hw.optional.arm.FEAT_MTE4"),
	}
	mte := bits["hw.optional.arm.FEAT_MTE"] == "1"
	workaround := ""
	if mte {
		workaround = "host has MTE (FEAT_MTE=1): run the PoC in a Tart VM guest via `verify-vm` (guest FEAT_MTE=0, SIP-on) for a non-MTE data abort; the configured SIP-on base is non-MTE. Do not treat an EXC_ARM_MTE_TAGCHECK_FAIL on the host as the exploitability oracle."
	} else {
		workaround = "host is non-MTE (FEAT_MTE=0): on-host reproduction gives genuine data aborts."
	}
	if *jsonOut {
		emitJSON(map[string]any{"features": bits, "host_mte": mte, "workaround": workaround})
		return
	}
	fmt.Printf("host MTE features: FEAT_MTE=%s FEAT_MTE2=%s FEAT_MTE3=%s FEAT_MTE4=%s\n",
		bits["hw.optional.arm.FEAT_MTE"], bits["hw.optional.arm.FEAT_MTE2"],
		bits["hw.optional.arm.FEAT_MTE3"], bits["hw.optional.arm.FEAT_MTE4"])
	fmt.Printf("host_mte=%v\n", mte)
	fmt.Printf("workaround: %s\n", workaround)
}
