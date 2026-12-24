package learning

import (
	"testing"

	"github.com/hazcod/appleworm/internal/ips"
)

// Fixture mirrors the StreamingUnzipService commpage-user read-address Target Flag capture on
// 27.4/26D5036l SIP-on: uid242 victim, ESR 0x92000004 (byte read Translation fault, WnR=0),
// FAR 0x239b174c9611e04b = _COMM_PAGE_ASB_TARGET_ADDRESS (above MACH_VM_MAX). ips.Parse classifies
// it as oob-read-dos; the gate must admit it as a commpage-user read-address flag, not a DoS.
const commpageUserReadAddressFlagIPSFixture = `{"app_name":"com.apple.StreamingUnzipService","bug_type":"309","os_version":"macOS 27.4 (26D5036l)"}
{"procName":"com.apple.StreamingUnzipService","procPath":"\/usr\/libexec\/StreamingUnzipService","userID":242,"faultingThread":0,"exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV"},"threads":[{"triggered":true,"id":1,"threadState":{"esr":{"value":2449473540,"description":"(Data Abort) byte read Translation fault"},"far":{"value":2565670030420336715}},"frames":[{"imageIndex":0,"imageOffset":5460,"symbol":"deflate"}]}],"usedImages":[{"name":"StreamingZip"}]}`

func TestCommpageUserReadAddressFlagBanks(t *testing.T) {
	p := writeFixtureIPS(t, "streamingunzip-asb-flag.ips", commpageUserReadAddressFlagIPSFixture)
	if !crashIPSProves(p, "0x239b174c9611e04b") {
		t.Fatal("commpage-user read-address flag capture (FAR above MACH_VM_MAX, byte read) must prove")
	}
	if crashIPSNeg(p) {
		t.Fatal("commpage-user read-address flag capture must not be downgraded as a recoverable DoS")
	}
}

func TestCommpageUserReadAddressFlagRequiresHighFAR(t *testing.T) {
	// Same victim/ESR but FAR below MACH_VM_MAX: an ordinary OOB read, not the commpage-user flag.
	low := `{"app_name":"com.apple.StreamingUnzipService","bug_type":"309","os_version":"macOS 27.4 (26D5036l)"}
{"procName":"com.apple.StreamingUnzipService","procPath":"\/usr\/libexec\/StreamingUnzipService","userID":242,"faultingThread":0,"exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV"},"threads":[{"triggered":true,"id":1,"threadState":{"esr":{"value":2449473540,"description":"(Data Abort) byte read Translation fault"},"far":{"value":4429185024}},"frames":[{"imageIndex":0,"imageOffset":5460,"symbol":"deflate"}]}],"usedImages":[{"name":"StreamingZip"}]}`
	rep := ips.Parse(low)
	if commpageUserReadAddressFlag(rep, "") {
		t.Fatal("a byte read below MACH_VM_MAX is not a commpage-user read-address flag")
	}
}
