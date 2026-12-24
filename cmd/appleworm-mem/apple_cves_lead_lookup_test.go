package main

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// RED/GREEN for the 2026-12-24 source request: appleCVEFindLeadRow scanned a
// Limit:10000 newest-first matrix, so once apple_cve_matrix grew past 10000
// rows (11025 live) the oldest rows became unreachable and `apple-cves mark
// -lead` reported "no apple CVE matrix row matched lead" for rows present in
// cve.db. The fix is an exact WHERE lead_key lookup, not a raised constant.
func TestAppleCVEFindLeadRowReachesOldestRowPastTenThousand(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	dbPath := filepath.Join(dir, "cve.db")
	store, err := intelligence.NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })

	// Seed 10001 rows directly (fast) with the target row carrying the OLDEST
	// version so a newest-first capped scan would never reach it.
	raw, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	tx, err := raw.Begin()
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := tx.Prepare(`INSERT INTO apple_cve_matrix
		(cve_id, advisory_url, release_name, release_date, product, version, component, impact, description, available_for, category, vuln_class, status, lead_key, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		t.Fatal(err)
	}
	const oldestLead = "apple-cve-cve-2024-44240-visionos-2-1-coretext"
	for i := 0; i < 10001; i++ {
		cve := "CVE-2026-90000"
		version := "27.4"
		component := "CoreText"
		lead := "apple-cve-cve-2026-90000-macos-27-4-coretext"
		if i == 0 {
			cve = "CVE-2024-44240"
			version = "2.1"
			component = "CoreText"
			lead = oldestLead
		}
		if _, err := stmt.Exec(cve, "https://support.apple.com/example", "macOS 27.4", "2026-12-01",
			"macOS", version, component, "impact", "description", "macOS", "memory-corruption", "memory corruption",
			"unmapped", lead, "2026-12-24T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	if err := stmt.Close(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	row, err := appleCVEFindLeadRow(context.Background(), store, oldestLead)
	if err != nil {
		t.Fatalf("oldest row unreachable past 10000 rows: %v", err)
	}
	if row.LeadKey != oldestLead {
		t.Fatalf("lead_key=%q, want %q", row.LeadKey, oldestLead)
	}

	// Opposite edge: an absent lead still fails closed with the same message.
	if _, err := appleCVEFindLeadRow(context.Background(), store, "apple-cve-cve-1999-0001-macos-1-0-nope"); err == nil {
		t.Fatal("absent lead must still error")
	}
}

// RED/GREEN for the second defect in the same request: the filter-path mark
// (`-cve/-product/-component`) printed blocker=<code> but never persisted
// diff_blocker_code. A stated code must be written; an unstated code keeps the
// legacy prose inference and leaves the column untouched.
func TestAppleCVEMarkFilterPathPersistsTypedBlocker(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	lead := "apple-cve-cve-2024-44282-visionos-2-1-foundation"
	seedAppleCVERow(t, dir, intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2024-44282",
		AdvisoryURL:  "https://support.apple.com/example-44282",
		ReleaseName:  "visionOS 2.1",
		Product:      "visionOS",
		Version:      "2.1",
		Component:    "Foundation",
		Status:       "unmapped",
		LeadKey:      lead,
	})
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()

	if err := store.MarkWithBlocker(ctx, "CVE-2024-44282", "", "visionOS", "Foundation", "deferred", "probe evidence", intelligence.AppleCVEBlockerMissingInput); err != nil {
		t.Fatal(err)
	}
	row, err := appleCVEFindLeadRow(ctx, store, lead)
	if err != nil {
		t.Fatal(err)
	}
	if row.DiffBlockerCode != intelligence.AppleCVEBlockerMissingInput {
		t.Fatalf("diff_blocker_code=%q, want %q persisted through the filter path", row.DiffBlockerCode, intelligence.AppleCVEBlockerMissingInput)
	}

	// Opposite edge: an unstated blocker keeps legacy prose inference and does
	// not clobber the persisted typed code.
	if err := store.Mark(ctx, "CVE-2024-44282", "", "visionOS", "Foundation", "needs-diff", "mapped target /System/Library/Frameworks/Foundation.framework/Foundation"); err != nil {
		t.Fatal(err)
	}
	row, err = appleCVEFindLeadRow(ctx, store, lead)
	if err != nil {
		t.Fatal(err)
	}
	if row.Status != "needs-diff" {
		t.Fatalf("status=%q, want needs-diff for prose without blocker phrases", row.Status)
	}
	if row.DiffBlockerCode != intelligence.AppleCVEBlockerMissingInput {
		t.Fatalf("unstated blocker clobbered persisted code: %q", row.DiffBlockerCode)
	}
}

// RED/GREEN for the package-status source request: -required-sip NONE was
// rejected by CLI validation before writePackageStatusRecord's clear sentinel
// could run, leaving required_sip=on sticky with no in-CLI way to clear it.
func TestPackageStatusRequiredSIPNoneClearsStickyValue(t *testing.T) {
	dir := t.TempDir()
	writePackageStatusRecord(dir, packageStatusRecord{
		Status:       "hold",
		Reason:       "target-exact-vm-base-missing",
		BlockerClass: "lab-base-absent",
		Owner:        "autonomous",
		Lead:         "iconservicesagent-self-located-pointer-chase",
		RequiredBase: "macos-27.4-26d5036l-sipon",
		RequiredSIP:  "on",
	})
	if got := readPackageStatusFile(dir).RequiredSIP; got != "on" {
		t.Fatalf("fixture required_sip=%q, want on", got)
	}
	cmdPackageStatus([]string{
		"-dir", dir,
		"-status", "hold",
		"-required-sip", "NONE",
		"-blocker-class", "current-build-proof",
		"-next-action", "x",
	})
	got := readPackageStatusFile(dir)
	if got.RequiredSIP != "" {
		t.Fatalf("required_sip=%q, want cleared by NONE sentinel", got.RequiredSIP)
	}

	// Opposite edges: the typed states and the sentinel pass validation; an
	// unknown value still fails closed.
	for _, ok := range []string{"", "on", "ON", "off", "NONE", "none"} {
		if err := validatePackageStatusRequiredSIPFlag(ok); err != nil {
			t.Errorf("valid -required-sip %q rejected: %v", ok, err)
		}
	}
	if err := validatePackageStatusRequiredSIPFlag("maybe"); err == nil {
		t.Error("unknown -required-sip accepted")
	}
}
