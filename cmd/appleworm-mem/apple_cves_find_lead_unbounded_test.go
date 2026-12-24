package main

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// appleCVEFindLeadRow once scanned a fixed 10000-row window, so rows past it (the
// oldest advisories) were unreachable by -lead once the matrix outgrew the cap.
func TestAppleCVEFindLeadRowReachesOldestRowPastTenThousand(t *testing.T) {
	dir := t.TempDir()
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	mk := func(i int, version string) intelligence.AppleCVEMatrixRow {
		return intelligence.AppleCVEMatrixRow{
			CVEID: fmt.Sprintf("CVE-2026-%06d", i), AdvisoryURL: "https://support.apple.com/en-us/1",
			ReleaseName: "macOS " + version, Product: "macOS", Version: version, Component: "C",
			Category: "memory-corruption", Status: "needs-diff", Priority: 50, UpdatedAt: time.Now(),
			LeadKey:          fmt.Sprintf("apple-cve-fixture-%06d", i),
			MissReviewStatus: "complete", MissReviewRootCause: "already-found",
			MissReviewAPPLEWORMChange: "no-change-justified", MissReviewEvidence: "fixture",
		}
	}
	oldest := mk(0, "13.0")
	if err := store.UpsertMatrixRow(ctx, oldest); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 10050; i++ {
		if err := store.UpsertMatrixRow(ctx, mk(i, "27.3")); err != nil {
			t.Fatal(err)
		}
	}
	got, err := appleCVEFindLeadRow(ctx, store, oldest.LeadKey)
	if err != nil || got.LeadKey != oldest.LeadKey {
		t.Fatalf("oldest row unreachable: %v %q", err, got.LeadKey)
	}
	if _, err := appleCVEFindLeadRow(ctx, store, "apple-cve-absent"); err == nil {
		t.Fatal("absent lead must still error")
	}
}
