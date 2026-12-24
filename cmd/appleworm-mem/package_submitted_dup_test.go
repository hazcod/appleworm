package main

import (
	"path/filepath"
	"testing"
)

func TestPackageStableSlugStripsCurrentTimestamp(t *testing.T) {
	// Regression for the stale submissionIDRe (178\d{7}): a current 179x/1798x
	// unix-second prefix must be stripped so the stable slug of a regenerated
	// package equals the original's.
	cases := map[string]string{
		"submissions/1797536355-ContainerMigrationService-container-migration-plis": "containermigrationservice-container-migration-plis",
		"submissions/1780000000-FooService-bar":                                     "fooservice-bar",
		"submissions/1798999999-FooService-bar":                                     "fooservice-bar",
		"submissions/no-timestamp-here":                                             "no-timestamp-here",
	}
	for in, want := range cases {
		if got := packageStableSlug(in); got != want {
			t.Errorf("packageStableSlug(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPackageReconcileSubmittedDuplicatesExactSlug(t *testing.T) {
	root := t.TempDir()
	sentDir := filepath.Join(root, "1797000000-FooService-bar")
	dupDir := filepath.Join(root, "1798000000-FooService-bar") // same suffix, newer timestamp
	otherDir := filepath.Join(root, "1798000001-BazService-qux")

	writePackageStatusFileWithReason(sentDir, "sent", "OE123456 submitted 2026-12-17", "operator-set")
	writePackageStatusFileWithReason(dupDir, "submit-ready", "", "operator-set")
	writePackageStatusFileWithReason(otherDir, "submit-ready", "", "operator-set")

	actions := packageReconcileSubmittedDuplicates(root)
	if len(actions) != 1 {
		t.Fatalf("expected exactly 1 reconcile action, got %d: %v", len(actions), actions)
	}

	if got := readPackageStatusFile(dupDir).Status; got != "duplicate-sent" {
		t.Errorf("dup package status = %q, want duplicate-sent", got)
	}
	if note := readPackageStatusFile(dupDir).Note; note != "OE123456" {
		t.Errorf("dup package note = %q, want the sent sibling ticket OE123456", note)
	}
	if got := readPackageStatusFile(otherDir).Status; got != "submit-ready" {
		t.Errorf("unrelated package status = %q, want submit-ready (untouched)", got)
	}
	if got := readPackageStatusFile(sentDir).Status; got != "sent" {
		t.Errorf("sent package status = %q, want sent (untouched)", got)
	}
}

func TestPackageReconcileSkipsWhenSentSiblingHasNoTicket(t *testing.T) {
	root := t.TempDir()
	// A sent package with NO OE ticket cannot confer "sent" on a sibling.
	writePackageStatusFileWithReason(filepath.Join(root, "1797000000-FooService-bar"), "sent", "", "operator-set")
	dupDir := filepath.Join(root, "1798000000-FooService-bar")
	writePackageStatusFileWithReason(dupDir, "submit-ready", "", "operator-set")

	if actions := packageReconcileSubmittedDuplicates(root); len(actions) != 0 {
		t.Fatalf("expected no reconcile without a ticket, got: %v", actions)
	}
	if got := readPackageStatusFile(dupDir).Status; got != "submit-ready" {
		t.Errorf("dup status = %q, want submit-ready (not reconciled without a ticket)", got)
	}
}

func TestPackageReconcileMatchesOnLeadWhenSlugDiffers(t *testing.T) {
	root := t.TempDir()
	sentDir := filepath.Join(root, "1797000000-FooService-read-oob")
	dupDir := filepath.Join(root, "1798000000-FooService-renamed-strategy") // different slug, same Lead
	writePackageStatusRecord(sentDir, packageStatusRecord{Status: "sent", Note: "OE777777", Lead: "fooservice-lead-key"})
	writePackageStatusRecord(dupDir, packageStatusRecord{Status: "submit-ready", Lead: "fooservice-lead-key"})

	if actions := packageReconcileSubmittedDuplicates(root); len(actions) != 1 {
		t.Fatalf("expected 1 reconcile via Lead match, got: %v", actions)
	}
	if got := readPackageStatusFile(dupDir).Status; got != "duplicate-sent" {
		t.Errorf("dup status = %q, want duplicate-sent (matched on Lead)", got)
	}
}
