package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// packageOETicketRe extracts an Apple ticket id (OE…) from a free-text status
// note or a submitted-surface ledger reason. Parsing a ticket id out of a field
// is extraction, not a substring GATE: every decision below keys off typed
// status / typed structured identity, never a prose substring.
var packageOETicketRe = regexp.MustCompile(`OE\d{6,}`)

// packageStableSlug is the rename/regeneration-stable identity of a submission
// package: the directory base name with any leading submission-id (unix-second)
// prefix stripped, lowercased. A package regenerated for the SAME finding gets a
// new timestamp prefix but the same stable slug, so this is the exact key that
// links a resubmitted/duplicate scaffold back to the one already sent. Single
// source of truth for the de-timestamp (submissionIDRe, shared with
// packageIdentityMatchesSubmittedSurface and quarantine reconcile).
func packageStableSlug(dir string) string {
	base := filepath.Base(strings.TrimRight(strings.TrimSpace(dir), "/"))
	if i := strings.Index(base, "-"); i > 0 && submissionIDRe.MatchString(base[:i]) {
		base = base[i+1:]
	}
	return strings.ToLower(strings.TrimSpace(base))
}

// packageDupComponent extracts the package's service/component NAME for a
// component-level submitted-ledger check: the first token of the
// EVIDENCE_MANIFEST "Component:" line, falling back to the first segment of the
// stable slug. The service name (a single token like ContainerMigrationService)
// is what IsSubmittedComponent/SubmittedComponentMatches token-match against a
// ledger entry, so a divergent strategy suffix does not defeat the check.
func packageDupComponent(dir string) string {
	payloadDir, _ := packagePayloadDir(dir)
	if raw, err := os.ReadFile(filepath.Join(payloadDir, "EVIDENCE_MANIFEST.txt")); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(strings.ToLower(line), "component:") {
				rest := strings.TrimSpace(line[len("component:"):])
				if fields := strings.Fields(rest); len(fields) > 0 {
					return fields[0]
				}
			}
		}
	}
	slug := packageStableSlug(dir)
	if i := strings.Index(slug, "-"); i > 0 {
		return slug[:i]
	}
	return slug
}

type packageSubmittedDup struct {
	Dir              string   `json:"dir"`
	StableSlug       string   `json:"stable_slug"`
	Component        string   `json:"component"`
	ExactSentDir     string   `json:"exact_sent_dir,omitempty"`
	ExactSentTicket  string   `json:"exact_sent_ticket,omitempty"`
	ComponentTickets []string `json:"component_tickets,omitempty"`
}

type sentPackageRef struct {
	dir    string
	ticket string
}

// packageSentKeys are the rename/regeneration-stable identity keys of a package:
// its de-timestamped stable slug (regeneration-proof) and its persisted Lead key
// (rename-proof — the same field package dedup already trusts). Either one is an
// EXACT identity; a package sharing either with an already-sent package is the
// same finding.
func packageSentKeys(dir string, rec packageStatusRecord) []string {
	var keys []string
	if s := packageStableSlug(dir); s != "" {
		keys = append(keys, "slug:"+s)
	}
	if l := strings.TrimSpace(strings.ToLower(rec.Lead)); l != "" {
		keys = append(keys, "lead:"+l)
	}
	return keys
}

// sentPackageSlugIndex maps every identity key of every already-SENT package to
// its ticket, by scanning submissions/*/PACKAGE_STATUS.json. The submitted_surfaces
// ledger is a projection whose tokens diverge from package slugs, so the sent
// PACKAGES themselves are the authoritative source for the exact (regeneration /
// rename) duplicate key.
func sentPackageSlugIndex(root string) map[string]sentPackageRef {
	idx := map[string]sentPackageRef{}
	entries, err := os.ReadDir(root)
	if err != nil {
		return idx
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(root, e.Name())
		rec := readPackageStatusFile(dir)
		switch strings.TrimSpace(strings.ToLower(rec.Status)) {
		case "sent", "duplicate-sent":
		default:
			continue
		}
		ticket := packageOETicketRe.FindString(rec.Note + " " + rec.Reason)
		ref := sentPackageRef{dir: dir, ticket: ticket}
		for _, key := range packageSentKeys(dir, rec) {
			if cur, ok := idx[key]; !ok || (strings.TrimSpace(cur.ticket) == "" && ticket != "") {
				idx[key] = ref
			}
		}
	}
	return idx
}

// sentPackageMatch returns the already-sent package whose identity exactly matches
// this package (by stable slug or Lead), excluding the package itself.
func sentPackageMatch(dir string, rec packageStatusRecord, idx map[string]sentPackageRef) (sentPackageRef, bool) {
	for _, key := range packageSentKeys(dir, rec) {
		if ref, ok := idx[key]; ok && filepath.Base(ref.dir) != filepath.Base(dir) {
			return ref, true
		}
	}
	return sentPackageRef{}, false
}

// packageCheckSubmittedDup reports whether a package is already represented in
// the submission lifecycle: an EXACT stable-slug match to a distinct SENT package
// (a regenerated duplicate dir), and/or a COMPONENT-level appearance of its
// service name in the submitted-surface ledger (the divergent-identity case that
// no exact key can catch — surfaced for human confirmation, never auto-suppressed).
func packageCheckSubmittedDup(dir, root string) packageSubmittedDup {
	out := packageSubmittedDup{
		Dir:        filepath.Base(dir),
		StableSlug: packageStableSlug(dir),
		Component:  packageDupComponent(dir),
	}
	if ref, ok := sentPackageMatch(dir, readPackageStatusFile(dir), sentPackageSlugIndex(root)); ok {
		out.ExactSentDir = filepath.Base(ref.dir)
		out.ExactSentTicket = ref.ticket
	}
	seen := map[string]bool{}
	for _, entry := range learning.SubmittedComponentMatches(out.Component) {
		t := strings.TrimSpace(entry.Ticket)
		if t == "" {
			t = packageOETicketRe.FindString(entry.Reason)
		}
		if t != "" && !seen[t] {
			seen[t] = true
			out.ComponentTickets = append(out.ComponentTickets, t)
		}
	}
	sort.Strings(out.ComponentTickets)
	return out
}

// packageReconcileSubmittedDuplicates auto-resolves the SILENT false-READY case:
// a non-terminal package in the ready-to-send lane whose stable slug EXACTLY
// matches a distinct, already-SENT package (a regenerated/re-minted duplicate dir
// for a finding already submitted). It flips such a package to duplicate-sent and
// carries the sent sibling's ticket. Exact stable-slug match only -> zero
// false-suppression risk; gated-review/addendum-ready are left for human review.
func packageReconcileSubmittedDuplicates(root string) []string {
	var actions []string
	entries, err := os.ReadDir(root)
	if err != nil {
		return actions
	}
	sent := sentPackageSlugIndex(root)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(root, e.Name())
		rec := readPackageStatusFile(dir)
		switch strings.TrimSpace(strings.ToLower(rec.Status)) {
		case "submit-ready", "triage-ready":
		default:
			continue
		}
		ref, ok := sentPackageMatch(dir, rec, sent)
		if !ok || strings.TrimSpace(ref.ticket) == "" {
			continue
		}
		writePackageStatusFileWithReason(dir, "duplicate-sent", ref.ticket, "auto-reconciled-submitted-duplicate")
		actions = append(actions, fmt.Sprintf("%s -> duplicate-sent (exact stable-slug match to sent %s, %s)", e.Name(), filepath.Base(ref.dir), ref.ticket))
	}
	sort.Strings(actions)
	return actions
}

func cmdPackageDupCheck(args []string) {
	fs := flag.NewFlagSet("package-dup-check", flag.ExitOnError)
	dir := fs.String("dir", ".", "submission package directory")
	root := fs.String("root", "submissions", "submissions root for the exact sent-sibling check")
	reconcile := fs.Bool("reconcile", false, "auto-resolve exact-duplicate non-terminal packages to duplicate-sent across -root")
	jsonOut := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)

	if *reconcile {
		actions := packageReconcileSubmittedDuplicates(*root)
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(map[string][]string{"reconciled": actions})
			return
		}
		if len(actions) == 0 {
			fmt.Println("package-dup-check: no exact submitted-duplicate packages to reconcile")
			return
		}
		for _, a := range actions {
			fmt.Println("reconciled:", a)
		}
		return
	}

	res := packageCheckSubmittedDup(*dir, *root)
	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(res)
		return
	}
	fmt.Printf("stable_slug: %s\ncomponent: %s\n", res.StableSlug, res.Component)
	if res.ExactSentDir != "" {
		fmt.Printf("exact_sent: %s %s\n", res.ExactSentDir, res.ExactSentTicket)
	}
	if len(res.ComponentTickets) > 0 {
		fmt.Printf("component_tickets: %s\n", strings.Join(res.ComponentTickets, " "))
	}
}
