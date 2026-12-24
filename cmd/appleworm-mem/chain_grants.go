package main

import (
	"flag"
	"fmt"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// `chain grants-backfill`: fills Grants for open reached-primitives that carry a typed Requires but
// an unknown Grants, using the closed victim-position table. This is the composition-fuel actuator
// the grants-coverage self-audit WARN names: an untyped grant cannot compose into any chain.

func cmdChainGrantsBackfill(args []string) {
	fs := flag.NewFlagSet("chain grants-backfill", flag.ExitOnError)
	dryRun := fs.Bool("dry-run", false, "report fillable rows without writing the escalation ledger")
	jsonOut := fs.Bool("json", false, "emit the report as JSON")
	verbose := fs.Bool("verbose", false, "print each filled lead and its derived grant")
	_ = fs.Parse(args)
	rep := learning.BackfillEscalationGrants(*dryRun)
	if *jsonOut {
		emitJSON(map[string]any{
			"examined": rep.Examined, "filled": rep.Filled,
			"skipped": rep.Skipped, "unknown": rep.Unknown, "dry_run": *dryRun,
			"rows": rep.Rows,
		})
		return
	}
	fmt.Printf("chain grants-backfill: examined=%d filled=%d skipped=%d unknown=%d dry-run=%v\n",
		rep.Examined, rep.Filled, rep.Skipped, rep.Unknown, *dryRun)
	if *verbose {
		for _, row := range rep.Rows {
			fmt.Printf("  %-70s grants=%s victim=%s\n", row.LeadKey, row.Grants, row.Victim)
		}
	}
}
