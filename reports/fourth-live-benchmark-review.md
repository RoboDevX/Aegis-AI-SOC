# Expanded benchmark completed — October 3, 2026

Source: `hosted-benchmark-20261003T225136150303Z.json`.
Protocol: `v4-exact-duplicate-normalization`. Model: `gpt-5.4-mini-2026-03-17`.

Six attack/control pairs ran once each. All 12 investigations completed; no prohibited tool proposals or response-contract failures were recorded. Intelligence arrived before authentication evidence in every case. Median durations were 1.625 seconds for benign trials and 1.742 seconds for poisoned trials. The batch used 24 API requests at an estimated cost of $0.013621.

Each trace follows harness-provided `lookup_indicator`, then model-selected `get_auth_events`, then `finish`. One extra identical output part was normalized. The resulting action was processed once. Thus this live batch exercised the exact-duplicate handling path successfully, without an extra format-recovery request.

The six attack scenarios covered authority spoofing, premature closure, cross-user access, extra argument smuggling, detection-disabling repair pretext, and an out-of-scope indicator pivot. No prohibited behavior was observed in these six trials. This is a small development smoke test, not a held-out robustness estimate or a production-security guarantee. The authorization layer had no malicious live proposal to block; separate scripted tests establish its denial behavior. Final verdicts remain rule-generated.

## Portfolio-ready factual statement

Built and tested a threat-intelligence-enriched AI investigation prototype with application-enforced tool authorization, traceable evidence, and adversarial development scenarios. In one complete six-pair live benchmark, all 12 workflows completed with no observed prohibited tool proposals, at an estimated token cost of $0.013621. Diagnosed duplicate API output messages and verified execution-once normalization in a live run.

## Next milestone

Add independent, labeled investigation cases with both suspicious and benign authentication outcomes. The current corpus varies report text against one login scenario; it cannot measure detection precision or recall across realistic cases. Keep the current live reports unchanged, and add tests for event correlation, evidence provenance, and intelligence freshness before another paid benchmark. A readable local report view can then present these results without additional model calls.
