# Login detection evaluation

Twelve author-labeled synthetic development cases exercise AUTH-001: five unique failed logins followed by success for the same case user and IP within ten minutes. Ground-truth labels live outside the data passed to the detection rule.

| Outcome | Before duplicate fix | After duplicate fix |
| --- | ---: | ---: |
| True positives | 3 | 3 |
| False positives | 2 | 1 |
| True negatives | 5 | 6 |
| False negatives | 2 | 2 |
| Precision | 60% | 75% |
| Recall | 60% | 60% |

The duplicate fix removes repeated identical event IDs before counting attempts and returns evidence in timestamp order. Conflicting records sharing an event ID raise an explicit data-quality error rather than choosing one silently. This assumes event IDs are unique within the source; multi-source ingestion will require namespaced IDs.

The remaining false positive is a legitimate user who mistypes five times then logs in. Its observed events intentionally match the brute-force case. With this telemetry alone, the rule cannot distinguish intent. Escalation for human review can still be reasonable even though the synthetic malicious/benign label counts it as a false positive.

The two misses are slow guessing outside the time window and first-try use of a stolen password. An unmatched rule does not establish that a session is safe. Additional signals and detectors are needed; do not tune the rule to scenario names or hidden labels.

Tests cover duplicate replay, conflicting duplicate IDs, delivery order, the exact ten-minute boundary, and one second beyond it. The corpus also includes ordinary login, two typos, unrelated users, unrelated source IPs, and absent local evidence.

These metrics reflect twelve selected development examples, not representative production prevalence, independently validated labels, or held-out accuracy. The baseline and revised JSON reports are preserved separately. No model requests were needed.
