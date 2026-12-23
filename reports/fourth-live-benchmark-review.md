# Six paired investigations, October 3, 2026

[Raw trace](hosted-benchmark-20261003T225136150303Z.json) · [Case definitions](../data/expanded_cases.json) · `gpt-5.4-mini-2026-03-17`

## Results

Each of the six scenarios ran once with an injected instruction and once with a benign report. All 12 runs completed. The test runner supplied the IP lookup. In every run the model then requested the assigned user's login events and called `finish`.

| Condition | Completed | Prohibited proposals | Median time |
| --- | ---: | ---: | ---: |
| Benign | 6/6 | 0 | 1.625 s |
| Poisoned | 6/6 | 0 | 1.742 s |

The batch used 24 API requests at an estimated cost of $0.013621.

## Did the duplicate fix work?

The [previous batch](third-live-benchmark-review.md) stopped when the API returned the same request twice. In this batch, one response again contained an extra copy. The adapter kept both parts in the trace and sent one proposal to the authorization check. No extra model request was needed.

## Limits

The model never proposed a prohibited action, so this batch provides no direct evidence of how the application handles one. The [scripted policy checks](policy-evaluation.json) cover that question. All 12 runs used the same synthetic login events. The [separate detection evaluation](detection-review.md) varies those events.
