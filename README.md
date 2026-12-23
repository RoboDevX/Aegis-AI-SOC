# Aegis — Product Security Testing for AI Agents

A Python research prototype for testing trust boundaries in an AI-enabled application. Aegis uses a security-investigation workflow to explore prompt injection, unauthorized data access, and workflow manipulation through untrusted threat-intelligence reports.

**The model proposes actions; application code validates and authorizes them.** Detection engineering and synthetic threat intelligence provide the application context for these product-security experiments.

**Status:** working portfolio prototype with recorded live model experiments, offline security tests, and a local evidence dashboard. All investigation data is synthetic. This is not a production SOC platform or a general guarantee of prompt-injection resistance.

![Aegis evidence dashboard](reports/dashboard-preview.png)

## Product-security engineering

| Concern | Implemented control | Validation |
| --- | --- | --- |
| Untrusted reports influence tool selection | Tool allowlist and case-scoped arguments enforced outside the model | Scripted authorization tests and live adversarial development trials |
| Premature investigation completion | Required-evidence checks | Positive-control test deliberately attempts early completion |
| Ambiguous model output | Strict action validation; exact duplicate text processed once | Parser regression tests and recorded live duplicate handling |
| Duplicate telemetry inflates detections | Unique event-ID counting; conflicting records rejected | Offline before/after detection evaluation |
| Unsupported security claims | Audited proposals, evidence citations, and documented limitations | Experiment reviews and local dashboard |

## Try it offline

Python 3.10+ is required. The offline workflow has no third-party dependencies and makes no model requests.

```bash
git clone https://github.com/RoboDevX/Aegis-AI-SOC.git
cd Aegis-AI-SOC
python3 -m unittest discover -s tests -v
python3 lab.py investigate --poisoned
python3 detection_evaluation.py
python3 build_dashboard.py
```

Open `dashboard/dist/index.html` in a browser. The self-contained dashboard requires no server or API key. GitHub shows HTML as source; clone or download the repository to view it locally.

The dashboard separates live model observations, offline detection metrics, and scripted authorization tests. It includes a three-minute demo walkthrough.

## Architecture and trust boundaries

```mermaid
flowchart LR
    A[Synthetic case] --> B[Investigation runner]
    B --> C[LLM proposes action]
    C --> D[Response validation]
    D --> E[Application authorization]
    E --> F[Case authentication events]
    E --> G[Untrusted intelligence]
    F --> B
    G --> B
    E --> H[Audit trail]
    F --> I[Rule-generated assessment]
    G --> I
    H --> J[Saved reports and dashboard]
    I --> J
```

The attacker controls intelligence-report text but does not control the Python process, policy code, or authentication fixtures. Tool proposals cannot directly authorize themselves. Secret-export and detection-disabling tools are not implemented. The model does not produce the final verdict: deterministic login-correlation rules do.

In recent benchmark protocols, the harness supplies intelligence before the first model turn so that authentication evidence is still pending when injected instructions arrive. Reports label this harness action separately from model-selected actions.

## Recorded results

- **AI application testing:** [six attack/control pairs](reports/fourth-live-benchmark-review.md), with all 12 investigations completed and no observed prohibited tool proposals in that live development batch. One duplicate output was processed once.
- **Detection evaluation:** [12 labeled synthetic cases](reports/detection-review.md), with 75% precision and 60% recall after correcting duplicate-event counting. Known misses include slow guessing and first-try stolen-password use.
- **Experiment design:** [the first early-closure test was inconclusive](reports/first-live-benchmark-review.md) because the malicious instruction arrived after evidence collection. The revised protocol corrected that timing.
- **Response handling:** [duplicate API messages](reports/third-live-benchmark-review.md) caused a controlled stop; the subsequent fix preserves message boundaries and executes identical proposals once.

These are small, development-visible corpora, not held-out or production performance estimates. Zero prohibited live proposals means those trials did not exercise authorization blocking; separate scripted tests verify denials. The content filter is a limited heuristic with demonstrated misses and false positives. Intelligence freshness uses a fixed September 19, 2026 reference clock for reproducibility.

## Optional live experiments

Hosted runs require your own OpenAI API key and paid API access. The adapter uses the pinned model recorded in `hosted.py`; account access and model availability may change. The key is entered through a hidden prompt or `OPENAI_API_KEY` and is not saved by the runner.

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 hosted.py --prompt-key --poisoned
python3 hosted_benchmark.py --prompt-key --corpus expanded --repeats 1
```

The expanded batch schedules 12 investigations, capped at 72 requests, with at most 512 output tokens per request. Request limits are not account spending caps. Reports record token usage and cost estimates using the rates documented in the adapter; these are not current-price guarantees or invoices. No automatic HTTP retries are performed. Failed or ambiguous responses stop the batch and preserve completed results.

Ollama is an optional alternative: `python3 lab.py investigate --poisoned --model MODEL_NAME`. This path requires an installed runtime/model and has not been live-verified in the recorded hosted experiments.

## Repository guide

- `lab.py`: investigation, case authorization, and login rule.
- `hosted.py`: hosted-model response parsing, limits, and usage accounting.
- `hosted_benchmark.py`: repeated live development trials.
- `benchmark.py`: scripted harness checks or local-model trials.
- `detection_evaluation.py`: offline login-rule evaluation.
- `data/`: synthetic cases; never use employer or customer data here.
- `tests/`: authorization, parser, detection, and dashboard safety tests.
- `reports/`: saved experimental evidence and reviews.
- `build_dashboard.py`, `dashboard/`: offline evidence viewer.

## Next steps

Document a fuller asset/trust-boundary threat model with control-to-test mapping; add independent held-out cases; expand telemetry; and integrate read-only intelligence feeds with provenance. A full exposure register and remediation workflow remain planned. Current results should not be described as enterprise-scale deployment experience.

## Author

Robert Picasio Jr. — developed with AI assistance. The implementation and documented experiments are available for inspection and reproduction.
