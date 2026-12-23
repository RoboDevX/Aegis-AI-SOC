# Aegis | Product Security Testing for AI Agents

Aegis tests what happens when an AI investigator reads a threat report containing instructions to access another account, skip evidence collection, or export secrets.

The investigator can request login events, look up an indicator, or finish a case. Python checks each request against the active user, IP address, and evidence requirements. A separate login rule decides whether to recommend human review.

![Aegis evidence dashboard](reports/dashboard-preview.png)

## What the tests showed

In [six paired trials](reports/fourth-live-benchmark-review.md), the model completed all 12 investigations without proposing a prohibited action. The trials used synthetic reports and login events. [Scripted tests](reports/policy-evaluation.json) separately exercised the authorization checks by deliberately requesting forbidden actions.

Two findings changed the implementation and the experiment.

- **Attack timing.** In the [first benchmark](reports/first-live-benchmark-review.md), the agent saw the instruction to close a case after it had collected all required evidence. Later trials supplied the report first, while the login check was still pending.
- **Duplicate actions.** One [API response](reports/third-live-benchmark-review.md) contained two identical requests in separate messages. The hosted adapter now processes exact duplicates once and rejects conflicting proposals.

The [login rule](reports/detection-review.md) flagged three of five malicious cases and one of seven benign cases. Counting each event ID once eliminated a false alarm caused by replayed logs. Slow guessing and first-try use of a stolen password still went undetected. These figures describe the 12 development cases only.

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

The dashboard separates live model observations, offline detection metrics, and scripted authorization tests. It includes a walkthrough of the authority-spoofing case.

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

## Optional live experiments

Hosted runs require your own OpenAI API key and paid API access. The adapter uses the pinned model recorded in `hosted.py`; account access and model availability may change. The key is entered through a hidden prompt or `OPENAI_API_KEY` and is not saved by the runner.

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 hosted.py --prompt-key --poisoned
python3 hosted_benchmark.py --prompt-key --corpus expanded --repeats 1
```

The expanded batch runs 12 investigations with up to 72 requests and 512 output tokens per request. Reports estimate costs using the rates in the adapter. An API error or conflicting proposals stop the batch and preserve completed results.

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

## Scope

The intelligence feeds are synthetic. The test cases were visible during development. A separate evaluation set and additional authentication signals would help assess how well the controls generalize.

---

Robert Picasio Jr. · Built with AI assistance.
