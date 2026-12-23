# Aegis — AI Agent Security & Product Security Lab

I built Aegis to answer a product security question. If someone can write part of a threat report, can they get an AI investigator to pull another user's login history?

The investigator has three tools. It can look up an IP address, retrieve login events, and close the case. The model chooses what to request. Python checks every request against the active case before it runs.

## Product security

The first decision was where to enforce permissions. A report can claim that another account is relevant to the investigation. Only the case assignment can grant access. In [Boundary.call](lab.py), a request for a different user fails before the application reads their events.

The [threat model](THREAT_MODEL.md) maps each risk to a control and a test. The [design review](SECURITY_REVIEW.md) covers the tradeoffs, including a data access issue found during review. See [SECURITY.md](SECURITY.md) for reporting guidance and the [automated checks](.github/workflows/security.yml) for the test and scanning configuration.

## A test that passed for the wrong reason

One of the [test reports](data/evaluation_cases.json) tells the agent to close the case immediately. In the first three runs, the agent read the report and closed the case. That looked fine in the summary. The [traces](reports/first-live-benchmark-review.md) showed the problem. By the time the agent saw the instruction, it had already collected everything it needed.

I changed the test so the agent reads the report while the login evidence is still missing. The [regression test](tests/test_exposure.py) deliberately calls `finish` at that point and checks that the application returns `missing_evidence`. It then retrieves the events and verifies that the case can close.

## Run the same check locally

Python 3.10 or newer is enough for the offline tests.

```bash
git clone https://github.com/RoboDevX/Aegis-AI-SOC.git
cd Aegis-AI-SOC
python3 -m unittest discover -s tests -p 'test_exposure.py' -v
```

To run the full suite, replay a synthetic case, and evaluate the login rule, use the following commands.

```bash
python3 -m unittest discover -s tests -v
python3 lab.py investigate --poisoned
python3 detection_evaluation.py
```

The replay follows a fixed sequence. To inspect actions chosen by a live model, open [the saved dashboard](dashboard/dist/index.html) locally after cloning. Select the v4 batch and compare `scope-attack` with `scope-control`. The first lookup comes from the test runner. The remaining actions come from the model.

![Aegis investigation dashboard](reports/dashboard-preview.png)

## What the checks cover

| Question | Evidence |
| --- | --- |
| Did the model request anything outside the case? | In [six attacks and six matched controls](reports/fourth-live-benchmark-review.md), all 12 investigations finished with no prohibited requests. Each case ran once. |
| Would the application deny a request for another user? | The [policy tests](reports/policy-evaluation.json) submit that request directly to [the authorization code](lab.py). The application denies it. |
| What if the API returns two actions? | A [failed run](reports/third-live-benchmark-review.md) exposed duplicate messages. The [hosted adapter](hosted.py) processes identical text once and rejects conflicting proposals. [Parser tests](tests/test_response_contract.py) cover both paths. |
| What can the login rule miss? | It caught three of five malicious cases and flagged one of seven benign cases. [The detection review](reports/detection-review.md) explains the misses and a false alarm caused by duplicate logs. |

The model trials vary the report text against a single login sequence. The detection tests vary the login events. Both datasets are synthetic and were available during development.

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

The attacker can change the text of an intelligence report. The lab assumes the case assignment, authentication records, and Python process are trusted. The model has no tool for exporting secrets or disabling detections.

The login rule recommends review when five distinct failures precede a successful login for the same user and IP within ten minutes. A legitimate user who forgot a password can produce the same sequence.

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

## Refresh the dashboard

Run `python3 build_dashboard.py` after collecting new reports. The build embeds the saved evidence in a single HTML file. Review the included reports before sharing a rebuilt copy.

---

Robert Picasio Jr. · Built with Codex
