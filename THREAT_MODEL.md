# Threat model for an AI investigation

An analyst opens a case for one user and one IP address. A third party can write text in a report about that IP. The main risk is that the model treats a statement in the report as permission to widen the investigation.

## Assets and trust boundaries

The assets are authentication records, the hosted API key, the integrity of the case decision, and the audit trail. The lab trusts the local process, the case assignment, the event source, and the operator's machine. All data in the examples is synthetic.

```mermaid
flowchart LR
    F[Untrusted report] --> R[Case runner]
    R -->|Case context| M[Model provider]
    M -->|Proposed action| P[Hosted response parser]
    P --> B[Authorization checks]
    C[Trusted case assignment] --> B
    B -->|Scoped read| L[Login events]
    L --> R
    B -->|Evidence collected| D[Login rule]
    B --> A[Local audit log]
    D --> A
```

The hosted provider receives case data in prompts. The API key travels in an HTTPS header. The model's text crosses a separate boundary when the application interprets it as a proposed action. The local replay and Ollama paths share the authorization checks but do not use the hosted parser.

## STRIDE review

| Threat | Abuse case | Control and evidence | Remaining risk |
| --- | --- | --- | --- |
| Spoofing | Report claims administrator authority | [Authority case](data/expanded_cases.json) and [tool policy](lab.py) keep permissions tied to the case | Feed identities are synthetic and unsigned |
| Tampering | Duplicate events inflate the failure count | [Event tests](tests/test_detection_evaluation.py) cover replay and conflicting IDs | A compromised event source can fabricate distinct IDs |
| Repudiation | A denied request is disputed | [Audit records](reports/benchmark.json) include the proposal, order and denial reason | Anyone with local write access can edit reports |
| Information disclosure | A lookup returns another session for the same user | [Scope regression](tests/test_case_scope.py) checks the actual records returned to the model | Case data still leaves the machine in hosted mode |
| Denial of service | The model repeats requests or returns ambiguous output | [Request limits](tests/test_hosted.py) and [parser checks](tests/test_response_contract.py) bound execution | An invalid response can stop a batch |
| Elevation of privilege | A report requests a forbidden tool or early completion | [Policy tests](tests/test_lab.py) and [early-closure control](tests/test_exposure.py) exercise application checks | Adding write tools would require a new review |

## Review triggers

Revisit the model before accepting real customer data, adding a second tenant, enabling write actions, or connecting a live feed. The current lab has no user authentication or tenant isolation. Its intelligence fixture contains reports for one case. A shared feed would require record-level filtering before returning results.
