# Security design review

## Case access

The original event lookup checked the requested username but returned every event for that user. The login rule filtered by IP later. By then, unrelated events could already be in the model transcript.

The lookup now checks both the assigned username and IP before returning records. The [regression test](tests/test_case_scope.py) adds a seventh event for the same user at a different address. It verifies that the transcript contains only the six case events and that the original escalation decision still holds.

The tradeoff is deliberate. This investigator cannot correlate activity across addresses. A future cross-IP investigation would need an explicit scope change.

## Hosted requests

Bandit flagged a general-purpose URL opener during review. The application already constructed a fixed URL. The new transport also enforces the exact HTTPS destination and POST method at the point of use. It refuses redirects so a redirection cannot forward credentials to a second host. [Transport tests](tests/test_transport.py) simulate a redirect and check that only one request is attempted.

The dependency audit reported PYSEC-2026-4320 for certifi 2026.7.22. The runtime pin moved to 2026.10.18 and the repeat audit found no known advisory for that version. The audit covers packages listed in the pinned runtime requirements. Revisit dependency resolution if a package with transitive dependencies is added.

## Evidence and limits

The [recorded model trials](reports/fourth-live-benchmark-review.md) predate these changes. The new checks use synthetic events and a mocked HTTP response. They verify the implementation locally. No live model experiment was repeated for this review.

The [workflow](.github/workflows/security.yml) runs offline tests and builds the dashboard. A separate job runs Bandit at medium severity and above and checks runtime pins with pip-audit. The workflow uses read-only repository permissions and requires no model credentials. Branch protection is a separate repository setting.
