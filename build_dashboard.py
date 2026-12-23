"""Build an offline dashboard from saved evidence; makes no network requests."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def embed_json(value):
    return json.dumps(value).replace('&', '\\u0026').replace('<', '\\u003c').replace('>', '\\u003e')


def build():
    reports = ROOT / 'reports'
    batches = []
    for path in sorted(reports.glob('hosted-benchmark-*.json')):
        data = json.loads(path.read_text())
        if data.get('mode') == 'hosted_model':
            batches.append({'file': path.name, 'data': data})
    payload = {'batches': batches,
               'detection': json.loads((reports/'detection-evaluation.json').read_text()),
               'policy': json.loads((reports/'policy-evaluation.json').read_text())}
    # Provider keys are never included in these reports; mask key-shaped text defensively.
    import re
    encoded = re.sub(r'sk-[A-Za-z0-9_-]+', '[REDACTED]', embed_json(payload))
    template = (ROOT/'dashboard/template.html').read_text()
    output = ROOT/'dashboard/dist/index.html'
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(template.replace('__REPORT_DATA__', encoded))
    return output


if __name__ == '__main__':
    print(build())
