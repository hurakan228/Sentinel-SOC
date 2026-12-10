"""Fail on Medium/High or invalid/missing ZAP reports; do not suppress Low."""
import json
import sys
from pathlib import Path


def evaluate(path):
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    sites = data['site']
    if not isinstance(sites, list) or not sites:
        raise ValueError('no scanned sites')
    counts = [0, 0, 0, 0]
    for site in sites:
        if not isinstance(site['alerts'], list):
            raise ValueError('invalid alerts')
        for alert in site['alerts']:
            risk = int(alert['riskcode'])
            if not 0 <= risk <= 3:
                raise ValueError('invalid risk code')
            counts[risk] += 1
            if risk >= 2:
                print(f"BLOCK: {alert['name']} (risk {risk})")
    print(f'{path}: High={counts[3]} Medium={counts[2]} Low={counts[1]} Info={counts[0]}')
    return counts[2] == counts[3] == 0


if __name__ == '__main__':
    if len(sys.argv) < 2:
        raise SystemExit('Provide report files')
    results = []
    for report in sys.argv[1:]:
        try:
            results.append(evaluate(report))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f'Invalid report {report}: {exc}')
            results.append(False)
    raise SystemExit(0 if all(results) else 1)
