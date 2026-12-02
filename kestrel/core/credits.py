from pathlib import Path


def credits():
    root = Path(__file__).resolve().parents[1] / 'licenses'
    return {'credits': (root / 'CREDITS.md').read_text(encoding='utf-8'),
            'license_directory': str(root),
            'licenses': {p.name: p.read_text(encoding='utf-8-sig') for p in sorted(root.glob('*.txt'))}}
