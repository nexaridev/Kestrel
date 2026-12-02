from pathlib import Path


def credits():
    root = Path(__file__).resolve().parents[1] / 'licenses'
    project = Path(__file__).resolve().parents[2]
    return {'credits': (root / 'CREDITS.md').read_text(encoding='utf-8'),
            'license_directory': str(root),
            'project_license': 'Apache-2.0', 'copyright': 'Copyright 2026 Nexaridev',
            'licenses': {'Kestrel-LICENSE': (project / 'LICENSE').read_text(encoding='utf-8'),
                         'Kestrel-NOTICE': (project / 'NOTICE').read_text(encoding='utf-8'),
                         **{p.name: p.read_text(encoding='utf-8-sig') for p in sorted(root.glob('*.txt'))}}}
