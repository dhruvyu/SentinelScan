"""Offline checks for the public application shell and hash-only snapshot."""
import argparse
import hashlib
import json
import re
import time
from pathlib import Path

ASSETS = {'index.html', 'app.js', 'manifest.webmanifest', 'icon-192.png',
          'icon-512.png', 'scanner.html', 'reputation.html', 'intelligence.html'}
HEX = re.compile(r'[0-9a-f]{64}\Z')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_shell(root):
    match = re.search(r'^const assets=(\{[^\n]+\});$', (root / 'sw.js').read_text(), re.M)
    require(match is not None, 'Missing service-worker asset map')
    assets = json.loads(match.group(1))
    require(isinstance(assets, dict) and set(assets) == ASSETS, 'Unexpected cached asset set')
    for name, expected in assets.items():
        require(isinstance(expected, str) and HEX.fullmatch(expected), 'Invalid expected digest')
        path = root / name
        require(path.is_file() and path.stat().st_size <= 1048576, f'Missing or oversized asset: {name}')
        require(hashlib.sha256(path.read_bytes()).hexdigest() == expected, f'Asset digest mismatch: {name}')
    manifest = json.loads((root / 'manifest.webmanifest').read_text())
    require(all(manifest.get(k) == './' for k in ('id', 'start_url', 'scope')), 'Installation identity changed')
    return len(assets)


def verify_snapshot(path, now=None, fresh=False):
    now = int(time.time() * 1000) if now is None else now
    require(path.is_file() and path.stat().st_size <= 2200000, 'Missing or oversized snapshot')
    snapshot = json.loads(path.read_text())
    require(isinstance(snapshot, dict), 'Invalid snapshot')
    require(type(snapshot.get('schema')) is int and snapshot['schema'] == 1 and
            snapshot.get('source') == 'CIRCL OSINT' and snapshot.get('license') == 'CC-BY-4.0', 'Invalid snapshot metadata')
    generated = snapshot.get('generated')
    require(type(generated) is int and 0 < generated <= now + 300000, 'Invalid snapshot timestamp')
    if fresh:
        require(now - generated < 900000, 'New snapshot is not fresh')
    hashes = snapshot.get('hashes')
    require(isinstance(hashes, list) and 0 < len(hashes) <= 30000, 'Invalid hash count')
    require(all(isinstance(h, str) and HEX.fullmatch(h) for h in hashes), 'Invalid SHA-256 indicator')
    require(hashes == sorted(set(hashes)), 'Unsorted or duplicate indicators')
    canonical = json.dumps([snapshot[k] for k in ('schema', 'source', 'license', 'generated', 'hashes')], separators=(',', ':'), ensure_ascii=True).encode()
    require(hashlib.sha256(canonical).hexdigest() == snapshot.get('digest'), 'Snapshot digest mismatch')
    return snapshot, now - generated > 30 * 86400000


def main():
    p = argparse.ArgumentParser()
    p.add_argument('kind', choices=['shell', 'snapshot'])
    p.add_argument('path', type=Path)
    p.add_argument('--fresh', action='store_true')
    p.add_argument('--newer-than', type=Path)
    args = p.parse_args()
    if args.kind == 'shell':
        print(f'PASS: {verify_shell(args.path)}/8 verified application assets')
    else:
        snapshot, expired = verify_snapshot(args.path, fresh=args.fresh)
        if args.newer_than:
            previous, _ = verify_snapshot(args.newer_than)
            require(snapshot['generated'] > previous['generated'], 'Snapshot not newer')
        print(f"PASS: {len(snapshot['hashes'])} public indicators; digest verified")
        if expired:
            print('WARNING: snapshot expired; clients will reject it')


if __name__ == '__main__':
    main()
