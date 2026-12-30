"""Исходный план холодной загрузки и сверка размещения поставки в госте."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import tarfile

from tools.podman_e2e.runtime_distribution import verified_delivery
from ..preparation import freeze, preparation, write_record, write_text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('distribution')
    parser.add_argument('output', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--trusted', type=Path)
    mode.add_argument('--prepare-github', action='store_true')
    args = parser.parse_args()
    github = bool(os.getenv('GITHUB_ACTIONS') or os.getenv('CI'))
    plan = {'environment': 'qemu', 'profile': 'diagnostic', 'identity_source': 'github' if github else 'local',
            'cells': [{'distribution': args.distribution, 'steps': ['install', 'coldboot-installed', 'coldboot-restored']}]}
    with verified_delivery(args.archive) as (delivery, snapshot):
        if args.prepare_github:
            from ..preparation import preparation_context
            if not github or delivery['product_commit'] != os.environ.get('GITHUB_SHA'):
                raise ValueError('Поставка не совпадает с ревизией задания GitHub')
            write_record(args.output, preparation_context(plan, delivery))
            return
        context = preparation(plan, delivery, args.trusted)
        (cell, expected), = freeze(plan, context, args.output)
        with tarfile.open(snapshot) as bundle:
            manifest = json.load(bundle.extractfile('distribution.json'))
        if manifest['tree'] != context['source_tree'] or manifest['commit'] != context['source_commit']:
            raise ValueError('Манифест не соответствует исходной ревизии')
        shutil.copyfile(snapshot, cell / 'runtime.tar.gz')
        sums = {'/var/lib/qemu/runtime.tar.gz': delivery['runtime_archive_sha256'],
                '/opt/gowave-runtime/distribution.json': delivery['runtime_manifest_sha256']}
        sums.update({'/opt/gowave-runtime/' + item['path']: item['sha256'] for item in manifest['files']})
        write_record(cell / 'identity.json', {**context, 'run_id': expected['run_id'],
                                             'distribution': args.distribution, 'payload_files': len(manifest['files'])})
        sums['/var/lib/qemu/identity.json'] = hashlib.sha256((cell / 'identity.json').read_bytes()).hexdigest()
        write_text(cell / 'placement.sha256', '\n'.join(f'{digest}  {path}' for path, digest in sums.items()))


if __name__ == '__main__':
    main()
