#!/usr/bin/env python3
"""Check runtime provenance and complete acceptance evidence without publishing."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tarfile
import tempfile

import yaml

ROOT = Path(__file__).resolve().parents[1]
DISTRIBUTIONS = ('debian-12', 'debian-13', 'ubuntu-24.04', 'ubuntu-26.04')
TOPOLOGIES = ('aio', 'multi-node', 'panel-only')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON key')
        result[key] = value
    return result


def parse_json(data):
    return json.loads(data, object_pairs_hook=unique_object)


def archive_identity(archive):
    from tools.prepare_release import runtime_path, RUNTIME_ROOT_FILES
    archive = Path(archive)
    require(archive.stat().st_size <= 64 * 1024 * 1024, 'compressed size exceeds limit')
    archive_digest = sha256(archive.read_bytes())
    sidecar = archive.with_name(archive.name + '.sha256')
    require(sidecar.stat().st_size <= 16384, 'sidecar exceeds limit')
    lines = sidecar.read_text().splitlines()
    require(len(lines) == 5 and lines[0] == archive_digest + '  ' + archive.name, 'archive checksum mismatch')
    require(re.fullmatch(r'# commit [0-9a-f]{40}', lines[1]), 'invalid commit')
    require(re.fullmatch(r'# tree [0-9a-f]{40}', lines[2]), 'invalid tree')
    require(lines[3] == '# kind runtime' and lines[4].startswith('# release '), 'invalid kind or release')
    commit, tree, release = lines[1][9:], lines[2][7:], lines[4][10:]
    require(re.fullmatch(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', release)
            or release == 'installer-dev-' + commit, 'invalid release identifier')
    require(archive.name == f'gowave-auto-nginx-runtime-{release}-{commit[:12]}.tar.gz', 'filename mismatch')
    with tarfile.open(archive, 'r:gz') as bundle:
        members, size = {}, 0
        for member in bundle:
            name = member.name
            if name != 'distribution.json':
                runtime_path(name)
            require(len(members) < 4096 and name not in members, 'duplicate or excessive members')
            require(not member.pax_headers and not member.issparse(), 'extended archive member')
            require(member.isfile() or member.isdir(), 'nonregular archive member')
            require(member.mode in ({0o755} if member.isdir() else {0o644, 0o755}), 'unsafe member mode')
            size += member.size
            require(0 <= member.size <= 32 * 1024 * 1024 and size <= 128 * 1024 * 1024, 'size exceeds limit')
            members[name] = member
        require('distribution.json' in members and members['distribution.json'].isfile()
                and members['distribution.json'].size <= 2 * 1024 * 1024, 'invalid manifest member')
        raw_manifest = bundle.extractfile(members['distribution.json']).read()
        manifest = parse_json(raw_manifest)
        require(isinstance(manifest, dict) and set(manifest) == {
            'format_version', 'kind', 'release_id', 'commit', 'tree', 'selection_sha256', 'files'}, 'manifest schema')
        require(type(manifest['format_version']) is int and manifest['format_version'] == 1
                and manifest['kind'] == 'runtime' and manifest['commit'] == commit
                and manifest['tree'] == tree and manifest['release_id'] == release
                and re.fullmatch(r'[0-9a-f]{64}', str(manifest['selection_sha256'])), 'manifest provenance')
        require(isinstance(manifest['files'], list), 'invalid inventory')
        rows, parents = {}, set()
        for row in manifest['files']:
            require(isinstance(row, dict) and set(row) == {'path', 'size', 'mode', 'sha256'}, 'inventory schema')
            name = row['path']
            require(isinstance(name, str), 'invalid inventory path')
            runtime_path(name)
            require(name not in rows and row['mode'] in {'0644', '0755'}
                    and type(row['size']) is int and re.fullmatch(r'[0-9a-f]{64}', str(row['sha256'])), 'inventory metadata')
            require(name in members, 'missing payload')
            member = members[name]
            require(member.isfile() and member.size == row['size'] and member.mode == int(row['mode'], 8), 'payload metadata')
            require(sha256(bundle.extractfile(member).read()) == row['sha256'], 'payload checksum')
            rows[name] = row
            parents.update(str(parent) for parent in Path(name).parents if str(parent) != '.')
        require(list(rows) == sorted(rows) and RUNTIME_ROOT_FILES.issubset(rows), 'incomplete or unsorted inventory')
        require(set(members) == set(rows) | parents | {'distribution.json'} and not set(rows) & parents
                and all(members[parent].isdir() for parent in parents), 'unexpected archive members')
    return {'product_source_kind': 'runtime', 'product_commit': commit,
            'runtime_archive_sha256': archive_digest, 'runtime_manifest_sha256': sha256(raw_manifest)}


def verify(archive, results, catalog_path=None):
    from tools.podman_e2e import result_v2

    identity = archive_identity(archive)
    catalog_file = Path(catalog_path) if catalog_path is not None else ROOT / 'tests/cases/catalog.yaml'
    expected = {(topology, distro) for topology in TOPOLOGIES for distro in DISTRIBUTIONS}
    cells = {}
    cell_ids = set()
    results = Path(results)
    for path in sorted(results.rglob("result.json")):
        if "evidence" in path.relative_to(results).parts:
            continue
        raw = path.read_bytes()
        record = parse_json(raw)
        plan = record.get("plan") if isinstance(record.get("plan"), dict) else {}
        key = (
            plan.get("topology") if plan else record.get("topology"),
            plan.get("distribution") if plan else record.get("distribution"),
        )
        require(key in expected and key not in cells, "unknown or duplicate topology/distribution")
        require(
            record.get("schema") == result_v2.RESULT_SCHEMA,
            "invalid result schema",
        )
        if record.get("overall") in {"INCOMPLETE", "BLOCKED"}:
            return 2, {
                "verdict": "INCOMPLETE",
                "reason": "unfinished acceptance cell",
                "topology": key[0],
                "distribution": key[1],
            }
        expected_path = path.parent / result_v2.EXPECTED_FILE_NAME
        require(expected_path.is_file(), "missing expected-execution.json")
        expected_document = parse_json(expected_path.read_bytes())
        problems = result_v2.validate_result_v2(record, expected_document)
        require(not problems, "; ".join(problems))
        context = result_v2.context_problems(
            expected_document,
            runtime_identity=identity,
            catalog_path=catalog_file,
        )
        require(not context, "; ".join(context))
        execution = record.get("execution") or {}
        cell_id = str(execution.get("cell_id") or "")
        require(cell_id and cell_id not in cell_ids, "duplicate or missing cell_id")
        cell_ids.add(cell_id)
        cells[key] = {
            "topology": key[0],
            "distribution": key[1],
            "verdict": "PASS",
            "result_sha256": sha256(raw),
        }
    if set(cells) != expected:
        return 2, {
            "verdict": "INCOMPLETE",
            "missing": [list(key) for key in sorted(expected - set(cells))],
        }
    return 0, {
        "format_version": 1,
        "verdict": "PASS",
        **identity,
        "cells": [cells[key] for key in sorted(cells)],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--results', type=Path, required=True)
    args = parser.parse_args(argv)
    destination = args.archive.with_name(args.archive.name + '.acceptance.json')
    try:
        if destination.exists() or destination.is_symlink():
            destination.unlink()
        code, report = verify(args.archive, args.results)
        if code == 0:
            descriptor, temporary = tempfile.mkstemp(prefix='.acceptance-', dir=destination.parent)
            try:
                with os.fdopen(descriptor, 'w') as stream:
                    json.dump(report, stream, sort_keys=True, indent=2)
                    stream.write('\n')
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, destination)
                descriptor = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)
        print(json.dumps(report, sort_keys=True))
        return code
    except (ValueError, OSError, tarfile.TarError, KeyError, TypeError) as error:
        print('FAIL: ' + str(error), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.path.insert(0, str(ROOT))
    sys.exit(main())
