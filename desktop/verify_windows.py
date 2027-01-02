"""Offline checks for trusted, locally built desktop artifacts, before signing.

This does not authenticate the publisher or replace Windows signature verification.
"""
import argparse
import base64
import os
import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET
import zipfile

from windows_workers import count_paths, digest
from store_assets import check_assets

BLOCK = '{http://schemas.microsoft.com/appx/2010/blockmap}'
HOST = {'Sandbox': {'Sandbox.Windows.exe', 'Sandbox.SecretBridge.exe'},
        'Stackliner': {'Stackliner.Windows.exe', 'Stackliner.Agent.exe', 'Stackliner.Cli.exe',
                      'resources/sandbox/Sandbox.SecretBridge.exe'}}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def encoded(data):
    return base64.b64encode(data).decode('ascii')


def entries(archive):
    names = archive.namelist()
    check(all(v.filename == v.orig_filename for v in archive.infolist()), 'noncanonical member name')
    check(len(names) == len(set(n.casefold() for n in names)), 'duplicate archive member')
    for name in names:
        check(not any(v in name for v in (':', '\\', '\0')) and
              not set(name.split('/')).intersection({'', '..', '.'}), 'invalid member name')
    return set(names)


def verify_blocks(msix):
    names = entries(msix)
    blockmap = msix.read('AppxBlockMap.xml')
    root = ET.fromstring(blockmap)
    check(root.tag == BLOCK + 'BlockMap' and
          root.get('HashMethod') == 'http://www.w3.org/2001/04/xmlenc#sha256',
          'unexpected block map')
    files = {}
    count = 0
    for record in root.findall(BLOCK + 'File'):
        name = record.attrib['Name'].replace('\\', '/')
        check(name in names and name not in files, 'missing or duplicate block map entry')
        check(int(record.attrib['Size']) == msix.getinfo(name).file_size, 'size mismatch')
        actual = hashlib.sha256()
        with msix.open(name) as stream:
            for block in record.findall(BLOCK + 'Block'):
                data = stream.read(65536)
                check(data and encoded(hashlib.sha256(data).digest()) == block.get('Hash'),
                      'MSIX block mismatch')
                actual.update(data)
                count += 1
            check(not stream.read(1), 'file not fully covered by block map')
        for value in record.findall('{*}FileHash'):
            check(encoded(actual.digest()) == value.get('Hash'), 'MSIX file hash mismatch')
        files[name] = actual.hexdigest()
    check(set(files) == names - {'[Content_Types].xml', 'AppxBlockMap.xml'},
          'unexpected unsigned package member')
    return files, count


def installed_root(path):
    # pathlib.is_file() returns False for long paths on Windows without the
    # long-path policy. Preserve the exact directory and inspect every child.
    if os.name != 'nt':
        return path
    absolute = os.path.abspath(os.fspath(path))
    if absolute.startswith('\\\\?\\'):
        return Path(absolute)
    if absolute.startswith('\\\\'):
        return Path('\\\\?\\UNC\\' + absolute[2:])
    return Path('\\\\?\\' + absolute)


def verify(out, product, installed=None):
    product_dir = out / product
    expected = json.loads((product_dir / 'files.json').read_text(encoding='utf8'))
    payload = product_dir / 'payload'
    manifest = ET.parse(payload / 'AppxManifest.xml')
    identity = manifest.find('{*}Identity')
    check(identity.get('ProcessorArchitecture') == 'x64', 'wrong architecture')
    check(manifest.find('.//{*}Application').get('Executable') ==
          'app\\' + product + '.Windows.exe', 'wrong desktop host')
    package = out / (identity.attrib['Name'] + '_' + identity.attrib['Version'] + '_x64.msix')
    check(package.parent == out, 'unexpected package name')
    check_assets(payload/'Assets')
    check((payload/'resources.pri').is_file(), 'absent icon resources')
    original = digest(payload/'app/desktop/icon.png')
    for form in ('', '_altform-unplated', '_altform-lightunplated'):
        check(digest(payload/'Assets'/('Square44x44Logo.targetsize-256' + form + '.png')) == original,
              'different product mark')
    with zipfile.ZipFile(package) as msix:
        files, blocks = verify_blocks(msix)
    check(files == {p.relative_to(payload).as_posix(): digest(p)
                    for p in payload.rglob('*') if p.is_file()}, 'MSIX differs from build stage')
    check({k[4:]: v for k, v in files.items() if k.startswith('app/')} == expected,
          'app differs from inventory')
    archive = out / (product + '-x64.zip')
    with zipfile.ZipFile(archive) as zipped:
        check(entries(zipped) == set(expected), 'ZIP member mismatch')
        for name, sha in expected.items():
            with zipped.open(name) as stream:
                check(hashlib.file_digest(stream, 'sha256').hexdigest() == sha, 'ZIP file mismatch')
    first_party = {p for p in expected if p.lower().endswith('.exe') and p != 'runtime/node/node.exe'}
    prefix = 'resources/sandbox/' if product == 'Stackliner' else ''
    worker_root = prefix + 'native/sandbox-wasm-worker/'
    app = payload / 'app'
    guest = prefix + 'examples/checkpoint.'
    pins = json.loads((app / (guest + 'json')).read_text('ascii'))
    check(pins == {'worker':expected[worker_root+'p3/bin/sandbox-wasm-p3-worker.exe'],
                   'component':expected[guest+'wasm'], 'manifest':expected[guest+'wasi.yaml']},
          'desktop checkpoint inventory mismatch')
    check(count_paths((app / (guest+'wasm')).read_bytes())==0,'local path in checkpoint component')
    check(first_party == HOST[product] | {worker_root+'bin/sandbox-wasm-worker.exe',
          worker_root+'p3/bin/sandbox-wasm-p3-worker.exe'}, 'unexpected executable inventory')
    for name in first_party:
        check(count_paths((payload/'app'/name).read_bytes()) == 0, 'local build path in application')
    if product == 'Stackliner':
        config = (payload/'app'/'Stackliner.Windows.config').read_text(encoding='utf-8-sig')
        roots = [line.partition('=')[2].strip().replace('\\','/') for line in config.splitlines()
                 if line.partition('=')[0].strip().lower() == 'sandboxinstallroot']
        check(roots == ['resources/sandbox'], 'unexpected bundled runtime source')
        for required in ('bin/sandbox.js','windows/security/Set-SandshimIpcAcl.ps1'):
            check(prefix + required in expected,'incomplete bundled runtime')
    if installed is not None:
        installed = installed_root(installed)
        check(installed.is_dir() and not installed.is_symlink(), 'invalid installed path')
        actual = {}
        for p in installed.rglob('*'):
            check(not p.is_symlink(), 'unexpected link in installation')
            if p.is_file():
                actual[p.relative_to(installed).as_posix()] = digest(p)
        check(actual == expected, 'installed application differs from inventory')
    return dict(product=product, files=len(expected), msixBlocks=blocks,
                firstPartyExecutables=len(first_party), pathHits=0,
                msixSha256=digest(package), zipSha256=digest(archive),
                installedCompared=installed is not None)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('out', type=Path)
    parser.add_argument('product', choices=tuple(HOST))
    parser.add_argument('--installed', type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.out.resolve(), args.product, args.installed)))
