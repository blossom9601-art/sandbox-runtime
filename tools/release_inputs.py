"""Create a reproducible source archive from reviewed inputs, never a directory copy.

The inventory belongs in code review. This check validates that snapshot. It is
not a substitute for an independent review or a signature over the result.
"""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tarfile
import tempfile

MANIFEST = 'RELEASE_INPUTS.json'
PROFILES = {'sandbox-runtime': 'runtime-oss', 'stackliner': 'stackliner-community'}
TYPES = frozenset('.js .mjs .py .json .rs .css .md .toml .wit .in .cs .ps1 .html .yaml .yml .lock .service .txt .ts'.split())
EXACT = frozenset(('.gitattributes', '.gitignore', 'LICENSE', 'NOTICE', 'desktop/desktop-job',
                   'desktop/runtime-commit', 'desktop/runtime-source.sha256', 'desktop/product.png',
                   'desktop/windows/Stackliner.Windows.config', 'agent/guard.c', 'agent/guest-init.c', 'sdk/go/go.mod',
                   'sdk/go/agent_linux.go', 'sdk/go/example/main_linux.go', 'sdk/go/verify/main_linux.go', 'sdk/js/agent.d.mts'))
EXAMPLE = 'examples/plugins/container-audit/container-audit.wasm'
RESERVED = re.compile(r'(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)', re.I)


def require(ok, error):
    if not ok:
        raise ValueError(error)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate inventory key')
        result[key] = value
    return result


def safe_name(name, group='files'):
    require(isinstance(name, str) and len(name) < 256, 'Invalid path')
    parts = name.split('/')
    for part in parts:
        require(re.fullmatch(r'[a-zA-Z0-9._-]+', part) and not part.endswith('.')
                and not RESERVED.match(part), 'Unsafe path')
        require(part.casefold() not in ('.git', '.ssh', '.aws', 'secrets', 'private',
                                        'commercial', 'enterprise', 'target', 'dist-private')
                and not part.casefold().startswith('.env'), 'Private path')
    path = PurePosixPath(name)
    if group == 'dependencies':
        require(name.startswith('node_modules/yaml/') and
                (path.suffix in ('.js', '.json', '.mjs') or name == 'node_modules/yaml/LICENSE'),
                'Unknown desktop dependency')
    elif group == 'generated':
        require(name == EXAMPLE, 'Unknown generated input')
    else:
        require(group == 'files' and 'node_modules' not in parts and name != MANIFEST and
                (path.suffix in TYPES or name in EXACT), 'Unapproved source type')
    return name


def regular(path, directory=False):
    st = path.lstat()
    require((stat.S_ISDIR if directory else stat.S_ISREG)(st.st_mode)
            and not getattr(st, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT,
            'Links, reparse points and special files are not release inputs')
    return st


def read_input(root, name, expected=None):
    path = root
    regular(root, True)
    for part in name.split('/')[:-1]:
        path /= part
        regular(path, True)
    path /= name.split('/')[-1]
    info = regular(path)
    require(info.st_size <= 16 * 1024 * 1024, 'Oversized source')
    with path.open('rb') as stream:
        require(os.path.samestat(info, os.fstat(stream.fileno())), 'Input changed while opening')
        data = stream.read(16 * 1024 * 1024 + 1)
    require(len(data) == info.st_size and
            (expected is None or digest(data) == expected), 'Review required for ' + name)
    return data


class Inputs:
    def __init__(self, root, product):
        self.root = Path(root).absolute()
        self.product = product
        self.manifest = read_input(self.root, MANIFEST)
        obj = json.loads(self.manifest, object_pairs_hook=unique)
        require(set(obj) == {'format', 'profile', 'files', 'dependencies', 'generated'} and
                obj['format'] == 'release-inputs/v1' and obj['profile'] == PROFILES[product],
                'Wrong release profile')
        self.groups = {}
        self.hashes = {}
        seen = {MANIFEST.casefold()}
        for key in ('files', 'dependencies', 'generated'):
            group = obj[key]
            require(isinstance(group, dict), 'Bad input map')
            for name, value in group.items():
                safe_name(name, key)
                require(name.casefold() not in seen and isinstance(value, str) and
                        re.fullmatch('[a-f0-9]{64}', value), 'Invalid or duplicate entry')
                seen.add(name.casefold())
            self.groups[key] = tuple(sorted(group))
            self.hashes.update(group)
        required = {'LICENSE', 'NOTICE', 'README.md', 'package-lock.json', 'package.json',
                    'tools/release_inputs.py', 'src/index.js'}
        require(required.issubset(self.groups['files']), 'Incomplete source inventory')
        if product == 'stackliner':
            require(not self.groups['dependencies'] and not self.groups['generated'],
                    'Community core has no vendored dependencies')
        else:
            require('node_modules/yaml/LICENSE' in self.hashes and EXAMPLE in self.hashes,
                    'Runtime dependencies missing')

    def read(self, name):
        require(name in self.hashes, 'Missing reviewed input')
        return read_input(self.root, name, self.hashes[name])

    def verify(self, *, desktop=False, tracked=True):
        if tracked and (self.root/'.git').exists():
            listing = subprocess.check_output(['git', '-C', self.root, 'ls-files', '-z'])
            extra = set(listing.decode('utf8').split('\0')) - set(self.groups['files']) - {MANIFEST, ''}
            require(not extra, 'Tracked files outside reviewed source inventory')
        for name in (self.hashes if desktop else self.groups['files']):
            self.read(name)
        pkg = json.loads(self.read('package.json'))
        require(pkg['license'] == 'Apache-2.0' and
                pkg['name'] == '@blossom9601-art/' + self.product, 'Wrong product metadata')
        return self

    def archive(self, destination):
        dest = Path(destination).absolute()
        require(not dest.resolve().is_relative_to(self.root.resolve()), 'Use an external output directory')
        self.verify()
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
            part = Path(tmp)/'source.tar.gz'
            with part.open('xb') as out, gzip.GzipFile(filename='', fileobj=out, mode='wb', mtime=0) as gz:
                with tarfile.open(fileobj=gz, mode='w|', format=tarfile.PAX_FORMAT) as archive:
                    for rel in sorted((*self.groups['files'], MANIFEST)):
                        data = self.manifest if rel == MANIFEST else self.read(rel)
                        info = tarfile.TarInfo(f'{self.product}/{rel}')
                        info.size = len(data)
                        info.mode = 0o755 if rel == 'desktop/desktop-job' else 0o644
                        archive.addfile(info, io.BytesIO(data))
            os.link(part, dest)  # Never overwrite an earlier artifact.
        return digest(dest.read_bytes())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, help='Write a new .tar.gz outside the source root')
    parser.add_argument('--desktop-deps', action='store_true', help='Also verify npm inputs and generated example')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    product = json.loads(read_input(root, 'package.json'))['name'].split('/')[-1]
    check = Inputs(root, product).verify(desktop=args.desktop_deps)
    print(PROFILES[product], len(check.groups['files']), 'source inputs verified', digest(check.manifest))
    if args.archive:
        print(check.archive(args.archive), args.archive.name)


if __name__ == '__main__':
    main()
