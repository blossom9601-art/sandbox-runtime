"""Build Windows scale and target-size assets from a reviewed logo, with no network traffic."""
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET


def icons():
    # Retain the exact unqualified filenames referenced by the manifest at 100%.
    result = {}
    for family, size in (('StoreLogo', 50), ('Square44x44Logo', 44), ('Square150x150Logo', 150)):
        result[family + '.png'] = size
        for scale in (125, 150, 200, 250, 300, 400):
            result[f'{family}.scale-{scale}.png'] = (size * scale + 50) // 100
    for size in (16, 20, 24, 30, 32, 36, 40, 48, 60, 64, 72, 80, 96, 256):
        for form in ('', '_altform-unplated', '_altform-lightunplated'):
            result[f'Square44x44Logo.targetsize-{size}{form}.png'] = size
    return result


def dimensions(data):
    if (len(data) < 45 or data[:16] != b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR'
            or data[24:26] != b'\x08\x06' or data[-8:-4] != b'IEND'):
        raise ValueError('Invalid RGBA PNG')
    width, height = struct.unpack('>II', data[16:24])
    if width != height or not 16 <= width <= 600:
        raise ValueError('Invalid square dimensions')
    return width


def check_assets(folder):
    spec = icons()
    if set(spec) != {file.name for file in folder.iterdir()}:
        raise ValueError('Unexpected Store assets')
    for name, size in spec.items():
        file = folder / name
        if not file.is_file() or file.is_symlink() or dimensions(file.read_bytes()) != size:
            raise ValueError('Incorrect Store asset dimensions: ' + name)


def check_dump(path, identity):
    doc = ET.parse(path)
    maps = doc.findall('.//ResourceMap')
    if len(maps) != 1 or maps[0].get('name') != identity:
        raise ValueError('Unexpected PRI identity')
    names = [(e.text or '').replace('\\', '/') for e in maps[0].findall('.//Value')]
    if sorted(names) != sorted('Assets/' + name for name in icons()):
        raise ValueError('Incorrect PRI asset paths')
    groups = maps[0].findall('.//NamedResource')
    if len(groups) != 3:
        raise ValueError('Wrong number of icon families')
    for family in groups:
        name = family.get('name')
        prefix = 'ms-resource://' + identity + '/Files/Assets/'
        if not name or family.get('uri') != prefix + name:
            raise ValueError('Unexpected PRI family')
        for candidate in family.findall('Candidate'):
            path = (candidate.findtext('Value') or '').replace('\\', '/')
            base = path.split('/', 1)[-1].split('.', 1)[0]
            if candidate.get('type') != 'Path' or base + '.png' != name:
                raise ValueError('Unexpected PRI candidate')
            match = re.fullmatch(r'Assets/[a-zA-Z0-9]+(?:[.](scale|targetsize)-([0-9]+)(?:_altform-([a-z]+))?)?[.]png', path)
            if not match:
                raise ValueError('Unexpected PRI qualifier pattern')
            kind, size, form = match.groups()
            expected = {kind: size} if size else {}
            if form:
                expected['alternateform'] = form
            fields = candidate.findall('./QualifierSet/Qualifier')
            assigned = {v.attrib['name'].lower(): v.attrib['value'].lower() for v in fields}
            if len(fields) != len(expected) or assigned != expected:
                raise ValueError('Wrong PRI qualifiers')


def tool(*args):
    proc = subprocess.run([str(x) for x in args], capture_output=True, timeout=90)
    if proc.returncode:
        output = proc.stdout + proc.stderr
        encoding = 'utf-16-le' if b'\0' in output else 'utf-8'
        raise RuntimeError(Path(args[0]).name + ' failed: ' +
                           output.decode(encoding, errors='replace')[-900:])


def build(logo, payload, helper, compiler, makeappx, identity):
    if (not re.fullmatch(r'[a-zA-Z0-9.-]{3,50}', identity) or dimensions(logo.read_bytes()) != 256
            or (payload/'app/desktop/icon.png').read_bytes() != logo.read_bytes()):
        raise ValueError('Invalid source artwork or package ID')
    sdk = shutil.which(str(makeappx))
    if not sdk:
        raise ValueError('Windows SDK MakeAppx is required')
    makepri = Path(sdk).resolve().with_name('makepri.exe')
    if not makepri.is_file():
        raise ValueError('Install Windows SDK MakePri beside MakeAppx')
    dest = payload / 'Assets'
    pri = payload / 'resources.pri'
    if dest.exists() or pri.exists():
        raise ValueError('Reusing Store assets is not allowed')
    framework = Path(os.environ['WINDIR'])/'Microsoft.NET/Framework64/v4.0.30319'
    with tempfile.TemporaryDirectory(prefix='msix-art-') as temp:
        work = Path(temp)
        program = work/'Assets.exe'
        project = work/'index'
        assets = project/'Assets'
        assets.mkdir(parents=True)
        tool(compiler, '/nologo', '/noconfig', '/nostdlib+', '/optimize+', '/deterministic+',
             '/debug-', '/platform:x64', '/target:exe', '/out:' + str(program),
             *['/reference:' + str(framework / lib) for lib in ('mscorlib.dll', 'System.dll', 'System.Drawing.dll')], helper)
        tool(program, logo, work, *sorted(set(icons().values())))
        for name, size in icons().items():
            # Keep the original 256px logo byte for byte, including its transparent border.
            shutil.copyfile(logo if size == 256 else work / f'{size}.png', assets / name)
        check_assets(assets)
        # One offline package with no external language/scale satellite dependencies.
        config, index, dump = work/'pri.xml', work/'resources.pri', work/'dump.xml'
        tool(makepri, 'createconfig', '/cf', config, '/dq', 'lang-en-US_scale-100', '/pv', '10.0.0')
        doc = ET.parse(config)
        for group in doc.findall('./packaging'):
            doc.getroot().remove(group)
        doc.write(config, encoding='utf-8', xml_declaration=True)
        tool(makepri, 'new', '/pr', project, '/cf', config, '/in', identity, '/of', index)
        tool(makepri, 'dump', '/if', index, '/of', dump, '/dt', 'detailed')
        check_dump(dump, identity)
        shutil.copytree(assets, dest)
        shutil.copyfile(index, pri)
