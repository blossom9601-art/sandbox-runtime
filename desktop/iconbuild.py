"""Compile registered functional icons from the pinned upstream distribution."""
from pathlib import Path
import json, hashlib, io, re, tarfile
from fontTools.ttLib import TTFont
from fontTools.pens.svgPathPen import SVGPathPen

def export(archive, target):
    manifest=json.loads((Path(__file__).parent/'icons.json').read_text('utf8'))
    pack=manifest['packs']['uicons-3.3.1-regular-rounded']
    if hashlib.sha256(archive.read_bytes()).hexdigest()!=pack['archive_sha256'].lower():
        raise ValueError('Unexpected UIcons archive')
    target.mkdir(parents=True,exist_ok=True)
    with tarfile.open(archive) as tar:
        license_text=tar.extractfile('package/LICENSE').read().decode('utf8')
        font=TTFont(io.BytesIO(tar.extractfile('package/'+pack['source_file']).read()))
        css=tar.extractfile('package/css/regular/rounded.css').read().decode()
    glyphs=font.getGlyphSet()
    for key,icon in manifest['icons'].items():
        name=icon['class']
        match=re.search(r'\.'+re.escape(name)+r':before\{content:"\\([0-9a-f]+)"',css)
        if not match:raise ValueError(name)
        pen=SVGPathPen(glyphs)
        glyphs[font.getBestCmap()[int(match[1],16)]].draw(pen)
        data=('<svg xmlns="http://www.w3.org/2000/svg" viewBox="-12 -12 324 324" role="img">\n'
              f'<!-- Flaticon UIcons 3.3.1 Regular Rounded: {name} -->\n'
              f'<path d="{pen.getCommands()}" transform="translate(0 300) scale(1 -1)"/>\n</svg>\n')
        if key=='sidebar':data=data.replace('\n','\r\n')
        if hashlib.sha256(data.encode()).hexdigest()!=icon['sha256']:raise ValueError('Icon drift '+key)
        (target/(key+'.svg')).write_bytes(data.encode())
    (target/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n',encoding='utf8',newline='\n')
    (target/'THIRD_PARTY_NOTICES.md').write_text('Uicons by [Flaticon](https://www.flaticon.com/uicons), Freepik Company.\n'+pack['source']+'\n'+pack['license']+'\n\n'+license_text,encoding='utf8',newline='\n')
