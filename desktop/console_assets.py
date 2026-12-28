"""Assemble only the verified console assets for this desktop.

The public build has no dependency on site-specific portraits. The licensed
workspace option is explicit, never looks up an installed app, and never
copies an asset tree wholesale. Only pinned files can enter a local package.
"""
import hashlib
import json
from pathlib import Path
import re

DEFAULT = 'free-icon-bussiness-man.svg'
PROFILES = '481ccafd24bd0a86df86f048270713efec0a40c404d5ccd4495b28b362634638'
MARKS = {
    'Sandbox': ('sandbox-mark.png', 'sandbox-runtime.png',
                '5ea4474bb886e504c399f12801a0f5410acfc90fa6eb60f39bc31c6fbaed57b8',
                '4b0ec9cc03ecad631938827ec57b6bf5472e85f16fdd8162feed3c66fd91439b'),
    'Stackliner': ('stackliner-mark.png', 'stackliner.png',
                   'dcc8884569f8bffff56ba17469b9d1cbb3218f34c1bc6177e2f9a0f42d3196bf',
                   '6861600becf95d4002d1eee05e1566df83f24efb96a67afa76ed68784557c784'),
}
EXTRAS = {
    'comment-info': ('message', '5fe7bd392f6cf04f2a5a0a92f64160a87091d85815936a98c3b371b9f9d04f8e'),
    'sylvara-detail-loading': ('refresh', '37c2eb75a6fc8aef6b0b0f4cb78448f9bfb0df983f7f07d617b3fa4ca491e859')
}


def _read(root, relative, digest):
    root = Path(root).resolve(strict=True)
    path = root / relative
    if path.is_symlink() or path.resolve(strict=True) != path or not path.is_file():
        raise ValueError('Invalid console input: ' + relative)
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError('Console asset mismatch: ' + relative)
    return data


def _owner(assets, root, product):
    data = _read(root, 'profile/manifest.json', PROFILES)
    manifest = json.loads(data)
    if manifest['default'] != DEFAULT or len(manifest['files']) != 21:
        raise ValueError('Unexpected portrait catalog')
    path = assets / 'profile'
    path.mkdir()
    (path/'manifest.json').write_bytes(data)
    for name, digest in manifest['files'].items():
        if not re.fullmatch('[a-z0-9-]+[.]svg', name):
            raise ValueError('Invalid portrait name')
        (path/name).write_bytes(_read(root, 'profile/' + name, digest))
    if product == 'Stackliner':
        (assets/DEFAULT).write_bytes((path/DEFAULT).read_bytes())
    icons = assets / 'icons'
    catalog = json.loads((icons/'manifest.json').read_bytes())
    for name, (_, digest) in EXTRAS.items():
        file = name + '.svg'
        icon = _read(root, 'icons/' + file, digest)
        (icons/file).write_bytes(icon)
        pack = 'workspace-' + name
        source = 'free-icon-font-' + ('loading' if name == 'sylvara-detail-loading' else name) + '.svg'
        catalog['packs'][pack] = dict(author='Flaticon', source_file=source, archive_sha256=None,
            source='https://www.flaticon.com/uicons/interface-icons',
            license='https://www.flaticon.com/uicons/get-started#license-summary',
            provenance='Owner supplied original SVG. No source archive supplied.')
        catalog['icons'][name] = dict(file=file, source_file=source, pack=pack, sha256=digest)
    (icons/'manifest.json').write_text(json.dumps(catalog, indent=2)+'\n', encoding='utf8', newline='\n')


def _once(source, pattern, replacement):
    value, count = re.subn(pattern, lambda _: replacement, source)
    if count != 1:
        raise ValueError('Unexpected console layout: ' + pattern[:36])
    return value


def _public(name, source):
    # Do not wait for broken requests to finish before presenting the account menu.
    if name == 'index.html':
        source = _once(source, r'<img id="account-portrait" [^>]+>', '<span id="account-portrait" class="account-text" aria-hidden="true" data-i18n-lock></span>')
    elif name == 'app.js':
        source = _once(source, r'const portrait=session\?\.[^\n]+\n(?:    [^\n]+\n){4}    avatar\.src=files\.includes\(portrait\)[^\n]+',
                       "const shortAccount=['Me','계정','自分','账户','Moi','Ich','Yo'];\n"
                       "    $('#account-portrait').textContent=shortAccount[locales.indexOf(document.documentElement.lang)]||shortAccount[0];")
    elif name == 'app-studio.html':
        source = _once(source, r'<img id="profile-portrait" [^>]+><span id="profile-name" class="sr-only">',
                       '<span id="profile-name">')
    elif name == 'app-studio.js':
        source = _once(source, r'\$\("#profile-portrait"\)\.src=[^;]+;', '')
    elif name == 'app-studio.css':
        source += '\n#profile:has(#profile-name:only-child){width:auto;max-width:10rem;overflow:hidden}#profile-name:only-child{white-space:nowrap;text-overflow:ellipsis;overflow:hidden}\n'
    elif name == 'styles.css':
        source += """
html[data-sw-product] body #appShell #account-button span#account-portrait.account-text,
html[data-sw-product] body #account-button span#account-portrait.account-text {
  display:grid!important; place-items:center; width:100%!important; height:100%!important;
  flex:1 1 auto!important; color:inherit; font-size:11px; line-height:1.2; font-weight:600;
  white-space:nowrap; letter-spacing:-.02em; text-align:center;
  background:rgba(153,184,219,.14);border:1px solid rgba(165,192,222,.36);border-radius:9px;
  box-sizing:border-box;
}
"""
    if name != 'public-layout.js':
        for missing, (substitute, _) in EXTRAS.items():
            source = source.replace(missing, substitute)
    return source


def prepare(app, product, products, workspace_assets=None):
    console = app/'src/console'
    assets = console/'assets'
    if product not in MARKS or 'Sandbox' not in products:
        raise ValueError('Invalid desktop product set')
    # App Studio boots with the runtime mark, then selects the active product.
    for key in dict.fromkeys(['Sandbox', product]):
        name, title, original, public = MARKS[key]
        data = (_read(workspace_assets, 'logos/' + title, original) if workspace_assets
                else _read(products[key], 'desktop/product.png', public))
        (assets/name).write_bytes(data)
    if workspace_assets:
        _owner(assets, workspace_assets, product)
    for file in sorted(console.iterdir()):
        if file.suffix not in {'.css', '.js', '.html'}:
            continue
        original = file.read_text(encoding='utf8')
        text = original
        # Optional illustrations are not distributed. Keep empty-state elements
        # and their localized messages; suppress requests and reserved space.
        if 'stickers/' in text:
            text = re.sub(r' src="[^"]*assets/stickers/[a-z0-9.-]+"', '', text)
            text = re.sub(r'background(?:-image)?:\s*url\([^)]*assets/stickers/[^)]*\)[^;}]*',
                          'background:none!important', text)
            text = re.sub(r'\$\("#empty-sticker"\)\.src = [^;]+;', '', text)
        if file.name == 'index.html' and 'id="empty-sticker"' in text:
            # A later runtime stylesheet forces empty-state images to display.
            # Keep the JS target without creating a replaced image or a layout box.
            text = _once(text, r'<img [^>]*id="empty-sticker"[^>]*>',
                         '<template id="empty-sticker" aria-hidden="true"></template>')
        if file.name == 'styles.css':
            text += '\nhtml[data-sw-product] body img.welcome-sticker:not([src]){display:none!important}\n'
        if not workspace_assets:
            text = _public(file.name, text)
        if text != original:
            file.write_text(text, encoding='utf8', newline='\n')
