"""The open-source path must boot without a private logo or profile store."""
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from console_assets import MARKS, _public, prepare

ROOT = Path(__file__).resolve().parents[1]


class ConsoleAssetsTests(unittest.TestCase):
    def stage(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = Path(tmp.name)
        console = app/'src/console'
        (console/'assets/icons').mkdir(parents=True)
        for name in ('app.js', 'index.html', 'welcome.js', 'styles.css', 'app-studio.html',
                     'app-studio.js', 'app-studio.css', 'operations-workspace.js', 'native-page-actions.css'):
            source = ROOT/'src/console'/name
            if source.is_file():
                (console/name).write_bytes(source.read_bytes())
        return app, console

    def test_empty_resource_cannot_request_or_display_an_unbundled_image(self):
        app, console = self.stage()
        prepare(app, 'Sandbox', {'Sandbox': ROOT})
        body = (console/'index.html').read_text('utf8')
        self.assertNotRegex(body, r'<img [^>]*id="empty-sticker"')
        self.assertEqual(body.count('id="empty-sticker"'), 1)
        self.assertIn('<template id="empty-sticker"', body)
        self.assertNotIn('assets/stickers/', (console/'app.js').read_text('utf8'))

    def test_public_login_and_account_use_packaged_files(self):
        app, console = self.stage()
        prepare(app, 'Sandbox', {'Sandbox': ROOT})
        self.assertEqual((console/'assets/sandbox-mark.png').read_bytes(), (ROOT/'desktop/product.png').read_bytes())
        self.assertFalse((console/'assets/profile').exists())
        for f in console.iterdir():
            if f.is_file():
                body = f.read_text('utf8')
                self.assertNotIn('assets/stickers/', body, f.name)
                self.assertNotIn('./assets/profile/', body, f.name)
                self.assertNotIn('sylvara-detail-loading', body)
                self.assertNotIn('comment-info', body)
        script = (console/'app.js').read_text('utf8')
        self.assertIn("button.title=t('account')", script)
        self.assertIn("shortAccount[locales.indexOf(document.documentElement.lang)]", script)
        self.assertIn("white-space:nowrap", (console/'styles.css').read_text('utf8'))
        self.assertIn('id="account-button"', (console/'index.html').read_text('utf8'))
        self.assertIn('id="profile-name"', (console/'app-studio.html').read_text('utf8'))
        self.assertIn('app-studio-footer.css', (ROOT/'src/app-studio/server.js').read_text('utf8'))

    def test_controller_and_embedded_runtime_keep_distinct_marks(self):
        # Supply a second pinned input without requiring a sibling checkout.
        from unittest.mock import patch
        app, console = self.stage()
        folder = app/'controller'
        (folder/'desktop').mkdir(parents=True)
        unique = b'controller-asset-test'
        (folder/'desktop/product.png').write_bytes(unique)
        entry = (*MARKS['Stackliner'][:3],hashlib.sha256(unique).hexdigest())
        with patch.dict(MARKS,Stackliner=entry):
            prepare(app, 'Stackliner', {'Sandbox':ROOT,'Stackliner':folder})
        self.assertEqual((console/'assets/stackliner-mark.png').read_bytes(),unique)
        self.assertEqual((console/'assets/sandbox-mark.png').read_bytes(),(ROOT/'desktop/product.png').read_bytes())

    def test_mismatched_input_or_unreviewed_markup_stops_build(self):
        app, console = self.stage()
        (app/'desktop').mkdir()
        (app/'desktop/product.png').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError,'mismatch'):
            prepare(app,'Sandbox',{'Sandbox':app})
        (app/'logos').mkdir()
        (app/'logos/sandbox-runtime.png').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError,'mismatch'):
            prepare(app,'Sandbox',{'Sandbox':ROOT},app)
        with self.assertRaisesRegex(ValueError,'Unexpected console layout'):
            _public('app.js', 'the account markup has changed')


if __name__ == '__main__':
    unittest.main()
