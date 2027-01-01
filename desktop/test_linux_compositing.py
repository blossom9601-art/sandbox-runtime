"""Unit checks for a standalone desktop launcher. No GTK display or user config needed."""
import ast
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


class LinuxCompositing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        code = Path(__file__).with_name('linux.py').read_text(encoding='utf8')
        top = ast.parse(code)
        fn, = [f for f in top.body if isinstance(f, ast.FunctionDef)
               and f.name == '_configure_compositing']
        scope = {'os': os, 'Path': Path}
        exec(compile(ast.Module(body=[fn], type_ignores=[]), 'linux.py', 'exec'), scope)
        cls.configure = staticmethod(scope[fn.name])
        cls.launcher = code

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.devices = Path(tmp.name)
        self.x = {'DISPLAY': ':99', 'GDK_BACKEND': 'x11'}

    def test_headless_x11(self):
        config = dict(self.x)
        self.configure(config, self.devices)
        self.assertEqual(config, {**self.x, 'WEBKIT_DISABLE_COMPOSITING_MODE': '1'})

    def test_operator_policy(self):
        for override in [{'WEBKIT_DISABLE_COMPOSITING_MODE':'0'},
                         {'WEBKIT_FORCE_COMPOSITING_MODE':'1'}]:
            config = {**self.x, **override, 'LIBGL_ALWAYS_SOFTWARE':'1'}
            saved = dict(config)
            self.configure(config, self.devices)
            self.assertEqual(config, saved)

    def test_software_flag(self):
        for raw in ['true','1','yes','On']:
            config = {'LIBGL_ALWAYS_SOFTWARE': raw}
            self.configure(config, self.devices)
            self.assertEqual(config.get('WEBKIT_DISABLE_COMPOSITING_MODE'), '1')

    def test_non_x11(self):
        for config in [{}, {'DISPLAY':':99','WAYLAND_DISPLAY':'wayland-0'},
                       {'DISPLAY':':99','GDK_BACKEND':'wayland,x11'}]:
            before = dict(config)
            self.configure(config, self.devices)
            self.assertEqual(config, before)

    def test_usable_device(self):
        dri = self.devices / 'dri'
        dri.mkdir()
        for path in [self.devices/'dxg', self.devices/'nvidia0', dri/'renderD129']:
            path.touch()
            try:
                with patch.object(Path, 'is_char_device', lambda p:p == path), \
                        patch.object(os,'access',lambda p,mode:p==path and mode==os.R_OK|os.W_OK):
                    config = dict(self.x)
                    self.configure(config, self.devices)
                    self.assertEqual(config, self.x)
            finally:
                path.unlink()

    def test_inaccessible_device(self):
        with patch.object(Path,'is_char_device',return_value=True), \
                patch.object(os,'access',return_value=False):
            config = dict(self.x)
            self.configure(config, self.devices)
            self.assertEqual(config.get('WEBKIT_DISABLE_COMPOSITING_MODE'), '1')

    def test_before_gtk_no_relaxed_webkit(self):
        self.assertLess(self.launcher.index('_configure_compositing(os.environ)'),
                        self.launcher.index('import gi'))
        self.assertIn('set_sandbox_enabled(True)', self.launcher)
        self.assertIn('set_allow_file_access_from_file_urls(False)', self.launcher)
        self.assertIn('set_allow_universal_access_from_file_urls(False)', self.launcher)
        self.assertNotIn('WEBKIT_DISABLE_SANDBOX', self.launcher)


if __name__ == '__main__':
    unittest.main()
