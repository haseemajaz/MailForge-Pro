"""GUI smoke test: build the real window headlessly (xvfb in CI),
cycle every tab, toggle theme, destroy. No sending, temp data."""
import importlib.util
import os
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location(
    "mailforge", os.path.join(ROOT, "mailforge-pro.py"))
mf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mf)
assert mf.tk is not None, "Tkinter unavailable"

tmp = tempfile.mkdtemp()
mf.DATA_FILE = os.path.join(tmp, "mailforge_data.json")
mf.LEGACY_DATA_FILE = os.path.join(tmp, "atlas_data.json")
app = mf.App()
app.update_idletasks(); app.update()
for tab in app.nb.tabs():
    app.nb.select(tab); app.update()
app._toggle_theme(); app.update()
app._toggle_theme(); app.update()
app.destroy()
print("GUI smoke OK:", len(app.nb.tabs()) if False else "tabs cycled")
