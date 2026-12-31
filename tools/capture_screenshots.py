"""v3.0 C: capture all 9 tabs at 900x600 in both themes, plus the
Dashboard at 1024x768 (light) for screenshot.png. Scratch only —
captures live in <workspace>/.scratch-shots/, not in the repo.
Run under xvfb-run. No sending, temp data."""
import importlib.util
import os
import shutil
import tempfile

# v3.0 L2: at the top, so a missing PIL fails fast before any
# window exists — the old import sat after App() was built, so
# the script died halfway through with the GUI up and no destroy.
from PIL import ImageGrab

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# v3.0 L2: derived from the repo root, not a hardcoded home
# path — the old "/home/hatch/workspace/.scratch-shots-v2.9"
# only worked on this VM and baked the version into the path.
# ROOT is the repo dir; its grandparent is the workspace root.
OUT = os.path.join(os.path.dirname(os.path.dirname(ROOT)),
                   ".scratch-shots")
os.makedirs(os.path.join(OUT, "light"), exist_ok=True)
os.makedirs(os.path.join(OUT, "dark"), exist_ok=True)


def main():
    spec = importlib.util.spec_from_file_location(
        "mailforge", os.path.join(ROOT, "mailforge-pro.py"))
    mf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mf)

    # v3.0 L2: the temp data dir is removed in the finally
    # below — the old mkdtemp() was never cleaned up, so every
    # capture run left a directory behind.
    tmp = tempfile.mkdtemp()
    app = None
    try:
        mf.DATA_FILE = os.path.join(tmp, "mailforge_data.json")
        mf.LEGACY_DATA_FILE = os.path.join(tmp, "atlas_data.json")
        app = mf.App()
        app.update_idletasks(); app.update()
        app.geometry("900x600"); app.update_idletasks(); app.update()

        app.store.data["servers"] = [dict(
            id="s1", name="Test", host="smtp.example.com", port=587,
            username="a@example.com", from_email="a@example.com",
            provider="Gmail (free)", daily_limit=100, active=True)]
        app.store.data["lists"] = [dict(
            id="l1", name="Friends",
            contacts=[dict(email="a@example.com", name="A"),
                      dict(email="b@example.com", name="B")])]
        app.store.data["templates"] = [dict(
            id="t1", name="Hello", subject="Hi {name}",
            body="Hello {name}", format="Plain text")]
        app.refresh_all(); app.update()

        def grab(name, theme):
            app.update_idletasks(); app.update()
            x, y = app.winfo_rootx(), app.winfo_rooty()
            img = ImageGrab.grab(bbox=(x, y, x + app.winfo_width(),
                                       y + app.winfo_height()))
            path = os.path.join(OUT, theme, name)
            img.save(path)
            print("saved", path, img.size)

        def capture_all(theme):
            for i, tab in enumerate(app.nb.tabs()):
                app.nb.select(tab); app.update()
                label = app.nb.tab(tab, "text").lower().replace(
                    " ", "-")
                grab(f"{i + 1:02d}-{label}.png", theme)

        capture_all("light")
        app._toggle_theme(); app.update()
        assert app._theme == "Dark"
        capture_all("dark")
        app._toggle_theme(); app.update()
        assert app._theme == "Light"

        # Shipped screenshot: Dashboard at 1024x768, light theme.
        app.geometry("1024x768"); app.update_idletasks(); app.update()
        app.nb.select(app.tab_dash); app.update()
        x, y = app.winfo_rootx(), app.winfo_rooty()
        img = ImageGrab.grab(bbox=(x, y, x + app.winfo_width(),
                                   y + app.winfo_height()))
        img.save(os.path.join(OUT, "dashboard-1024.png"))
        print("saved dashboard-1024.png", img.size)
        print("capture done")
    finally:
        # v3.1 L2: the destroy is guarded in its own
        # try/except so a raising destroy() cannot skip the
        # temp-dir cleanup below — the v3.0 finally ran
        # destroy() first in the same block.
        if app is not None:
            try:
                app.destroy()
            except Exception:
                pass
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
