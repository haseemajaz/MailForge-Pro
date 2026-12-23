"""v2.9 C: capture all 9 tabs at 900x600 in both themes, plus the
Dashboard at 1024x768 (light) for screenshot.png. Scratch only —
captures live in ~/workspace/.scratch-shots-v2.9/, not in the repo.
Run under xvfb-run. No sending, temp data."""
import importlib.util
import os
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = "/home/hatch/workspace/.scratch-shots-v2.9"
os.makedirs(os.path.join(OUT, "light"), exist_ok=True)
os.makedirs(os.path.join(OUT, "dark"), exist_ok=True)

spec = importlib.util.spec_from_file_location(
    "mailforge", os.path.join(ROOT, "mailforge-pro.py"))
mf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mf)

tmp = tempfile.mkdtemp()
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
    id="t1", name="Hello", subject="Hi {name}", body="Hello {name}",
    format="Plain text")]
app.refresh_all(); app.update()

from PIL import ImageGrab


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
        frame = app.nametowidget(tab)
        label = app.nb.tab(tab, "text").lower().replace(" ", "-")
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
app.destroy()
print("capture done")
