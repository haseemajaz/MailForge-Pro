"""GUI smoke test: build the real window headlessly (xvfb in CI),
cycle every tab, toggle theme, open key dialogs, assert tab and
dialog content — not just that the window builds (v1.7 D).
No sending, temp data."""
import importlib.util
import os
import tempfile
import time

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
# v2.6 C: run the whole smoke pass at the 900x600 minimum —
# the app opens at 1080x720, and stretch columns laid out wide
# then shrink proportionally on resize, so a horizontal-scroll
# check done after shrinking passes vacuously. At a fresh
# 900x600 layout the old Contacts widths give xview (0.0, 0.94).
app.geometry("900x600"); app.update_idletasks(); app.update()

# 9 tabs, each with content.
tabs = app.nb.tabs()
assert len(tabs) == 9, f"expected 9 tabs, got {len(tabs)}"
for tab in tabs:
    app.nb.select(tab); app.update()
    frame = app.nametowidget(tab)
    assert frame.winfo_children(), f"tab {tab} is empty"

# Dashboard content exists and reports the empty state honestly.
assert hasattr(app, "dash_total_label")
assert hasattr(app, "dash_server_bars")
assert "No SMTP servers yet" in app.dash_total_label.cget("text")

# Theme toggle both ways keeps the window usable.
app._toggle_theme(); app.update()
assert app._theme == "Dark"
app._toggle_theme(); app.update()
assert app._theme == "Light"

# Sort is stable: equal keys keep their original row order.
frame, tree = app._make_tree(app.tab_dash, [
    ("name", "Name", 100, "w", True), ("n", "N", 50, "e", False)])
for name, n in (("b", "1"), ("a", "2"), ("a", "3"), ("c", "4")):
    tree.insert("", "end", values=(name, n))
app._sort_tree(tree, "name")
assert [tree.set(i, "n") for i in tree.get_children("")] == \
    ["2", "3", "1", "4"], "sort is not stable on equal keys"
frame.destroy()

# Dialogs open with content and close cleanly.
for opener in (app._show_analytics, app._global_search,
               app._show_dns_checklist, app._show_preflight):
    before = set(app.winfo_children())
    opener(); app.update()
    new = [w for w in app.winfo_children() if w not in before]
    assert new, f"{opener.__name__} opened no dialog"
    dlg = new[0]
    assert dlg.winfo_children(), f"{opener.__name__} dialog is empty"
    dlg.destroy(); app.update()

# Seed data so the trees populate.
app.store.data["servers"] = [dict(
    id="s1", name="Test", host="smtp.example.com", port=587,
    username="a@example.com", from_email="a@example.com",
    provider="Gmail (free)", daily_limit=100, active=True)]
app.store.data["lists"] = [dict(
    id="l1", name="Friends",
    contacts=[dict(email="a@example.com", name="A")])]
app.store.data["templates"] = [dict(
    id="t1", name="Hello", subject="Hi {name}", body="Hello {name}",
    format="Plain text")]
app.refresh_all(); app.update()
assert app.srv_tree.get_children(), "server tree empty after adding one"
assert app.contact_tree.get_children(), "contact tree empty after adding one"
assert app.tpl_tree.get_children(), "template tree empty after adding one"

# v1.8 H2: swapping the store (restore/import) must clear the
# progress cache, or a re-send silently under-records progress.
app._mark_progress_sent("camp1", "a@example.com")
assert app._progress_sets, "progress cache empty after marking"
app._reset_store()
assert not app._progress_sets, "stale progress cache survived store swap"
app._mark_progress_sent("camp1", "a@example.com")
assert "a@example.com" in (app._progress("camp1") or {}).get(
    "sent_emails", []), "re-mark after store swap did not append"

# v1.9 H1: a stale auto-resume for a campaign that is not in the
# (swapped) store must be dropped on the next schedule tick —
# never fall through to auto-sending whatever is in the form.
# _reset_store() above wiped the seeded data, so re-seed server /
# list / template: with no capacity the resume branch never runs
# at all, and the dry-run below needs a list and a template.
app.store.data["servers"] = [dict(
    id="s1", name="Test", host="smtp.example.com", port=587,
    username="a@example.com", from_email="a@example.com",
    provider="Gmail (free)", daily_limit=100, active=True)]
app.store.data["lists"] = [dict(
    id="l1", name="Friends",
    contacts=[dict(email="a@example.com", name="A")])]
app.store.data["templates"] = [dict(
    id="t1", name="Hello", subject="Hi {name}", body="Hello {name}",
    format="Plain text")]
app.refresh_all(); app.update()
app._auto_resume_campaign = "Ghost"
app._auto_resume_retry_after = 0
app._schedule_check()
app.update()
assert app._auto_resume_campaign == "", \
    "stale auto-resume survived store swap"
assert not app.send_state.get("running"), \
    "stale auto-resume started a send"

# v1.9: a manual dry-run starts no worker, so _start_send must
# return False for it (its docstring promises True iff the worker
# started). Dialogs are stubbed so nothing blocks headlessly.
mf.messagebox.showinfo = lambda *a, **k: None
mf.messagebox.askyesno = lambda *a, **k: True
# Any other modal (e.g. showerror from _send_problem) would block
# forever headlessly — stub those too.
mf.messagebox.showerror = lambda *a, **k: None
mf.messagebox.showwarning = lambda *a, **k: None
app.camp_list.set("Friends")
app.camp_tpl.set("Hello")
app.camp_dry_run_var.set(True)
assert app._start_send() is False, "manual dry-run returned True"
assert not app.send_state.get("running"), "dry-run started a worker"
app.camp_dry_run_var.set(False)

# v2.2 C: the Limits Notes tooltip is bound — long Notes text
# must be reachable on hover/selection without widening the
# table past 900x600.
assert hasattr(app, "limits_tree"), "limits tree not stored"
assert app.limits_tree.bind("<Motion>"), \
    "no hover tooltip bound on the Limits tree"
assert app.limits_tree.bind("<<TreeviewSelect>>"), \
    "no selection tooltip bound on the Limits tree"
notes = [app.limits_tree.set(i, "notes")
         for i in app.limits_tree.get_children("")]
assert any(len(n) > 45 for n in notes), \
    "no long Notes text for the tooltip to reveal"

# v2.3 B: uncertain log rows get their own amber tag, not the
# plain red "failed" tag — the theme must configure it.
assert "foreground" in app.log_tree.tag_configure("uncertain"), \
    "no 'uncertain' log-row tag configured"

# v2.3 C: the SMTP Host column (120 px) clips long hostnames,
# so it gets the same hover/selection tooltip as Notes.
assert app.srv_tree.bind("<Motion>"), \
    "no hover tooltip bound on the SMTP tree"
assert app.srv_tree.bind("<<TreeviewSelect>>"), \
    "no selection tooltip bound on the SMTP tree"
hosts = [app.srv_tree.set(i, "host")
         for i in app.srv_tree.get_children("")]
assert hosts and len(hosts[0]) > 17, \
    "no long Host text for the tooltip to reveal"

# v2.4 C: the send-log Error column (148 px) clips long error
# text — the uncertain note alone is ~110 chars — so it gets
# the same hover/selection tooltip as Notes and Host.
app.store.data["log"] = [dict(
    time="2026-12-17T10:00:00", server="Test",
    email="a@example.com",
    subject="Hi Sarah — your March invoice is ready, please review it today",
    campaign="Friends",
    template="Hello", variant="", status="failed",
    error="Server closed the connection "
          f"({mf.UNCERTAIN_DELIVERY_NOTE})")]
app._refresh_log(); app.update()
assert app.log_tree.bind("<Motion>"), \
    "no hover tooltip bound on the log tree"
assert app.log_tree.bind("<<TreeviewSelect>>"), \
    "no selection tooltip bound on the log tree"
errors = [app.log_tree.set(i, "error")
          for i in app.log_tree.get_children("")]
assert errors and len(errors[0]) > 21, \
    "no long Error text for the tooltip to reveal"

# v2.5 C: the log Subject column (128 px) clips at ~18 chars,
# Templates Subject (~68 chars at 900x600) and Contacts Tags
# (~21 chars) clip too — each gets the same tooltip.
subjects = [app.log_tree.set(i, "subject")
            for i in app.log_tree.get_children("")]
assert subjects and len(subjects[0]) > 18, \
    "no long Subject text for the tooltip to reveal"
app.store.data["templates"].append(dict(
    id="t2", name="Invoice",
    subject="Your March invoice is ready — please review it and pay by Friday, thank you",
    body="Hello {name}", format="Plain text"))
app.store.data["lists"][0]["contacts"].append(dict(
    email="b@example.com", name="B",
    tags="vip, newsletter, march-promo, spring-sale"))
app.refresh_all(); app.update()
assert app.tpl_tree.bind("<Motion>"), \
    "no hover tooltip bound on the Templates tree"
assert app.tpl_tree.bind("<<TreeviewSelect>>"), \
    "no selection tooltip bound on the Templates tree"
tpl_subjects = [app.tpl_tree.set(i, "subject")
                for i in app.tpl_tree.get_children("")]
assert any(len(s) > 68 for s in tpl_subjects), \
    "no long Template Subject for the tooltip to reveal"
assert app.contact_tree.bind("<Motion>"), \
    "no hover tooltip bound on the Contacts tree"
assert app.contact_tree.bind("<<TreeviewSelect>>"), \
    "no selection tooltip bound on the Contacts tree"
tags = [app.contact_tree.set(i, "tags")
        for i in app.contact_tree.get_children("")]
assert any(len(t) > 21 for t in tags), \
    "no long Tags text for the tooltip to reveal"

# v2.6 A: one tip per tree — the log row seeded above has BOTH a
# long Subject and a long Error, so selecting it must show exactly
# one tooltip window, not one per binding (the v2.4/v2.5 defect:
# each _bind_cell_tooltip call kept its own private tip).
log_row = app.log_tree.get_children("")[0]
app.log_tree.selection_set(log_row)
app.log_tree.event_generate("<<TreeviewSelect>>")
app.update()
tips = [w for w in app.log_tree.winfo_children()
        if w.winfo_class() == "Toplevel"]
assert len(tips) == 1, \
    f"selecting a log row with long subject AND error showed " \
    f"{len(tips)} tooltip windows, expected exactly 1"
# The tip must go away when the selection is cleared.
app.log_tree.selection_remove(log_row)
app.log_tree.event_generate("<<TreeviewSelect>>")
app.update()
assert not [w for w in app.log_tree.winfo_children()
            if w.winfo_class() == "Toplevel"], \
    "tooltip lingered after the log selection was cleared"

# v2.6 C: the remaining text columns are bound through the same
# one-tip-per-tree helper — log Email/Server/Campaign, SMTP
# Name/Username/Health, Contacts Email/Name/Company/Country,
# Templates Name, Analytics dialog Name.
for tree, label in (
        (app.log_tree, "log"), (app.srv_tree, "SMTP"),
        (app.contact_tree, "Contacts"), (app.tpl_tree, "Templates")):
    assert tree.bind("<Motion>"), \
        f"no hover tooltip bound on the {label} tree"
    assert tree.bind("<<TreeviewSelect>>"), \
        f"no selection tooltip bound on the {label} tree"
emails = [app.log_tree.set(i, "email")
          for i in app.log_tree.get_children("")]
# Seed a long address in the displayed row (the stored row's
# address is short) so the Email tooltip has text to reveal.
app.log_tree.set(log_row, "email",
                 "alexandra.montgomery@example-company.com")
emails = [app.log_tree.set(i, "email")
          for i in app.log_tree.get_children("")]
assert emails and len(emails[0]) > 21, \
    "no long Email text for the log tooltip to reveal"
servers = [app.log_tree.set(i, "server")
           for i in app.log_tree.get_children("")]
assert servers, "no Server text in the log"
srv_row = app.srv_tree.get_children("")[0]
app.srv_tree.set(srv_row, "user",
                 "alexandra.montgomery@example.com")
usernames = [app.srv_tree.set(i, "user")
             for i in app.srv_tree.get_children("")]
assert usernames and len(usernames[0]) > 17, \
    "no long Username text for the SMTP tooltip to reveal"
healths = [app.srv_tree.set(i, "health")
           for i in app.srv_tree.get_children("")]
assert healths, "no Health text in the SMTP tree"
contact_row = app.contact_tree.get_children("")[0]
app.contact_tree.set(contact_row, "name",
                     "Alexandra Montgomery-Wright")
names = [app.contact_tree.set(i, "name")
         for i in app.contact_tree.get_children("")]
assert names and len(names[0]) > 22, \
    "no long Name text for the Contacts tooltip to reveal"

# v2.6 C: the Contacts table (890 px) was the one table that
# still scrolled horizontally at 900x600 — narrowed to ~810 px.
# (The window was shrunk to 900x600 at the top of this file,
# before any tab was laid out, so this check is real.)
app.nb.select(app.tab_contacts); app.update()
assert app.contact_tree.xview() == (0.0, 1.0), \
    "Contacts table still scrolls horizontally at 900x600"
# recipients per group, and the wider tree (850 px) still fits
# 900x600 with no horizontal scroll.
app.store.data["log"] = [dict(
    time="2026-12-17T10:00:00", server="Test",
    email="a@example.com", subject="Hi", campaign="Friends",
    template="Hello", variant="", status="paused-server-failing",
    error="all servers failing")]
before = set(app.winfo_children())
app._show_analytics(); app.update()
new = [w for w in app.winfo_children() if w not in before]
assert new, "Analytics dialog did not open"
dlg = new[0]
trees = [w for w in dlg.winfo_children()
         if w.winfo_class() == "Treeview"]
# The tree lives inside the frame packed in the dialog.
if not trees:
    frames = [w for w in dlg.winfo_children()
              if w.winfo_class() == "TFrame"]
    for f in frames:
        trees += [w for w in f.winfo_children()
                  if w.winfo_class() == "Treeview"]
assert trees, "no tree in the Analytics dialog"
atree = trees[0]
assert "other" in atree["columns"], \
    "no 'Other' column in the Analytics dialog"
others = [atree.set(i, "other") for i in atree.get_children("")]
assert "1" in others, \
    "paused recipient not shown as Other in the Analytics dialog"
assert atree.xview() == (0.0, 1.0), \
    "Analytics dialog scrolls horizontally at 900x600"
# v2.6 C: the dialog's Name column (240 px) clips long campaign
# names, and the dialog had no tooltip binding at all before.
assert atree.bind("<Motion>"), \
    "no hover tooltip bound on the Analytics dialog tree"
assert atree.bind("<<TreeviewSelect>>"), \
    "no selection tooltip bound on the Analytics dialog tree"
dlg.destroy(); app.update()

# v2.7 A: dead scrollbar tracks — a bar must hide when its view
# is complete, and appear when content genuinely overflows.
def _bars(widget):
    return [w for w in widget.master.winfo_children()
            if w.winfo_class() == "TScrollbar"]
def _bar(bars, orient):
    # cget("orient") returns a Tcl index object, not a plain str.
    return [b for b in bars if str(b.cget("orient")) == orient][0]
app.nb.select(app.tab_contacts); app.update()
cbars = _bars(app.contact_tree)
assert not _bar(cbars, "horizontal").winfo_ismapped(), \
    "Contacts horizontal scrollbar track drawn with a complete view"
assert not _bar(cbars, "vertical").winfo_ismapped(), \
    "Contacts vertical scrollbar track drawn with a complete view"
app.nb.select(app.tab_dash); app.update()
oframe, otree = app._make_tree(app.tab_dash, [
    ("a", "A", 2000, "w", False)])
oframe.pack(fill="both", expand=True); app.update()
obars = _bars(otree)
assert _bar(obars, "horizontal").winfo_ismapped(), \
    "horizontal bar did not appear on genuine overflow"
# v2.7 fix: 20 rows was only a 1-row overflow on Linux (19 of 20
# visible at 900x600, yview last 0.952) and no overflow at all on
# Windows, where rows are shorter — the bar was correctly hidden
# there and the assertion failed. 100 rows overflows on every
# platform (yview last ~0.2 at 900x600). The settle loop covers
# the second half of the same failure: on Windows the scrollcommand
# that grids the bar is delivered with the paint/idle pass, which
# a single update() can return before — the bar must still appear
# within the window, or the assertion fails as before.
for i in range(100):
    otree.insert("", "end", values=(f"row {i}",))
for _ in range(40):
    if _bar(obars, "vertical").winfo_ismapped():
        break
    app.update()
    time.sleep(0.05)
assert _bar(obars, "vertical").winfo_ismapped(), \
    "vertical bar did not appear on genuine overflow"
oframe.destroy(); app.update()
# Same pair on the suppression-centre Text widget.
app.nb.select(app.tab_black); app.update()
bbars = _bars(app.black_text)
assert not _bar(bbars, "horizontal").winfo_ismapped(), \
    "blacklist horizontal scrollbar track drawn with a complete view"
assert not _bar(bbars, "vertical").winfo_ismapped(), \
    "blacklist vertical scrollbar track drawn with a complete view"
app.black_text.insert("end", "x" * 300 + "\n"); app.update()
assert _bar(bbars, "horizontal").winfo_ismapped(), \
    "blacklist horizontal bar did not appear on a long line"

# v2.7 C: the Templates "Fallbacks" hint was clipped at the
# window's right edge at 900x600 — it now lives on its own
# wrapped row, so its right edge must sit inside the window.
def _find_label(root, text):
    for w in root.winfo_children():
        if w.winfo_class() in ("TLabel", "Label") and \
                text in w.cget("text"):
            return w
        found = _find_label(w, text)
        if found is not None:
            return found
    return None
app.nb.select(app.tab_templates); app.update()
fb = _find_label(app.tab_templates, "Fallbacks:")
assert fb is not None, "Fallbacks hint not found on Templates tab"
assert fb.winfo_rootx() + fb.winfo_width() <= \
    app.winfo_rootx() + app.winfo_width(), \
    "Fallbacks hint still clipped past the window's right edge"
# v2.7 L3 probe: the Campaign "Send window" suffix label uses
# the same side="left" pattern — assert it fits at 900x600;
# if this fails the implementation fixes it the same way.
app.nb.select(app.tab_send); app.update()
suffix = _find_label(app.tab_send, "blank = any time")
assert suffix is not None, "Send window suffix not found"
assert suffix.winfo_rootx() + suffix.winfo_width() <= \
    app.winfo_rootx() + app.winfo_width(), \
    "Send window suffix clipped past the window's right edge"

# v2.8 A: scrollbar auto-hide completion — the four sites v2.7
# missed (canvas bar, preview body, send-log, editor body).
# The _scrollable canvas bar is packed, not gridded, so it gets
# the pack variant of the helper.
def _canvas_bar(canvas):
    bars = [w for w in canvas.master.winfo_children()
            if w.winfo_class() == "TScrollbar"]
    assert len(bars) == 1, f"expected 1 canvas bar, got {len(bars)}"
    return bars[0]
# At 900x600 all three scrollable tabs genuinely overflow, so
# their bars must be shown — the autohide must not break
# scrolling where it is needed.
for _canvas in app._canvases:
    app.nb.select(_canvas.master); app.update()
    assert _canvas_bar(_canvas).winfo_ismapped(), \
        "canvas bar hidden on a genuinely overflowing tab"
# At 1080x720 the Dashboard content fits, so its bar must hide;
# Campaign and Settings still overflow, so theirs stay shown.
app.geometry("1080x720"); app.update_idletasks(); app.update()
dash_canvas = next(c for c in app._canvases
                   if c.master is app.tab_dash)
app.nb.select(app.tab_dash); app.update()
assert not _canvas_bar(dash_canvas).winfo_ismapped(), \
    "Dashboard canvas bar drawn with a complete view at 1080x720"
for _canvas in app._canvases:
    if _canvas is dash_canvas:
        continue
    app.nb.select(_canvas.master); app.update()
    assert _canvas_bar(_canvas).winfo_ismapped(), \
        "canvas bar hidden on a genuinely overflowing tab at 1080x720"
# Back to 900x600 the Dashboard bar must come back — the bar
# stays wired while hidden.
app.geometry("900x600"); app.update_idletasks(); app.update()
app.nb.select(app.tab_dash); app.update()
assert _canvas_bar(dash_canvas).winfo_ismapped(), \
    "Dashboard canvas bar did not reappear after shrinking back"

# v2.8 A: the Campaign send-log starts with a single line, so
# its dead track was the normal state of the tab. Reset it to
# that state first: the manual dry-run earlier in this file
# wrote its multi-line summary here with _say(), so the log
# genuinely overflows by the time this block runs.
app.nb.select(app.tab_send); app.update()
sbars = [w for w in app.send_log.master.winfo_children()
         if w.winfo_class() == "TScrollbar"]
assert len(sbars) == 1, f"expected 1 send-log bar, got {len(sbars)}"
app.send_log.delete("1.0", "end")
app.send_log.insert(
    "end", "Campaign log will appear here when you start sending.\n")
app.update()
assert not sbars[0].winfo_ismapped(), \
    "send-log scrollbar track drawn with a single-line log"
app.send_log.insert("end", "".join(f"log line {i}\n"
                                   for i in range(100)))
for _ in range(40):
    if sbars[0].winfo_ismapped():
        break
    app.update()
    time.sleep(0.05)
assert sbars[0].winfo_ismapped(), \
    "send-log bar did not appear on genuine overflow"
app.send_log.delete("1.0", "end")
app.send_log.insert(
    "end", "Campaign log will appear here when you start sending.\n")
app.update()
assert not sbars[0].winfo_ismapped(), \
    "send-log bar stayed visible after the log shrank back"

# v2.8 A: the template-preview dialog body is short for the
# seeded template, so its bar must hide; a long body must show it.
def _find_text(root):
    if root.winfo_class() == "Text":
        return root
    for _c in root.winfo_children():
        found = _find_text(_c)
        if found is not None:
            return found
    return None
def _text_bar(text_widget):
    bars = [w for w in text_widget.master.winfo_children()
            if w.winfo_class() == "TScrollbar"]
    assert len(bars) == 1, f"expected 1 text bar, got {len(bars)}"
    return bars[0]
app.tpl_tree.selection_set(app.tpl_tree.get_children("")[0])
app._preview_template(); app.update()
pdlg = [w for w in app.winfo_children()
        if w.winfo_class() == "Toplevel" and "Preview" in w.title()]
assert pdlg, "preview dialog did not open"
pbody = _find_text(pdlg[0])
assert pbody is not None, "no body Text in preview dialog"
assert not _text_bar(pbody).winfo_ismapped(), \
    "preview body bar drawn with a short template body"
pdlg[0].destroy(); app.update()
app.store.data["templates"][0]["body"] = "\n".join(
    f"Preview line {i} of a long template body" for i in range(60))
app._preview_template(); app.update()
pdlg = [w for w in app.winfo_children()
        if w.winfo_class() == "Toplevel" and "Preview" in w.title()]
assert pdlg, "preview dialog did not open for the long body"
pbody = _find_text(pdlg[0])
pbar = _text_bar(pbody)
for _ in range(40):
    if pbar.winfo_ismapped():
        break
    app.update()
    time.sleep(0.05)
assert pbar.winfo_ismapped(), \
    "preview body bar did not appear on a long template body"
pdlg[0].destroy(); app.update()

# v2.8 A: the template-editor body Text lives in a modal dialog
# (grab_set + wait_window), so the check runs from a scheduled
# callback inside the dialog's own event loop, and always
# destroys the dialog again — a failing check must not strand
# it open.
editor_check = {}
def _check_editor():
    try:
        edlg = [w for w in app.winfo_children()
                if w.winfo_class() == "Toplevel"
                and w.title() == "Template"]
        assert edlg, "template editor dialog did not open"
        ebody = _find_text(edlg[0])
        assert ebody is not None, "no body Text in editor dialog"
        ebar = _text_bar(ebody)
        assert not ebar.winfo_ismapped(), \
            "editor body bar drawn with the short default body"
        ebody.insert("end", "".join(
            f"\nEditor line {i}" for i in range(60)))
        app.update()
        for _ in range(40):
            if ebar.winfo_ismapped():
                break
            app.update()
            time.sleep(0.05)
        assert ebar.winfo_ismapped(), \
            "editor body bar did not appear on a long body"
        editor_check["ok"] = True
    except Exception as exc:  # must not strand the modal dialog
        editor_check["error"] = exc
    finally:
        for w in [w for w in app.winfo_children()
                  if w.winfo_class() == "Toplevel"
                  and w.title() == "Template"]:
            w.destroy()
app.after(500, _check_editor)
app._add_template()
app.update()
assert editor_check.get("ok"), \
    f"editor auto-hide check failed: {editor_check.get('error')}"

# v2.8 C: the Contacts "2 contacts" count label was
# half-clipped at the bottom edge at 900x600 — its bottom edge
# must sit inside the window, mirroring the Fallbacks
# right-edge assertion. (Under xvfb it already fitted with
# ~26 px to spare; the fix is driven by the Windows screenshot
# evidence, where the rows run taller — the tree went 12 -> 10
# rows and the tab padding was trimmed, freeing ~60 px.)
def _bottom(widget):
    return widget.winfo_rooty() + widget.winfo_height()
def _win_bottom():
    return app.winfo_rooty() + app.winfo_height()
app.nb.select(app.tab_contacts); app.update()
assert _bottom(app.contact_info) <= _win_bottom(), \
    "Contacts count label clipped past the window's bottom edge"

# v2.8 L3 probe: Templates, SMTP and Reports share the same
# trailing-row pattern — their last rows must also sit inside
# the window at 900x600. If any of these fails on Windows, the
# fix is the same treatment as L2.
app.nb.select(app.tab_templates); app.update()
_ph = _find_label(app.tab_templates, "Placeholders:")
assert _ph is not None, "Placeholders hint not found"
assert _bottom(_ph) <= _win_bottom(), \
    "Templates Placeholders hint clipped past the bottom edge"
app.nb.select(app.tab_smtp); app.update()
_sec = _find_label(app.tab_smtp, "Security:")
assert _sec is not None, "Security hint not found"
assert _bottom(_sec) <= _win_bottom(), \
    "SMTP Security hint clipped past the bottom edge"
app.nb.select(app.tab_reports); app.update()
assert _bottom(app.log_info) <= _win_bottom(), \
    "Reports log info clipped past the window's bottom edge"

app.destroy()
print("GUI smoke OK: 9 tabs cycled, theme toggled, dialogs opened, "
      "sort stable, trees populated, store swap clears progress cache")
