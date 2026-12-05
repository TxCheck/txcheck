"""Light and dark appearance settings for TxCheck's Tk interface."""

import tkinter as tk
from dataclasses import dataclass
from tkinter import font, ttk


@dataclass(frozen=True)
class Palette:
    background: str
    surface: str
    detail: str
    ink: str
    muted: str
    border: str
    accent: str
    hover: str
    selection: str
    header: str
    primary: str
    primary_text: str
    primary_hover: str
    primary_pressed: str
    history_colors: dict


PALETTES = {
    "Light": Palette(
        background="#edf2f8", surface="#ffffff", detail="#f5f8fc", ink="#172940",
        muted="#52647b", border="#ccd7e4", accent="#215cac", hover="#e8f0fb",
        selection="#d7e8ff", header="#152942", primary="#215cac", primary_text="#ffffff",
        primary_hover="#2b6bc0", primary_pressed="#164782",
        history_colors={
            "Resolved": ("#e7f5ee", "#145238"),
            "Spend pending": ("#fff2d9", "#684500"),
            "Unspent funds": ("#fcece8", "#8c3425"),
        },
    ),
    "Dark": Palette(
        background="#101a2b", surface="#192639", detail="#212f45", ink="#e6eefb",
        muted="#aabbd2", border="#3a506b", accent="#9dc5ff", hover="#253952",
        selection="#2d4e76", header="#131f32", primary="#86b6ff", primary_text="#11223d",
        primary_hover="#a6cbff", primary_pressed="#6ba2f2",
        history_colors={
            "Resolved": ("#19382e", "#a8e3c9"),
            "Spend pending": ("#403520", "#f4d188"),
            "Unspent funds": ("#41282b", "#ffc0b4"),
        },
    ),
}
THEME_CHOICES = ("System", *PALETTES)


def windows_app_theme():
    try:
        import winreg
        path = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
            value, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
    except (ImportError, OSError):
        return "Light"
    return "Dark" if value == 0 else "Light"


def palette_for(preference):
    return PALETTES[windows_app_theme() if preference == "System" else preference]


def apply_theme(root, p):
    for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont"):
        font.Font(root=root, name=name, exists=True).configure(family="Segoe UI", size=10)
    font.Font(root=root, name="TkFixedFont", exists=True).configure(family="Consolas", size=10)

    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure(".", background=p.surface, foreground=p.ink, font="TkDefaultFont")
    style.configure("Workspace.TFrame", background=p.background)
    style.configure("Header.TFrame", background=p.header)
    style.configure("Title.TLabel", background=p.header, foreground="#ffffff", font=("Segoe UI", 22, "bold"))
    style.configure("Subtitle.TLabel", background=p.header, foreground="#cfdded")
    style.configure("Heading.TLabel", font=("Segoe UI", 12, "bold"))
    style.configure("History.TLabel", font=("Segoe UI", 10, "bold"))
    style.configure("NodeHeight.TLabel", foreground=p.accent, font=("Segoe UI", 13, "bold"))
    style.configure("Muted.TLabel", foreground=p.muted)
    style.configure("Toolbar.TLabel", background=p.background, foreground=p.muted)
    edges = {"bordercolor": p.border, "lightcolor": p.border, "darkcolor": p.border}
    style.configure("NodeCard.TFrame", **edges, relief="solid", borderwidth=1)
    style.configure("TLabelframe", **edges, background=p.surface, relief="solid", borderwidth=1)
    style.configure("TLabelframe.Label", background=p.background, foreground=p.ink,
                    font=("Segoe UI", 10, "bold"))

    style.configure("TNotebook", **edges, background=p.background, borderwidth=1, tabmargins=(0, 0, 0, 0))
    style.configure("TNotebook.Tab", **edges, background=p.background, foreground=p.muted, padding=(15, 5))
    style.map("TNotebook.Tab", background=[("selected", p.surface), ("active", p.hover)],
              foreground=[("selected", p.accent)])

    style.configure("TButton", **edges, background=p.surface, padding=(10, 5),
                    focuscolor=p.accent, relief="flat")
    style.map("TButton", background=[("pressed", p.selection), ("active", p.hover)],
              foreground=[("disabled", p.muted)])
    style.configure("Primary.TButton", background=p.primary, foreground=p.primary_text, padding=(14, 6),
                    bordercolor=p.primary, lightcolor=p.primary, darkcolor=p.primary, focuscolor=p.accent,
                    font=("Segoe UI", 10, "bold"))
    style.map("Primary.TButton",
              background=[("disabled", p.detail), ("pressed", p.primary_pressed), ("active", p.primary_hover)],
              foreground=[("disabled", p.muted), ("!disabled", p.primary_text)])
    for name in ("TEntry", "TCombobox"):
        style.configure(name, **edges, padding=(6, 3), fieldbackground=p.surface, insertcolor=p.ink,
                        arrowcolor=p.muted, selectbackground=p.selection, selectforeground=p.ink)
        style.map(name, bordercolor=[("focus", p.accent)], fieldbackground=[("readonly", p.surface)],
                  selectbackground=[("readonly", p.selection)], selectforeground=[("readonly", p.ink)])
    style.configure("TCheckbutton", indicatorcolor=p.surface, bordercolor=p.border, focuscolor=p.accent)
    style.map("TCheckbutton", indicatorcolor=[("selected", p.accent)], foreground=[("active", p.accent)])

    style.configure("Treeview", **edges, background=p.surface, fieldbackground=p.surface,
                    foreground=p.ink, rowheight=25, relief="flat")
    style.configure("Treeview.Heading", background=p.detail, foreground=p.muted, padding=(5, 4),
                    bordercolor=p.border, lightcolor=p.detail, darkcolor=p.border,
                    font=("Segoe UI", 10, "bold"), relief="flat")
    style.map("Treeview", background=[("selected", p.selection)], foreground=[("selected", p.ink)])
    style.map("Treeview.Heading", background=[("active", p.hover)])
    style.configure("Vertical.TScrollbar", background=p.border, troughcolor=p.detail,
                    arrowcolor=p.muted, bordercolor=p.detail, lightcolor=p.detail, darkcolor=p.detail)
    style.configure("Horizontal.TProgressbar", background=p.primary, troughcolor=p.border,
                    bordercolor=p.background, lightcolor=p.primary, darkcolor=p.primary)

    for option, color in (("background", p.surface), ("foreground", p.ink),
                          ("selectBackground", p.selection), ("selectForeground", p.ink)):
        root.option_add(f"*TCombobox*Listbox.{option}", color, "interactive")
    restyle_widgets(root, p)


def restyle_widgets(widget, p):
    if isinstance(widget, (tk.Tk, tk.Toplevel)):
        widget.configure(background=p.background)
    elif isinstance(widget, tk.Text):
        style_text(widget, p)
    elif isinstance(widget, tk.Menu):
        style_menu(widget, p)
    for child in widget.winfo_children():
        restyle_widgets(child, p)


def style_menu(menu, p):
    menu.configure(background=p.surface, foreground=p.ink, activebackground=p.selection,
                   activeforeground=p.ink, disabledforeground=p.muted, selectcolor=p.accent)


def style_text(widget, p):
    widget.configure(background=p.detail, foreground=p.ink, selectbackground=p.selection,
                     selectforeground=p.ink, highlightbackground=p.border, highlightcolor=p.accent)


def text_panel(parent, palette, *, monospace=False, **options):
    widget = tk.Text(parent, borderwidth=0, highlightthickness=1, padx=9, pady=6,
                     font="TkFixedFont" if monospace else "TkTextFont", **options)
    style_text(widget, palette)
    return widget


def attach_tooltip(button, message):
    popup = None
    timer = None

    def hide(*_):
        nonlocal popup, timer
        if timer is not None:
            button.after_cancel(timer)
            timer = None
        if popup is not None:
            if popup.winfo_exists():
                popup.destroy()
            popup = None

    def show():
        nonlocal popup
        hide()
        popup = tk.Toplevel(button)
        popup.withdraw()
        popup.overrideredirect(True)
        popup.transient(button.winfo_toplevel())
        panel = ttk.Labelframe(popup, text="Address range", padding=12)
        panel.pack(fill="both", expand=True)
        ttk.Label(panel, text=message, wraplength=350, justify="left").pack()
        popup.update_idletasks()
        width = popup.winfo_reqwidth()
        right = button.winfo_rootx() + button.winfo_width()
        top = button.winfo_rooty() + button.winfo_height() + 3
        popup.geometry(f"+{max(0, right - width)}+{top}")
        popup.deiconify()

    def hover(_):
        nonlocal timer
        if timer is None and popup is None:
            timer = button.after(450, show)

    button.configure(command=show)
    button.bind("<Enter>", hover)
    for event in ("<Leave>", "<FocusOut>", "<Escape>", "<Destroy>"):
        button.bind(event, hide)
