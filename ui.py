import os
import tkinter as tk
from tkinter import messagebox, ttk

from export.export_manager import (
    DEFAULT_EXPORT_PATH,
    create_receive_session,
    export_vault,
    import_vault,
)
from vault.credential_manager import (
    add_credential,
    delete_credential,
    list_credentials,
    update_credential,
)
from vault.signature_manager import (
    initialize_signature_keys,
    sign_vault_file,
    verify_vault_for_user,
)
from vault.vault_manager import load_vault, user_vault_path


SIGNATURE_ERROR = "Vault signature verification failed"


class PasswordManagerUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Secure Password Manager")
        self.geometry("980x640")
        self.minsize(880, 560)

        self.credentials = []
        self.selected_website = None

        self._build_style()
        self._build_shell()
        self._build_credentials_tab()
        self._build_signature_tab()
        self._build_transfer_tab()
        self._refresh_users()

    def _build_style(self):
        self.configure(bg="#f5f7fb")
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background="#f5f7fb")
        style.configure("Panel.TFrame", background="#ffffff", relief="flat")
        style.configure("TLabel", background="#f5f7fb", foreground="#172033", font=("Segoe UI", 10))
        style.configure("Panel.TLabel", background="#ffffff", foreground="#172033", font=("Segoe UI", 10))
        style.configure("Muted.TLabel", background="#ffffff", foreground="#667085", font=("Segoe UI", 9))
        style.configure("Title.TLabel", background="#f5f7fb", foreground="#101828", font=("Segoe UI Semibold", 18))
        style.configure("TButton", font=("Segoe UI", 10), padding=(12, 7))
        style.configure("Primary.TButton", background="#1f6feb", foreground="#ffffff")
        style.map("Primary.TButton", background=[("active", "#185abc")])
        style.configure("TEntry", padding=6)
        style.configure("Treeview", rowheight=30, font=("Segoe UI", 10))
        style.configure("Treeview.Heading", font=("Segoe UI Semibold", 10))
        style.configure("TNotebook", background="#f5f7fb", borderwidth=0)
        style.configure("TNotebook.Tab", padding=(16, 8), font=("Segoe UI", 10))

    def _build_shell(self):
        header = ttk.Frame(self, padding=(22, 18, 22, 8))
        header.pack(fill="x")

        ttk.Label(header, text="Secure Password Manager", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            header,
            text="Manage encrypted vault credentials, signatures, and secure exports.",
            foreground="#667085",
        ).pack(anchor="w", pady=(4, 0))

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=22, pady=(8, 10))

        status_bar = ttk.Frame(self, padding=(22, 0, 22, 14))
        status_bar.pack(fill="x")
        self.global_status_var = tk.StringVar(value="Ready.")
        self.global_status_label = ttk.Label(
            status_bar,
            textvariable=self.global_status_var,
            foreground="#667085",
            wraplength=900,
        )
        self.global_status_label.pack(anchor="w", fill="x")

    def _panel(self, parent, padding=18):
        frame = ttk.Frame(parent, style="Panel.TFrame", padding=padding)
        frame.columnconfigure(0, weight=1)
        return frame

    def _field(self, parent, label, row, show=None, default=""):
        ttk.Label(parent, text=label, style="Panel.TLabel").grid(row=row, column=0, sticky="w", pady=(0, 4))
        entry = ttk.Entry(parent, show=show)
        entry.insert(0, default)
        entry.grid(row=row + 1, column=0, sticky="ew", pady=(0, 12))
        return entry

    def _combo(self, parent, label, row, default="alice"):
        ttk.Label(parent, text=label, style="Panel.TLabel").grid(row=row, column=0, sticky="w", pady=(0, 4))
        combo = ttk.Combobox(parent, values=[], textvariable=tk.StringVar(value=default))
        combo.grid(row=row + 1, column=0, sticky="ew", pady=(0, 12))
        return combo

    def _username(self, value, default="alice"):
        return (value.strip() or default).lower()

    def _status(self, text, ok=True):
        color = "#067647" if ok else "#b42318"
        if hasattr(self, "status_var"):
            self.status_var.set(text)
            self.status_label.configure(foreground=color)
        self.global_status_var.set(text)
        self.global_status_label.configure(foreground=color)

    def _friendly_error(self, error):
        message = str(error)
        if SIGNATURE_ERROR in message:
            return (
                f"{message}\n\n"
                "To recover from a key/signature mismatch, open the Signature tab, "
                "enter the same owner and master password, then click Sign Current Vault. "
                "After that, click Verify Vault Signature."
            )
        if "_dh_public.json" in message:
            return (
                f"{message}\n\n"
                "Create the receiver session first: enter the receiver username and master "
                "password on the left, then click Create Receive Session. After that, run Export Vault."
            )
        return message

    def _run_action(self, label, action, refresh=True):
        try:
            result = action()
            if refresh:
                self._refresh_users()
            self._status(result or f"{label} completed.")
            return result
        except Exception as error:
            message = self._friendly_error(error)
            self._status(message, ok=False)
            messagebox.showerror(label, message)
            if SIGNATURE_ERROR in str(error):
                self._prepare_signature_recovery()
            return None

    def _prepare_signature_recovery(self):
        self.signature_owner_entry.set(self._username(self.owner_entry.get()))
        self.signature_master_entry.delete(0, tk.END)
        self.signature_master_entry.insert(0, self.master_entry.get())
        self.notebook.select(1)

    def _refresh_users(self):
        users = set()
        user_root = os.path.join("data", "users")
        if os.path.isdir(user_root):
            users.update(
                name for name in os.listdir(user_root) if os.path.isdir(os.path.join(user_root, name))
            )

        for folder, suffix in (("vault", "_private.key"), ("export", "_public.key")):
            if os.path.isdir(folder):
                for filename in os.listdir(folder):
                    if filename.endswith(suffix):
                        users.add(filename[: -len(suffix)])

        if not users:
            users = {"alice", "bob"}

        values = sorted(users)
        for combo in getattr(self, "user_combos", []):
            combo.configure(values=values)

    def _build_credentials_tab(self):
        tab = ttk.Frame(self.notebook, padding=0)
        tab.columnconfigure(0, weight=3)
        tab.columnconfigure(1, weight=2)
        tab.rowconfigure(0, weight=1)
        self.notebook.add(tab, text="Credentials")

        list_panel = self._panel(tab)
        list_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        list_panel.rowconfigure(4, weight=1)

        controls = ttk.Frame(list_panel, style="Panel.TFrame")
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(0, weight=1)
        controls.columnconfigure(1, weight=1)

        self.user_combos = []
        self.owner_entry = self._combo(controls, "Owner", 0)
        self.user_combos.append(self.owner_entry)
        self.owner_entry.grid(row=1, column=0, sticky="ew", padx=(0, 8), pady=(0, 12))

        ttk.Label(controls, text="Master Password", style="Panel.TLabel").grid(
            row=0, column=1, sticky="w", pady=(0, 4)
        )
        self.master_entry = ttk.Entry(controls, show="*")
        self.master_entry.grid(row=1, column=1, sticky="ew", pady=(0, 12))

        ttk.Button(
            list_panel,
            text="Load Vault",
            style="Primary.TButton",
            command=self.load_credentials,
        ).grid(row=2, column=0, sticky="ew")

        columns = ("website", "username")
        self.credential_tree = ttk.Treeview(list_panel, columns=columns, show="headings", selectmode="browse")
        self.credential_tree.heading("website", text="Website")
        self.credential_tree.heading("username", text="Username")
        self.credential_tree.column("website", width=260)
        self.credential_tree.column("username", width=260)
        self.credential_tree.grid(row=4, column=0, sticky="nsew", pady=(14, 0))
        self.credential_tree.bind("<<TreeviewSelect>>", self.on_select_credential)

        scrollbar = ttk.Scrollbar(list_panel, orient="vertical", command=self.credential_tree.yview)
        scrollbar.grid(row=4, column=1, sticky="ns", pady=(14, 0))
        self.credential_tree.configure(yscrollcommand=scrollbar.set)

        form_panel = self._panel(tab)
        form_panel.grid(row=0, column=1, sticky="nsew")
        form_panel.columnconfigure(0, weight=1)

        ttk.Label(form_panel, text="Credential Details", style="Panel.TLabel", font=("Segoe UI Semibold", 12)).grid(
            row=0, column=0, sticky="w", pady=(0, 14)
        )
        self.website_entry = self._field(form_panel, "Website", 1)
        self.username_entry = self._field(form_panel, "Username", 3)
        self.password_entry = self._field(form_panel, "Password", 5, show="*")

        button_row = ttk.Frame(form_panel, style="Panel.TFrame")
        button_row.grid(row=7, column=0, sticky="ew", pady=(6, 0))
        button_row.columnconfigure((0, 1), weight=1)

        ttk.Button(button_row, text="Add", command=self.add_selected).grid(row=0, column=0, sticky="ew", padx=(0, 6))
        ttk.Button(button_row, text="Update", command=self.update_selected).grid(row=0, column=1, sticky="ew", padx=(6, 0))
        ttk.Button(form_panel, text="Delete Selected", command=self.delete_selected).grid(
            row=8, column=0, sticky="ew", pady=(10, 0)
        )
        ttk.Button(form_panel, text="Copy Password", command=self.copy_password).grid(
            row=9, column=0, sticky="ew", pady=(10, 0)
        )

        self.status_var = tk.StringVar(value="Ready.")
        self.status_label = ttk.Label(form_panel, textvariable=self.status_var, style="Muted.TLabel", wraplength=330)
        self.status_label.grid(row=10, column=0, sticky="ew", pady=(18, 0))

    def _build_signature_tab(self):
        tab = ttk.Frame(self.notebook)
        tab.columnconfigure(0, weight=1)
        self.notebook.add(tab, text="Signature")

        panel = self._panel(tab)
        panel.grid(row=0, column=0, sticky="new")
        panel.columnconfigure(0, weight=1)

        ttk.Label(panel, text="Vault Signature", style="Panel.TLabel", font=("Segoe UI Semibold", 12)).grid(
            row=0, column=0, sticky="w", pady=(0, 14)
        )
        self.signature_owner_entry = self._combo(panel, "Owner", 1)
        self.user_combos.append(self.signature_owner_entry)
        self.signature_master_entry = self._field(panel, "Master Password", 3, show="*")

        ttk.Button(panel, text="Initialize Signature Keys", command=self.initialize_keys).grid(
            row=5, column=0, sticky="ew", pady=(4, 0)
        )
        ttk.Button(panel, text="Sign Current Vault", command=self.sign_vault).grid(
            row=6, column=0, sticky="ew", pady=(10, 0)
        )
        ttk.Button(panel, text="Verify Vault Signature", style="Primary.TButton", command=self.verify_signature).grid(
            row=7, column=0, sticky="ew", pady=(10, 0)
        )

    def _build_transfer_tab(self):
        tab = ttk.Frame(self.notebook)
        tab.columnconfigure(0, weight=1)
        tab.columnconfigure(1, weight=1)
        self.notebook.add(tab, text="Secure Transfer")

        receive_panel = self._panel(tab)
        receive_panel.grid(row=0, column=0, sticky="new", padx=(0, 12))
        receive_panel.columnconfigure(0, weight=1)

        ttk.Label(receive_panel, text="Receive Session", style="Panel.TLabel", font=("Segoe UI Semibold", 12)).grid(
            row=0, column=0, sticky="w", pady=(0, 14)
        )
        self.receiver_entry = self._combo(receive_panel, "Receiver", 1, default="bob")
        self.user_combos.append(self.receiver_entry)
        self.receiver_master_entry = self._field(receive_panel, "Receiver Master Password", 3, show="*")
        ttk.Button(receive_panel, text="Create Receive Session", style="Primary.TButton", command=self.create_session).grid(
            row=5, column=0, sticky="ew", pady=(4, 0)
        )

        export_panel = self._panel(tab)
        export_panel.grid(row=0, column=1, sticky="new")
        export_panel.columnconfigure(0, weight=1)

        ttk.Label(export_panel, text="Export / Import", style="Panel.TLabel", font=("Segoe UI Semibold", 12)).grid(
            row=0, column=0, sticky="w", pady=(0, 14)
        )
        self.sender_entry = self._combo(export_panel, "Sender", 1, default="alice")
        self.user_combos.append(self.sender_entry)
        self.transfer_receiver_entry = self._combo(export_panel, "Receiver", 3, default="bob")
        self.user_combos.append(self.transfer_receiver_entry)
        self.sender_master_entry = self._field(export_panel, "Sender Master Password", 5, show="*")
        self.import_master_entry = self._field(export_panel, "Receiver Master Password", 7, show="*")
        self.export_path_entry = self._field(export_panel, "Export Path", 9, default=DEFAULT_EXPORT_PATH)

        ttk.Button(export_panel, text="Export Vault", command=self.export_selected_vault).grid(
            row=11, column=0, sticky="ew", pady=(4, 0)
        )
        ttk.Button(export_panel, text="Import Vault", style="Primary.TButton", command=self.import_selected_vault).grid(
            row=12, column=0, sticky="ew", pady=(10, 0)
        )

        self.transfer_status_var = tk.StringVar(value="Create a receive session before exporting.")
        self.transfer_status_label = ttk.Label(
            export_panel,
            textvariable=self.transfer_status_var,
            style="Muted.TLabel",
            wraplength=420,
        )
        self.transfer_status_label.grid(row=13, column=0, sticky="ew", pady=(16, 0))

    def _common_credentials(self):
        owner = self._username(self.owner_entry.get())
        master = self.master_entry.get()
        if not master:
            raise ValueError("Master password is required.")
        return owner, master

    def load_credentials(self):
        def action():
            owner, master = self._common_credentials()
            count = self._populate_credentials(owner, master)
            return f"Loaded {count} credential(s) for {owner}."

        self._run_action("Load vault", action, refresh=False)

    def _populate_credentials(self, owner, master, select_website=None):
        self.credentials = list_credentials(master, owner=owner)
        self.credential_tree.delete(*self.credential_tree.get_children())

        selected_item = None
        for entry in self.credentials:
            item = self.credential_tree.insert("", "end", values=(entry["website"], entry["username"]))
            if entry["website"] == select_website:
                selected_item = item

        if selected_item:
            self.credential_tree.selection_set(selected_item)
            self.credential_tree.focus(selected_item)
            self.credential_tree.see(selected_item)

        return len(self.credentials)

    def on_select_credential(self, _event=None):
        selected = self.credential_tree.selection()
        if not selected:
            return
        website, _username = self.credential_tree.item(selected[0], "values")
        for entry in self.credentials:
            if entry["website"] == website:
                self.selected_website = website
                self._set_entry(self.website_entry, entry["website"])
                self._set_entry(self.username_entry, entry["username"])
                self._set_entry(self.password_entry, entry["password"])
                return

    def _set_entry(self, entry, value):
        entry.delete(0, tk.END)
        entry.insert(0, value)

    def add_selected(self):
        def action():
            owner, master = self._common_credentials()
            website = self.website_entry.get().strip()
            username = self.username_entry.get().strip()
            password = self.password_entry.get()
            if not website or not username or not password:
                raise ValueError("Website, username, and password are required.")
            add_credential(master, website, username, password, owner=owner)
            self.selected_website = website
            self._populate_credentials(owner, master, select_website=website)
            return f"Added credential for {website}."

        self._run_action("Add credential", action)

    def update_selected(self):
        def action():
            owner, master = self._common_credentials()
            website = self.selected_website or self.website_entry.get().strip()
            username = self.username_entry.get().strip()
            password = self.password_entry.get()
            if not website or not username or not password:
                raise ValueError("Select a credential and fill in all fields.")
            update_credential(master, website, username, password, owner=owner)
            self.selected_website = self.website_entry.get().strip()
            self._populate_credentials(owner, master, select_website=self.selected_website)
            return f"Updated credential for {website}."

        self._run_action("Update credential", action)

    def delete_selected(self):
        def action():
            owner, master = self._common_credentials()
            website = self.selected_website or self.website_entry.get().strip()
            if not website:
                raise ValueError("Select a credential to delete.")
            if not messagebox.askyesno("Delete credential", f"Delete credential for {website}?"):
                return "Delete cancelled."
            delete_credential(master, website, owner=owner)
            self.selected_website = None
            self._populate_credentials(owner, master)
            return f"Deleted credential for {website}."

        self._run_action("Delete credential", action)

    def copy_password(self):
        password = self.password_entry.get()
        if not password:
            self._status("No password selected.", ok=False)
            return
        self.clipboard_clear()
        self.clipboard_append(password)
        self._status("Password copied to clipboard.")

    def initialize_keys(self):
        def action():
            owner = self._username(self.signature_owner_entry.get())
            master = self.signature_master_entry.get()
            initialize_signature_keys(owner, master)
            return f"Initialized signature keys for {owner}."

        self._run_action("Initialize signature keys", action)

    def sign_vault(self):
        def action():
            owner = self._username(self.signature_owner_entry.get())
            master = self.signature_master_entry.get()
            sign_vault_file(user_vault_path(owner), owner, master)
            return f"Signed {owner}'s vault."

        self._run_action("Sign vault", action)

    def verify_signature(self):
        def action():
            owner = self._username(self.signature_owner_entry.get())
            vault = load_vault(user_vault_path(owner))
            if verify_vault_for_user(vault, owner):
                return f"{owner}'s vault signature is valid."
            raise ValueError(f"{owner}'s vault signature is invalid.")

        result = self._run_action("Verify signature", action, refresh=False)
        if result:
            messagebox.showinfo("Verify signature", result)

    def create_session(self):
        def action():
            receiver = self._username(self.receiver_entry.get(), default="bob")
            master = self.receiver_master_entry.get()
            if not receiver or not master:
                raise ValueError("Receiver and master password are required.")
            public_path, private_path = create_receive_session(receiver, master)
            self.receiver_entry.set(receiver)
            self.transfer_receiver_entry.set(receiver)
            return f"Created receive session: {public_path}, {private_path}"

        result = self._run_action("Create receive session", action)
        if result:
            self.transfer_status_var.set(result)
            self.transfer_status_label.configure(foreground="#067647")
            messagebox.showinfo("Create receive session", result)

    def export_selected_vault(self):
        def action():
            sender = self._username(self.sender_entry.get())
            receiver = self._username(self.transfer_receiver_entry.get(), default="bob")
            master = self.sender_master_entry.get()
            output_path = self.export_path_entry.get().strip() or DEFAULT_EXPORT_PATH
            if not sender or not receiver or not master:
                raise ValueError("Sender, receiver, and sender master password are required.")
            receiver_session_path = os.path.join("export", f"{receiver}_dh_public.json")
            if not os.path.exists(receiver_session_path):
                raise FileNotFoundError(receiver_session_path)
            self.sender_entry.set(sender)
            self.transfer_receiver_entry.set(receiver)
            export_vault(sender, receiver, master, output_path)
            return f"Exported {sender}'s vault to {output_path}."

        result = self._run_action("Export vault", action, refresh=False)
        if result:
            self.transfer_status_var.set(result)
            self.transfer_status_label.configure(foreground="#067647")
            messagebox.showinfo("Export vault", result)

    def import_selected_vault(self):
        def action():
            receiver = self._username(self.transfer_receiver_entry.get(), default="bob")
            master = self.import_master_entry.get()
            input_path = self.export_path_entry.get().strip() or DEFAULT_EXPORT_PATH
            if not receiver or not master:
                raise ValueError("Receiver and receiver master password are required.")
            self.transfer_receiver_entry.set(receiver)
            count = import_vault(receiver, master, input_path)
            return f"Imported {count} credential(s) into {receiver}'s vault."

        result = self._run_action("Import vault", action)
        if result:
            self.transfer_status_var.set(result)
            self.transfer_status_label.configure(foreground="#067647")
            messagebox.showinfo("Import vault", result)


if __name__ == "__main__":
    app = PasswordManagerUI()
    app.mainloop()
