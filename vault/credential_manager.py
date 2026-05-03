from crypto.hash_utils import derive_key
from vault.vault_manager import load_vault, save_vault, get_credentials, set_credentials, user_vault_path
from vault.signature_manager import require_valid_vault_signature, sign_vault_for_user

def _resolve_vault_path(path, owner):
    return path or user_vault_path(owner)

def add_credential(master_password, website, username, password, path=None, owner="alice"):
    path = _resolve_vault_path(path, owner)
    key = derive_key(master_password)
    vault = load_vault(path)
    require_valid_vault_signature(vault, owner)
    credentials = get_credentials(vault, key)

    credentials.append({
        "website": website,
        "username": username,
        "password": password
    })

    vault = set_credentials(vault, key, credentials)
    vault = sign_vault_for_user(vault, owner, master_password)
    save_vault(vault, path)
    print(f"Credential for '{website}' added.")

def get_credential(master_password, website, path=None, owner="alice"):
    path = _resolve_vault_path(path, owner)
    key = derive_key(master_password)
    vault = load_vault(path)
    require_valid_vault_signature(vault, owner)
    credentials = get_credentials(vault, key)

    for entry in credentials:
        if entry["website"] == website:
            return entry

    print(f"No credential found for '{website}'.")
    return None

def list_credentials(master_password, path=None, owner="alice"):
    path = _resolve_vault_path(path, owner)
    key = derive_key(master_password)
    vault = load_vault(path)
    require_valid_vault_signature(vault, owner)
    return get_credentials(vault, key)

def update_credential(master_password, website, new_username, new_password, path=None, owner="alice"):
    path = _resolve_vault_path(path, owner)
    key = derive_key(master_password)
    vault = load_vault(path)
    require_valid_vault_signature(vault, owner)
    credentials = get_credentials(vault, key)

    for entry in credentials:
        if entry["website"] == website:
            entry["username"] = new_username
            entry["password"] = new_password
            vault = set_credentials(vault, key, credentials)
            vault = sign_vault_for_user(vault, owner, master_password)
            save_vault(vault, path)
            print(f"Credential for '{website}' updated.")
            return

    print(f"No credential found for '{website}'.")

def delete_credential(master_password, website, path=None, owner="alice"):
    path = _resolve_vault_path(path, owner)
    key = derive_key(master_password)
    vault = load_vault(path)
    require_valid_vault_signature(vault, owner)
    credentials = get_credentials(vault, key)

    filtered = [e for e in credentials if e["website"] != website]

    if len(filtered) == len(credentials):
        print(f"No credential found for '{website}'.")
        return

    vault = set_credentials(vault, key, filtered)
    vault = sign_vault_for_user(vault, owner, master_password)
    save_vault(vault, path)
    print(f"Credential for '{website}' deleted.")
