from vault.credential_manager import (
    add_credential,
    get_credential,
    list_credentials,
    update_credential,
    delete_credential
)
from vault.signature_manager import (
    initialize_signature_keys,
    sign_vault_file,
    verify_vault_for_user
)
from vault.vault_manager import load_vault, user_vault_path
from export.export_manager import (
    cleanup_transfer_files,
    create_receive_session,
    export_vault,
    import_vault
)

def main():
    print("=== Secure Password Manager ===")

    while True:
        print("\n1. Add credential")
        print("2. Get credential")
        print("3. List all credentials")
        print("4. Update credential")
        print("5. Delete credential")
        print("6. Verify vault signature")
        print("7. Sign current vault")
        print("8. Initialize signature keys")
        print("9. Create receive session")
        print("10. Export vault securely")
        print("11. Import vault securely")
        print("12. Exit")

        choice = input("\nChoice: ").strip()

        try:
            if choice == "1":
                owner    = input("Owner username: ").strip() or "alice"
                master   = input("Master password: ")
                website  = input("Website: ")
                username = input("Username: ")
                password = input("Password: ")
                add_credential(master, website, username, password, owner=owner)

            elif choice == "2":
                owner   = input("Owner username: ").strip() or "alice"
                master  = input("Master password: ")
                website = input("Website: ")
                entry   = get_credential(master, website, owner=owner)
                if entry:
                    print(f"\n  Website:  {entry['website']}")
                    print(f"  Username: {entry['username']}")
                    print(f"  Password: {entry['password']}")

            elif choice == "3":
                owner  = input("Owner username: ").strip() or "alice"
                master = input("Master password: ")
                creds  = list_credentials(master, owner=owner)
                if not creds:
                    print("Vault is empty.")
                for i, entry in enumerate(creds, 1):
                    print(f"\n  [{i}] {entry['website']}")
                    print(f"      Username: {entry['username']}")
                    print(f"      Password: {entry['password']}")

            elif choice == "4":
                owner        = input("Owner username: ").strip() or "alice"
                master       = input("Master password: ")
                website      = input("Website to update: ")
                new_username = input("New username: ")
                new_password = input("New password: ")
                update_credential(master, website, new_username, new_password, owner=owner)

            elif choice == "5":
                owner   = input("Owner username: ").strip() or "alice"
                master  = input("Master password: ")
                website = input("Website to delete: ")
                delete_credential(master, website, owner=owner)

            elif choice == "6":
                owner = input("Owner username: ").strip() or "alice"
                vault = load_vault(user_vault_path(owner))
                if verify_vault_for_user(vault, owner):
                    print("Vault signature is valid.")
                else:
                    print("Vault signature is invalid.")

            elif choice == "7":
                owner = input("Owner username: ").strip() or "alice"
                master = input("Master password: ")
                sign_vault_file(user_vault_path(owner), owner, master)
                print("Vault signed successfully.")

            elif choice == "8":
                owner = input("Owner username: ").strip() or "alice"
                master = input("Master password: ")
                initialize_signature_keys(owner, master)

            elif choice == "9":
                receiver = input("Receiver username: ").strip()
                master = input("Receiver master password: ")
                public_path, private_path = create_receive_session(receiver, master)
                print(f"Receive session public file: {public_path}")
                print(f"Receive session private key: {private_path}")

            elif choice == "10":
                sender = input("Sender username: ").strip() or "alice"
                receiver = input("Receiver username: ").strip()
                master = input("Sender master password: ")
                output_path = input("Export output path [export/vault_export.json]: ").strip()
                output_path = output_path or "export/vault_export.json"
                export_vault(sender, receiver, master, output_path)
                print(f"Vault exported securely to: {output_path}")

            elif choice == "11":
                receiver = input("Receiver username: ").strip()
                master = input("Receiver master password: ")
                input_path = input("Export input path [export/vault_export.json]: ").strip()
                input_path = input_path or "export/vault_export.json"
                imported_count = import_vault(receiver, master, input_path)
                print(f"Imported {imported_count} credential(s) into {receiver}'s vault.")

            elif choice == "12":
                owner = input("Clean temporary transfer files for username (blank to skip): ").strip()
                removed = cleanup_transfer_files(owner) if owner else cleanup_transfer_files(username=None)
                if removed:
                    print("Removed temporary transfer files:")
                    for path in removed:
                        print(f"  {path}")
                print("Goodbye!")
                break

            else:
                print("Invalid choice.")

        except ValueError as error:
            print(f"Error: {error}")
        except FileNotFoundError as error:
            print(f"Error: missing key or vault file: {error.filename}")

if __name__ == "__main__":
    main()
