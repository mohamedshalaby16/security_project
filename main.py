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
from vault.vault_manager import load_vault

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
        print("9. Exit")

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
                vault = load_vault()
                if verify_vault_for_user(vault, owner):
                    print("Vault signature is valid.")
                else:
                    print("Vault signature is invalid.")

            elif choice == "7":
                owner = input("Owner username: ").strip() or "alice"
                sign_vault_file("data/vault.json", owner)
                print("Vault signed successfully.")

            elif choice == "8":
                owner = input("Owner username: ").strip() or "alice"
                initialize_signature_keys(owner)

            elif choice == "9":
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
