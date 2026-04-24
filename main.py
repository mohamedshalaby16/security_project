from vault.credential_manager import (
    add_credential,
    get_credential,
    list_credentials,
    update_credential,
    delete_credential
)

def main():
    print("=== Secure Password Manager ===")

    while True:
        print("\n1. Add credential")
        print("2. Get credential")
        print("3. List all credentials")
        print("4. Update credential")
        print("5. Delete credential")
        print("6. Exit")

        choice = input("\nChoice: ").strip()

        if choice == "1":
            master   = input("Master password: ")
            website  = input("Website: ")
            username = input("Username: ")
            password = input("Password: ")
            add_credential(master, website, username, password)

        elif choice == "2":
            master  = input("Master password: ")
            website = input("Website: ")
            entry   = get_credential(master, website)
            if entry:
                print(f"\n  Website:  {entry['website']}")
                print(f"  Username: {entry['username']}")
                print(f"  Password: {entry['password']}")

        elif choice == "3":
            master = input("Master password: ")
            creds  = list_credentials(master)
            if not creds:
                print("Vault is empty.")
            for i, entry in enumerate(creds, 1):
                print(f"\n  [{i}] {entry['website']}")
                print(f"      Username: {entry['username']}")
                print(f"      Password: {entry['password']}")

        elif choice == "4":
            master       = input("Master password: ")
            website      = input("Website to update: ")
            new_username = input("New username: ")
            new_password = input("New password: ")
            update_credential(master, website, new_username, new_password)

        elif choice == "5":
            master  = input("Master password: ")
            website = input("Website to delete: ")
            delete_credential(master, website)

        elif choice == "6":
            print("Goodbye!")
            break

        else:
            print("Invalid choice.")

if __name__ == "__main__":
    main()
