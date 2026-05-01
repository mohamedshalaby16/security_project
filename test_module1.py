from crypto.elgamal import initialize_user

# Initialize user with username
public_key, private_key = initialize_user("alice")

print("\n=== OUTPUTS ===")
print(f"Public Key: {public_key}")
print(f"Private Key: {private_key}")