import urllib.request
import json
import time

BASE_URL = "http://cbc-ctf.westeurope.azurecontainer.io:5000"
ORACLE_URL = BASE_URL + "/oracle"

CIPHERTEXT_HEX = (
    "b248f0e8f4e3548b995d2215f54b72bd"
    "5d3b211b522b7a5ea25c5763e7425447"
    "e440e4d85933807e1385d11cd1959975"
)

BLOCK_SIZE = 16
oracle_cache = {}


def oracle(ciphertext_hex: str) -> bool:
    if ciphertext_hex in oracle_cache:
        return oracle_cache[ciphertext_hex]

    payload = json.dumps({"ciphertext_hex": ciphertext_hex}).encode("utf-8")

    for attempt in range(5):
        try:
            req = urllib.request.Request(
                ORACLE_URL,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=20) as resp:
                result = json.loads(resp.read().decode("utf-8"))
                is_valid = bool(result["valid_padding"])
                oracle_cache[ciphertext_hex] = is_valid
                time.sleep(0.3)  # small delay after every successful request
                return is_valid

        except Exception as e:
            print(f"  Attempt {attempt + 1}/5 failed ({e}), retrying in 3s...")
            time.sleep(3)

    raise Exception("Oracle failed after 5 attempts.")


def split_blocks(data: bytes, block_size: int = 16):
    return [data[i:i + block_size] for i in range(0, len(data), block_size)]


def remove_pkcs7_padding(data: bytes) -> bytes:
    if not data:
        return data
    pad_len = data[-1]
    if pad_len < 1 or pad_len > BLOCK_SIZE:
        return data
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        return data
    return data[:-pad_len]


def printable_byte(value: int) -> str:
    return chr(value) if 32 <= value <= 126 else "."


def decrypt_block(blocks, target_index: int) -> bytes:
    previous_block_original = blocks[target_index - 1]
    current_block = blocks[target_index]

    intermediate = bytearray(BLOCK_SIZE)
    plaintext = bytearray(BLOCK_SIZE)

    print(f"\nDecrypting block P{target_index}...")

    for byte_position in range(BLOCK_SIZE - 1, -1, -1):
        padding_value = BLOCK_SIZE - byte_position
        modified_previous = bytearray(previous_block_original)

        for j in range(byte_position + 1, BLOCK_SIZE):
            modified_previous[j] = intermediate[j] ^ padding_value

        found = False

        for guess in range(256):
            modified_previous[byte_position] = guess

            test_blocks = (
                blocks[:target_index - 1]
                + [bytes(modified_previous)]
                + [current_block]
            )

            test_hex = b"".join(test_blocks).hex()

            if oracle(test_hex):
                # False-positive check for 0x01 padding
                if padding_value == 1 and byte_position > 0:
                    check = bytearray(modified_previous)
                    check[byte_position - 1] ^= 1
                    check_blocks = (
                        blocks[:target_index - 1]
                        + [bytes(check)]
                        + [current_block]
                    )
                    if not oracle(b"".join(check_blocks).hex()):
                        continue

                intermediate[byte_position] = guess ^ padding_value
                plaintext[byte_position] = (
                    intermediate[byte_position] ^ previous_block_original[byte_position]
                )

                print(
                    f"  Byte {byte_position:02d}: "
                    f"0x{plaintext[byte_position]:02x} "
                    f"({printable_byte(plaintext[byte_position])})"
                )
                found = True
                break

        if not found:
            raise Exception(f"Could not find byte at position {byte_position}")

    print(f"  P{target_index}: {plaintext.decode(errors='replace')}")
    return bytes(plaintext)


def main():
    ciphertext = bytes.fromhex(CIPHERTEXT_HEX)
    blocks = split_blocks(ciphertext, BLOCK_SIZE)

    print("Blocks:")
    for i, block in enumerate(blocks):
        print(f"  {'IV' if i == 0 else f'C{i}'}: {block.hex()}")

    print("\nTesting oracle...")
    assert oracle(CIPHERTEXT_HEX) == True
    bad = bytearray(ciphertext)
    bad[-1] ^= 1
    assert oracle(bad.hex()) == False
    print("Oracle working correctly!\n")

    recovered = b""
    for target_index in range(1, len(blocks)):
        recovered += decrypt_block(blocks, target_index)

    unpadded = remove_pkcs7_padding(recovered)

    print("\n==========================================")
    print("Recovered flag:")
    print(unpadded.decode(errors="replace"))
    print("==========================================")


if __name__ == "__main__":
    main()