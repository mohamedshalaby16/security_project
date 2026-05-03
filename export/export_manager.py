
import hashlib
import json
import os  #file paths,checking files,deleting temporary files

from crypto.aes_utils import decrypt, encrypt
from crypto.diffie_hellman import (
    compute_shared_secret,
    generate_dh_keypair,
    load_shared_params,
)
from crypto.hash_utils import derive_key
from crypto import elgamal
from vault.signature_format import build_signature, canonical_json
from vault.signature_manager import (
    load_private_key,
    load_public_key,
    require_valid_vault_signature,
    sign_vault_for_user,
)
from vault.vault_manager import get_credentials, load_vault, save_vault, set_credentials
from vault.vault_manager import user_vault_path


EXPORT_DIR = "export"  #public export files go in export/
DH_SESSION_DIR = "vault"#private temporary DH files go in vault/
DEFAULT_EXPORT_PATH = os.path.join(EXPORT_DIR, "vault_export.json")


def _ensure_directory(path):     #makesure the directory exists before writing files to it
    os.makedirs(path, exist_ok=True)


def _dh_public_session_path(username):
    return os.path.join(EXPORT_DIR, f"{username}_dh_public.json") #file is public and shared with sender


def _dh_private_session_path(username):
    return os.path.join(DH_SESSION_DIR, f"{username}_dh_private.key") #file is private and stays in vault , with the reciever


def cleanup_transfer_files(username=None, export_path=DEFAULT_EXPORT_PATH):
    """
    Delete temporary  transfer files.

    Long-term vault data and ElGamal identity keys are intentionally kept.
    """
    paths = []

    if username:
        paths.extend([
            _dh_public_session_path(username),
            _dh_private_session_path(username),
        ])

    if export_path:
        paths.append(export_path)

    removed = []
    for path in paths:
        if os.path.exists(path):
            os.remove(path)
            removed.append(path)

    return removed  #remove DH session keys and export package after import is complete, but keep vault and identity keys (el gamal keys) for future use


def _hash_data(data):
    return hashlib.sha256(canonical_json(data)).digest() #turn structured data into canonical json , then hashes it


def _sign_data(data, private_key):
    r, s = elgamal.sign(_hash_data(data), private_key)
    return build_signature(r, s)    #sign any json-like(output of hash_data) object using ELGamal


def _read_signature(signature):
    if not signature:
        raise ValueError("Missing signature.")
    if signature.get("algorithm") != "ElGamal":
        raise ValueError("Unsupported signature algorithm.")
    return int(signature["r"]), int(signature["s"])
#bakhod el signature at2kd enaha elgamal and atl3 mnha el r,s


def _verify_data(data, signature, public_key):
    return elgamal.verify(_hash_data(data), _read_signature(signature), public_key)
#bt2kd en el signature btmatch el data w el publickey

def derive_session_key(shared_secret):
    """
    Convert the Diffie-Hellman shared secret into a 32-byte AES key.
    """
    return hashlib.sha256(str(shared_secret).encode()).digest()
#DH btdene rakam , bs AES mhtag 32 byte key


def create_receive_session(receiver, receiver_master_password=None):
    """
    Generate and sign a receiver DH public key for a future vault import.

    The public session file can be shared with the sender. The matching private
    session key stays in the vault folder and is needed by import_vault().
    """
    _ensure_directory(EXPORT_DIR)
    _ensure_directory(DH_SESSION_DIR)

    p, alpha = load_shared_params()
    dh_public_key, dh_private_key = generate_dh_keypair()

    public_session = {
        "receiver": receiver,
        "p": p,
        "alpha": alpha,
        "dh_public_key": dh_public_key,
    }
    public_session["signature"] = _sign_data(
        public_session,
        load_private_key(receiver, receiver_master_password),
    )
    #b3ml sign lel public session b BOB's ElGamal private key

    private_session = {
        "receiver": receiver,
        "p": p,
        "alpha": alpha,
        "dh_private_key": dh_private_key,
        "dh_public_key": dh_public_key,
    }

    public_path = _dh_public_session_path(receiver)
    private_path = _dh_private_session_path(receiver)

    with open(public_path, "w") as f:
        json.dump(public_session, f, indent=2)

    with open(private_path, "w") as f:
        json.dump(private_session, f, indent=2)

    return public_path, private_path


def _load_receiver_session(receiver):
    path = _dh_public_session_path(receiver)
    with open(path, "r") as f:
        session = json.load(f)
        #b2ra el public session file

    signature = session.pop("signature")
    if session.get("receiver") != receiver:
        raise ValueError("Receiver DH public session does not match this user.")
    #bt2kd en el reciever elly fe el session file howa nafs el receiver elly 3ml request

    if not _verify_data(session, signature, load_public_key(receiver)):
        raise ValueError("Receiver DH public key signature verification failed.")
    #bt2kd en el signature btmatch el data w el publickey

    session["signature"] = signature
    return session


def export_vault(  #create secure export package
    sender,
    receiver,
    sender_master_password,
    output_path=DEFAULT_EXPORT_PATH,
    sender_vault_path=None,
):
    """
    Export sender's vault as an encrypted and signed transfer package.
    """
    _ensure_directory(EXPORT_DIR)
    sender_vault_path = sender_vault_path or user_vault_path(sender)

    vault = load_vault(sender_vault_path)
    require_valid_vault_signature(vault, sender)

    sender_key = derive_key(sender_master_password)
    credentials = get_credentials(vault, sender_key)

    receiver_session = _load_receiver_session(receiver)
    p = receiver_session["p"]

    sender_dh_public, sender_dh_private = generate_dh_keypair()
    shared_secret = compute_shared_secret(
        sender_dh_private,
        receiver_session["dh_public_key"],
        p,
    )
    session_key = derive_session_key(shared_secret)

    plaintext = canonical_json(credentials)
    encrypted_payload = encrypt(plaintext, session_key)

    sender_dh = {
        "sender": sender,
        "receiver": receiver,
        "p": p,
        "alpha": receiver_session["alpha"],
        "dh_public_key": sender_dh_public,
    }
    sender_private_key = load_private_key(sender, sender_master_password)
    sender_dh_signature = _sign_data(sender_dh, sender_private_key)

    payload_to_sign = {
        "sender": sender,
        "receiver": receiver,
        "sender_dh": sender_dh,
        "receiver_dh": {
            "receiver": receiver_session["receiver"],
            "p": receiver_session["p"],
            "alpha": receiver_session["alpha"],
            "dh_public_key": receiver_session["dh_public_key"],
        },
        "encrypted_payload": encrypted_payload,
    }
    payload_signature = _sign_data(payload_to_sign, sender_private_key)

    package = {
        "protocol": "SecureVaultExport-v1",
        "sender": sender,
        "receiver": receiver,
        "sender_dh": sender_dh,
        "sender_dh_signature": sender_dh_signature,
        "receiver_dh": payload_to_sign["receiver_dh"],
        "receiver_dh_signature": receiver_session["signature"],
        "encrypted_payload": encrypted_payload,
        "payload_signature": payload_signature,
    }

    with open(output_path, "w") as f:
        json.dump(package, f, indent=2)

    return output_path


def _load_receiver_private_session(receiver):
    path = _dh_private_session_path(receiver)
    with open(path, "r") as f:
        session = json.load(f)

    if session.get("receiver") != receiver:
        raise ValueError("Receiver DH private session does not match this user.")

    return session
#el reciever mhtag el private dh key 3shan yhsb el same shared secret


def import_vault(
    receiver,
    receiver_master_password,
    input_path=DEFAULT_EXPORT_PATH,
    receiver_vault_path=None,
):
    """
    Verify, decrypt, re-encrypt, and sign an imported vault for receiver.
    """
    receiver_vault_path = receiver_vault_path or user_vault_path(receiver)

    with open(input_path, "r") as f:
        package = json.load(f)

    if package.get("protocol") != "SecureVaultExport-v1":
        raise ValueError("Unsupported export protocol.")
    if package.get("receiver") != receiver:
        raise ValueError("Export package is not intended for this receiver.")

    sender = package["sender"]
    if package["sender_dh"].get("sender") != sender:
        raise ValueError("Sender DH block does not match package sender.")
    if package["sender_dh"].get("receiver") != receiver:
        raise ValueError("Sender DH block does not match package receiver.")
    if package["receiver_dh"].get("receiver") != receiver:
        raise ValueError("Receiver DH block does not match package receiver.")
    if package["sender_dh"].get("p") != package["receiver_dh"].get("p"):
        raise ValueError("Sender and receiver DH parameters do not match.")
    if package["sender_dh"].get("alpha") != package["receiver_dh"].get("alpha"):
        raise ValueError("Sender and receiver DH generators do not match.")

    sender_public_key = load_public_key(sender)
    receiver_public_key = load_public_key(receiver)

    if not _verify_data(
        package["receiver_dh"],
        package["receiver_dh_signature"],
        receiver_public_key,
    ):
        raise ValueError("Receiver DH public key signature verification failed.")

    if not _verify_data(
        package["sender_dh"],
        package["sender_dh_signature"],
        sender_public_key,
    ):
        raise ValueError("Sender DH public key signature verification failed.")

    payload_to_verify = {
        "sender": sender,
        "receiver": receiver,
        "sender_dh": package["sender_dh"],
        "receiver_dh": package["receiver_dh"],
        "encrypted_payload": package["encrypted_payload"],
    }
    if not _verify_data(payload_to_verify, package["payload_signature"], sender_public_key):
        raise ValueError("Export payload signature verification failed.")

    private_session = _load_receiver_private_session(receiver)
    if private_session["dh_public_key"] != package["receiver_dh"]["dh_public_key"]:
        raise ValueError("Receiver DH private session does not match the export package.")

    shared_secret = compute_shared_secret(
        private_session["dh_private_key"],
        package["sender_dh"]["dh_public_key"],
        package["sender_dh"]["p"],
    )
    session_key = derive_session_key(shared_secret)
    plaintext = decrypt(package["encrypted_payload"], session_key)
    credentials = json.loads(plaintext.decode())

    receiver_key = derive_key(receiver_master_password)
    vault = set_credentials({"encrypted_vault": None, "signature": None}, receiver_key, credentials)
    vault = sign_vault_for_user(vault, receiver, receiver_master_password)
    save_vault(vault, receiver_vault_path)
    cleanup_transfer_files(receiver, input_path)

    return len(credentials)
