"""
Diffie-Hellman Key Exchange
Used for key exchange between users
"""

import random
import json
import os
import secrets


__all__ = ["load_shared_params", "generate_dh_keypair", "compute_shared_secret", "is_prime", "generate_prime", "find_primitive_root"]


def is_prime(n, k=10):
    """check if prime using miller-rabin"""
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False
    
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        
        if x == 1 or x == n - 1:
            continue
            
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    
    return True


def generate_prime(bits=256):
    """generate random prime"""
    while True:
        p = random.getrandbits(bits)
        p |= (1 << bits - 1) | 1
        
        if is_prime(p):
            return p


def find_primitive_root(p):
    """find primitive root modulo p"""
    if p == 2:
        return 1
    
    factors = []
    n = p - 1
    d = 2
    while d * d <= n:
        print(f"Checking factor: {d} for p-1: {n}")
        if n % d == 0:
            factors.append(d)
            while n % d == 0:
                n //= d
        d += 1
    if n > 1:
        factors.append(n)
    
    for g in range(2, p):
        is_primitive = True
        for factor in factors:
            if pow(g, (p - 1) // factor, p) == 1:
                is_primitive = False
                break
        if is_primitive:
            return g
    
    return None


def load_shared_params(config_path="config.json"):
    """load p and alpha from config or generate new ones"""
    if os.path.exists(config_path):
        with open(config_path, "r") as f:
            content = f.read().strip()
            if content:
                config = json.loads(content)
                if "p" in config and "alpha" in config:
                    return config["p"], config["alpha"]
    
    # generate new params
    p = generate_prime(32)
    alpha = find_primitive_root(p)
    
    with open(config_path, "w") as f:
        json.dump({"p": p, "alpha": alpha}, f)
    
    return p, alpha


def generate_dh_keypair():
    """
    generate diffie-hellman key pair
    returns (public_key, private_key)
    """
    p, alpha = load_shared_params()
    
    private_key = secrets.randbelow(p - 3) + 2
    public_key = pow(alpha, private_key, p)
    
    return public_key, private_key


def compute_shared_secret(my_private, other_public, p):
    """compute shared secret"""
    return pow(other_public, my_private, p)


if __name__ == "__main__":
    # test
    pub, priv = generate_dh_keypair()
    print(f"Public: {pub}")
    print(f"Private: {priv}")
