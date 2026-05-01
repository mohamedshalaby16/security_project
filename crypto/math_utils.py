
def extended_gcd(a, b):
    if b == 0:
        return a, 1, 0

    gcd_value, x1, y1 = extended_gcd(b, a % b)
    x = y1
    y = x1 - (a // b) * y1
    return gcd_value, x, y


def mod_inverse(a, modulus):
    gcd_value, x, _ = extended_gcd(a, modulus)

    if gcd_value != 1:
        raise ValueError("Modular inverse does not exist.")

    return x % modulus
