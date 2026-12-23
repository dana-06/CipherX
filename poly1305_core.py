from chacha20_core import little_to_int, int_to_little
def poly1305_mac(message, key):
    if len(key) != 32:
        raise ValueError("Poly1305 key must be 32 bytes")
    r_bytes = key[:16]
    s_bytes = key[16:32]
    r = little_to_int(r_bytes)
    s = little_to_int(s_bytes)
    r = r & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    p = (2**130) - 5
    a = 0
    for i in range(0, len(message), 16):
        block = message[i:i+16]
        n = little_to_int(block)
        n = n + (2**(8 * len(block)))
        a = a + n
        a = a * r
        a = a % p
    tag = a + s
    tag = tag % (2**128)
    return int_to_little(tag, 16)


def test_poly1305():
    key = bytes([
        0x85, 0xD6, 0xBE, 0x78,
        0x57, 0x55, 0x6D, 0x33,
        0x7F, 0x44, 0x52, 0xFE,
        0x42, 0xD5, 0x06, 0xA8,
        0x01, 0x03, 0x80, 0x8A,
        0xFB, 0x0D, 0xB2, 0xFD,
        0x4A, 0xBF, 0xF6, 0xAF,
        0x41, 0x49, 0xF5, 0x1B
    ])
    message = b"Cryptographic Forum Research Group"
    result = poly1305_mac(message, key)
    assert result.hex() == "a8061dc1305136c6c22b8baf0c0127a9"
    print("Poly1305 RFC Test: PASSED")


def test_poly1305_empty_message():
    key = bytes(range(32))
    assert poly1305_mac(b"", key) == key[16:32]
    print("Poly1305 Empty Message Test: PASSED")
def test_poly1305_block_sizes():
    key = bytes([2]) + bytes(31)
    assert poly1305_mac(
        bytes([0xff] * 16),
        key
    ) == bytes([3]) + bytes(15)
    key = bytes([2]) + bytes(15) + bytes([0xff] * 16)
    message = bytes([2]) + bytes(15)
    assert poly1305_mac(
        message,
        key
    ) == bytes([3]) + bytes(15)
    key = bytes([1]) + bytes(31)
    assert poly1305_mac(
        bytes([1]),
        key
    ) == int_to_little(1 + 256, 16)
    print("Poly1305 Block Sizes Test (16 bytes + partial): PASSED")



def test_poly1305_clamp():
    s = bytes(range(16))
    clamped_r = int_to_little(
        0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF,
        16)
    message = b"clamp test message"
    tag1 = poly1305_mac(
        message,
        bytes([0xff] * 16) + s )
    tag2 = poly1305_mac(
        message,
        clamped_r + s  )
    assert tag1 == tag2
    r_bytes = bytes(4) + bytes([0x03]) + bytes(11)
    tag3 = poly1305_mac(
        message,
        r_bytes + s )
    assert tag3 == s
    print("Poly1305 Clamp Test: PASSED")

    
if __name__ == "__main__":
    test_poly1305()
    test_poly1305_empty_message()
    test_poly1305_block_sizes()
    test_poly1305_clamp()