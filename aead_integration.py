from chacha20_core import chacha20_function_block, chacha_20_encrypt, int_to_little
from poly1305_core import poly1305_mac

def pad16(data):
    length = len(data)
    padding_length = (16 - (length % 16)) % 16
    padding = bytes([0] * padding_length)
    return padding

def aead_encrypt(key, nonce, plaintext, aad=b""):
    chacha_block = chacha20_function_block(key, 0, nonce)
    otk = chacha_block[:32]
    ciphertext = chacha_20_encrypt(
        key,
        1,
        nonce,
        plaintext
    )

    mac_data = aad + pad16(aad)
    mac_data = mac_data + ciphertext + pad16(ciphertext)
    aad_length = int_to_little(len(aad), 8)
    ciphertext_length = int_to_little(len(ciphertext), 8)
    mac_data = mac_data + aad_length + ciphertext_length

    tag = poly1305_mac(mac_data, otk)

    return ciphertext, tag

def aead_decrypt(key, nonce, ciphertext, tag, aad=b""):
    if len(key) != 32:
        raise ValueError("Invalid key length")
    if len(nonce) != 12:
        raise ValueError("Invalid nonce length")
    if len(tag) != 16:
        raise ValueError("Invalid tag length")

    chacha_block = chacha20_function_block(key, 0, nonce)
    otk = chacha_block[:32]

    mac_data = aad + pad16(aad)
    mac_data = mac_data + ciphertext + pad16(ciphertext)
    aad_length = int_to_little(len(aad), 8)
    ciphertext_length = int_to_little(len(ciphertext), 8)
    mac_data = mac_data + aad_length + ciphertext_length

    calculated_tag = poly1305_mac(mac_data, otk)
    difference = 0

    for i in range(16):
        difference = difference | (calculated_tag[i] ^ tag[i])

    if difference != 0:
        raise ValueError("Authentication failed")

    plaintext = chacha_20_encrypt( key,1,nonce,ciphertext)

    return plaintext

MAX_MESSAGES = 2**64 - 1

def make_nonce(session_id, counter):
    """Create a 12-byte nonce: 4-byte session ID + 8-byte counter."""
    if len(session_id) != 4:
        raise ValueError("Session ID must be exactly 4 bytes")

    if counter < 0 or counter >= MAX_MESSAGES:
        raise ValueError("Message counter is out of range")
    return session_id + int_to_little(counter, 8)

class Session:

    def __init__(self, send_key, receive_key, session_id,
                 max_messages=MAX_MESSAGES):
        if len(send_key) != 32 or len(receive_key) != 32:
            raise ValueError("Keys must be 32 bytes")

        if send_key == receive_key:
            raise ValueError("Send and receive keys must be different")

        if len(session_id) != 4:
            raise ValueError("Session ID must be exactly 4 bytes")

        if not isinstance(max_messages, int) or isinstance(max_messages, bool):
            raise ValueError("max_messages must be an integer")

        if max_messages < 1 or max_messages > MAX_MESSAGES:
            raise ValueError("Invalid max_messages")

        self.send_key = send_key
        self.receive_key = receive_key
        self.session_id = session_id
        self.max_messages = max_messages

        self.send_counter = 0
        self.receive_counter = 0

    def send(self, plaintext, aad=b""):

        if self.send_counter >= self.max_messages:
            raise ValueError("Session finished: send counter exhausted")
        nonce = make_nonce(self.session_id, self.send_counter)

        ciphertext, tag = aead_encrypt( self.send_key, nonce, plaintext, aad)
        self.send_counter += 1

        return ciphertext, tag

    def receive(self, ciphertext, tag, aad=b""):

        if self.receive_counter >= self.max_messages:
            raise ValueError("Session finished: receive counter exhausted")

        nonce = make_nonce(self.session_id, self.receive_counter)
        plaintext = aead_decrypt( self.receive_key, nonce,  ciphertext,  tag, aad )
        self.receive_counter += 1
        return plaintext

RFC_TEXT = (
    b"Ladies and Gentlemen of the class of '99: "
    b"If I could offer you only one tip for the future, "
    b"sunscreen would be it.")

def test_aead_rfc():

    key = bytes(range(0x80, 0xa0))

    nonce = bytes([
        0x07, 0, 0, 0,
        0x40, 0x41, 0x42, 0x43,
        0x44, 0x45, 0x46, 0x47
    ])

    aad = bytes([
        0x50, 0x51, 0x52, 0x53,
        0xc0, 0xc1, 0xc2, 0xc3,
        0xc4, 0xc5, 0xc6, 0xc7
    ])

    ciphertext, tag = aead_encrypt(key, nonce, RFC_TEXT, aad)

    expected_ciphertext = bytes.fromhex(
        "d31a8d34648e60db7b86afbc53ef7ec2"
        "a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b"
        "1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58"
        "fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b"
        "6116"
    )

    assert ciphertext == expected_ciphertext
    assert tag.hex() == "1ae10b594f09e26a7e902ecbd0600691"
    assert aead_decrypt(key, nonce, ciphertext, tag, aad) == RFC_TEXT

    print("AEAD Full RFC Vector: PASSED")

def test_aead_rejects_modified_data():

    key = bytes(range(32))
    nonce = bytes(12)
    plaintext = b"Hello, this is a secure message"
    aad = b"Message metadata"

    ciphertext, tag = aead_encrypt(key, nonce, plaintext, aad)

    try:
        aead_decrypt(key, nonce, ciphertext, tag, b"Changed metadata")
        assert False, "Modified AAD was accepted"
    except ValueError:
        print("Modified AAD Rejection: PASSED")

    changed_tag = bytearray(tag)
    changed_tag[0] ^= 1

    try:
        aead_decrypt(key, nonce, ciphertext, bytes(changed_tag), aad)
        assert False, "Modified tag was accepted"
    except ValueError:
        print("Modified Tag Rejection: PASSED")


if __name__ == "__main__":

    test_aead_rfc()
    test_aead_rejects_modified_data()
