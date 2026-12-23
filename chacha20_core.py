MASK32 = 0xffffffff
def ROL(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK32
def quarter_round(state,a,b,c,d):
    state[a]=(state[b]+state[a])& MASK32 ; state[d]=(ROL(state[d]^state[a],16))
    state[c]=(state[d]+state[c]) & MASK32 ; state[b]=(ROL(state[b]^state[c],12))
    state[a]=(state[b]+state[a]) & MASK32 ; state[d]=(ROL(state[d]^state[a],8))
    state[c]=(state[d]+state[c]) & MASK32 ; state[b]=(ROL(state[b]^state[c],7))

    
def column_rounds(state):
    quarter_round(state, 0, 4, 8, 12)
    quarter_round(state, 1, 5, 9, 13)
    quarter_round(state, 2, 6, 10, 14)
    quarter_round(state, 3, 7, 11, 15)

def diagonal_rounds(state):
    quarter_round(state, 0, 5, 10, 15)
    quarter_round(state, 1, 6, 11, 12)
    quarter_round(state, 2, 7, 8, 13)
    quarter_round(state, 3, 4, 9, 14)


def little_to_int(data):
    number = 0
    power = 1
    for i in range(len(data)):
        number = number + data[i] * power
        power = power * 256
    return number

def int_to_little(number, length):
    result = bytearray()
    for i in range(length):
        byte = number % 256
        result.append(byte)
        number = number // 256
    return bytes(result)

def make_state(key, counter, nonce):
    if len(key) != 32:
        raise ValueError("Invalid key length")
    if len(nonce) != 12:
        raise ValueError("Invalid nonce length")
    if counter < 0 or counter > MASK32:
        raise ValueError("Counter must fit in 32 bits")
    constants = [
        0x61707865,
        0x3320646E,
        0x79622D32,
        0x6B206574
    ]
    key_words = []
    for i in range(0, 32, 4):
        key_words.append(little_to_int(key[i:i+4]))
    nonce_words = []
    for i in range(0, 12, 4):
        nonce_words.append(little_to_int(nonce[i:i+4]))
    state = constants + key_words + [counter] + nonce_words
    return state

def add_step(trace, round_number, operation, state, positions):
    # one entry in the format index.html reads
    trace.append({
        "round": round_number,
        "operation": operation,
        "state": [format(word, "08x") for word in state],
        "positions": list(positions)
    })

def traced_round(state, trace, round_number, name, groups):
    for group in groups:
        quarter_round(state, *group)
        words = ", ".join(str(i) for i in group)
        add_step(trace, round_number, f"{name} quarter round on words {words}", state, group)

def run_20_rounds(state, trace=None):
    copy_state = state.copy()
    columns = [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)]
    diagonals = [(0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]
    for i in range(10):
        if trace is None:
            column_rounds(copy_state)
            diagonal_rounds(copy_state)
        else:
            traced_round(copy_state, trace, 2 * i + 1, "Column", columns)
            traced_round(copy_state, trace, 2 * i + 2, "Diagonal", diagonals)
    return copy_state


def chacha20_function_block(key, counter, nonce, trace=None):
    state = make_state(key, counter, nonce)
    if trace is not None:
        add_step(trace, 0, "Initial state", state, range(16))
    copy_state = run_20_rounds(state, trace)
    final = []
    for i in range(16):
        final.append((state[i] + copy_state[i]) & MASK32)
    if trace is not None:
        add_step(trace, 20, "Add initial state (keystream)", final, range(16))
    output = bytearray()
    for word in final:
        output += int_to_little(word, 4)
    return bytes(output)


def chacha_20_encrypt(key, counter, nonce, plaintext):
    if counter < 0 or counter > MASK32:
        raise ValueError("Counter must fit in 32 bits")
    if len(key) != 32:
        raise ValueError("Invalid key length")
    if len(nonce) != 12:
        raise ValueError("Invalid nonce length")
    number_of_blocks = (len(plaintext) + 63) // 64
    if number_of_blocks > 0:
        if counter + number_of_blocks - 1 > MASK32:
            raise ValueError("ChaCha20 counter overflow")
    cipher_text = bytearray()
    for i in range(0, len(plaintext), 64):
        keystream = chacha20_function_block(
            key,
            counter + i // 64,
            nonce
        )
        cipher_text += bytes(
            d ^ k for d, k in zip(plaintext[i:i+64], keystream)
        )
    return bytes(cipher_text)

def print_state(state, title):
    print("\n" + title)
    for i in range(0, 16, 4):
        row = ""
        for j in range(i, i + 4):
            row += format(state[j], "08x") + " "
        print(row)

def trace_chacha20_rounds(key, counter, nonce):
    state = make_state(key, counter, nonce)
    print_state(state, "Initial State")
    copy_state = state.copy()
    column_rounds(copy_state)
    print_state(copy_state, "After first Column Rounds")
    diagonal_rounds(copy_state)
    print_state(copy_state, "After first Diagonal Rounds")
    final_state = run_20_rounds(state)
    print_state(final_state, "After all 20 rounds")
    return state, final_state



RFC_KEY = bytes(range(32))
RFC_TEXT = (
    b"Ladies and Gentlemen of the class of '99: "
    b"If I could offer you only one tip for the future, "
    b"sunscreen would be it."
)

def test_chacha20_block():
    nonce = bytes([
        0, 0, 0, 9,
        0, 0, 0, 0x4A,
        0, 0, 0, 0
    ])
    expected = (
        "10f1e7e4d13b5915500fdd1fa32071c4"
        "c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2"
        "b5129cd1de164eb9cbd083e8a2503c4e"
    )
    result = chacha20_function_block(RFC_KEY, 1, nonce)
    assert result.hex() == expected
    print("ChaCha20 Block RFC Test: PASSED")
def test_chacha20_trace():
    nonce = bytes([
        0, 0, 0, 9,
        0, 0, 0, 0x4A,
        0, 0, 0, 0
    ])
    initial, final = trace_chacha20_rounds(RFC_KEY, 1, nonce)
    expected_initial = [
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
        0x03020100, 0x07060504, 0x0b0a0908, 0x0f0e0d0c,
        0x13121110, 0x17161514, 0x1b1a1918, 0x1f1e1d1c,
        0x00000001, 0x09000000, 0x4a000000, 0x00000000
    ]
    expected_final = [
        0x837778ab, 0xe238d763, 0xa67ae21e, 0x5950bb2f,
        0xc4f2d0c7, 0xfc62bb2f, 0x8fa018fc, 0x3f5ec7b7,
        0x335271c2, 0xf29489f3, 0xeabda8fc, 0x82e46ebd,
        0xd19c12b4, 0xb04e16de, 0x9e83d0cb, 0x4e3c50a2
    ]
    assert initial == expected_initial
    assert final == expected_final
    print("\nChaCha20 Trace RFC Test: PASSED")
def test_chacha20_encrypt_rfc():
    nonce = bytes([
        0, 0, 0, 0,
        0, 0, 0, 0x4A,
        0, 0, 0, 0
    ])
    expected = (
        "6e2e359a2568f98041ba0728dd0d6981" "e97e7aec1d4360c20a27afccfd9fae0b"
        "f91b65c5524733ab8f593dabcd62b357" "1639d624e65152ab8f530c359f0861d8"
        "07ca0dbf500d6a6156a38e088a22b65e"
        "52bc514d16ccf806818ce91ab7793736"
        "5af90bbf74a35be6b40b8eedf2785e42" "874d"
    )
    result = chacha_20_encrypt(
        RFC_KEY,
        1,
        nonce,
        RFC_TEXT
    )
    assert len(RFC_TEXT) == 114
    assert result.hex() == expected
    assert chacha_20_encrypt(
        RFC_KEY,
        1,
        nonce,
        result
    ) == RFC_TEXT
    print("ChaCha20 Encrypt RFC Test (full + partial block): PASSED")
def test_chacha20_counter():
    nonce = bytes(12)
    block0 = chacha20_function_block(RFC_KEY, 0, nonce)
    block1 = chacha20_function_block(RFC_KEY, 1, nonce)
    block2 = chacha20_function_block(RFC_KEY, 2, nonce)
    assert block0 != block1
    assert block1 != block2
    keystream = chacha_20_encrypt(RFC_KEY, 1, nonce, bytes(128))
    assert keystream == block1 + block2
    try:
        chacha20_function_block(RFC_KEY, 2**32, nonce)
        assert False, "should have raised ValueError"
    except ValueError:
        pass
    print("ChaCha20 counter test : PASSED")

def test_column_and_diagonal_rounds():
    # RFC 8439 section 2.1.1 quarter round vector, placed in one group at a time
    before = [0x11111111, 0x01020304, 0x9b8d6f43, 0x01234567]
    after = [0xea2a92f4, 0xcb1cf8ce, 0x4581472e, 0x5881c4bb]
    columns = [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)]
    diagonals = [(0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]
    for rounds, groups in ((column_rounds, columns), (diagonal_rounds, diagonals)):
        for group in groups:
            state, expected = [0] * 16, [0] * 16
            for i, x, y in zip(group, before, after):
                state[i], expected[i] = x, y
            rounds(state)
            assert state == expected
    print("Column and diagonal rounds test: PASSED")

if __name__ == "__main__":
    test_column_and_diagonal_rounds()
    test_chacha20_block()
    test_chacha20_encrypt_rfc()
    test_chacha20_trace()
    test_chacha20_counter()