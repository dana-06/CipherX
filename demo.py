import os
import socket
import struct
import subprocess
import sys
import time

from protocol import receive_record, send_record, encode_record

# ===== CHANGE ONLY HERE =====
MESSAGE_LENGTH = 10   # number of characters in the message
LENGTH_CHANGE = 10 # how much we lie about the record length (cases 2 and 3)
PIECE_SIZE = 7        # number of bytes in each TCP piece
# ============================

# work inside the folder of this file
os.chdir(os.path.dirname(os.path.abspath(__file__)))

# a lock left by a killed process would delay the next run
LOCK = os.path.join("visualizer", "communication_trace.json.lock")


# start a python file and be able to write to it and read from it
def start_file(name):
    return subprocess.Popen(
        [sys.executable, "-u", name],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True
    )


# change the record to make it damaged
def damage(data, case):
    header = data[:4]      # first 4 bytes = the length
    body = data[4:]        # the rest = the record
    length = len(body)

    if case == 2:
        header = struct.pack("!I", length + LENGTH_CHANGE)
    if case == 3:
        header = struct.pack("!I", length - LENGTH_CHANGE)
    if case == 4:
        header = struct.pack("!I", 2000000)
    if case == 5:
        half = length // 2
        body = body[half:] + body[:half]
    if case == 6:
        body = body[:length // 2]

    return header + body


# try one case
def run_case(server, case):
    if os.path.exists(LOCK):
        os.remove(LOCK)
    message = "a" * MESSAGE_LENGTH

    # start the two clients, this script works as the broker
    client_a = start_file("client_A.py")
    connection_a, address = server.accept()
    client_b = start_file("client_B.py")
    connection_b, address = server.accept()

    session = {"type": "session", "session_id": "demo"}
    send_record(connection_a, session)
    send_record(connection_b, session)

    # write a message in client A
    client_a.stdin.write("m\n" + message + "\n")
    client_a.stdin.flush()

    # take the record from A, damage it, send it to B
    record = receive_record(connection_a)
    data = damage(encode_record(record), case)

    try:
        # send it in small pieces
        for i in range(0, len(data), PIECE_SIZE):
            connection_b.sendall(data[i:i+PIECE_SIZE])
            time.sleep(0.002)
        connection_b.shutdown(socket.SHUT_WR)
    except OSError:
        pass   # B already rejected it and closed

    # wait, then read what B printed
    time.sleep(2)
    client_a.kill()
    client_b.kill()
    output = client_b.communicate()[0]
    client_a.communicate()

    connection_a.close()
    connection_b.close()
    return output


# 1) test vectors
print("=== Test vectors ===")
for name in ["chacha20_core", "poly1305_core", "aead_integration"]:
    result = subprocess.run(
        [sys.executable, name + ".py"],
        capture_output=True
    )
    if result.returncode == 0:
        print(name, "PASSED")
    else:
        print(name, "FAILED")


# 2) end to end
print("\n=== End to end ===")
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", 5000))
server.listen(2)

names = [
    "valid record",
    "length too long",
    "length too short",
    "length above the limit",
    "pieces in wrong order",
    "record cut in the middle"
]

all_passed = True

for case in range(1, 7):
    output = run_case(server, case)
    print("\n", case, names[case - 1])

    # print only the important line
    for line in output.splitlines():
        if "[RECEIVED]" in line or "error" in line.lower():
            print(line)

    accepted = "[RECEIVED]" in output

    if case == 1 and accepted:
        print("ACCEPTED (OK)")
    elif case != 1 and not accepted and "error" in output.lower():
        print("REJECTED (OK)")
    else:
        print("WRONG")
        all_passed = False

server.close()

if all_passed:
    print("\nALL CASES PASSED")
else:
    print("\nSOME CASES FAILED")


# 3) measurements
import statistics
import threading
from chacha20_core import chacha_20_encrypt
from poly1305_core import poly1305_mac
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

WARMUP = 5      # runs that we do not count
SAMPLES = 30    # runs that we count
KEY = bytes(32)
NONCE = bytes(12)


def encrypt_time(data):
    start = time.perf_counter()
    chacha_20_encrypt(KEY, 1, NONCE, data)
    return (time.perf_counter() - start) * 1000


def mac_time(data):
    start = time.perf_counter()
    poly1305_mac(data, KEY)
    return (time.perf_counter() - start) * 1000


def reference_time(data):
    start = time.perf_counter()
    ChaCha20Poly1305(KEY).encrypt(NONCE, data, None)
    return (time.perf_counter() - start) * 1000


# read all the data from a socket
def read_all(sock, size):
    total = 0
    while total < size:
        total += len(sock.recv(65536))


def write_time(data):
    sender, receiver = socket.socketpair()
    thread = threading.Thread(target=read_all, args=(receiver, len(data)))
    thread.start()
    start = time.perf_counter()
    sender.sendall(data)
    result = (time.perf_counter() - start) * 1000
    thread.join()
    sender.close()
    receiver.close()
    return result


def read_time(data):
    sender, receiver = socket.socketpair()
    thread = threading.Thread(target=sender.sendall, args=(data,))
    thread.start()
    start = time.perf_counter()
    read_all(receiver, len(data))
    result = (time.perf_counter() - start) * 1000
    thread.join()
    sender.close()
    receiver.close()
    return result


def run_measurements():
    sizes = [64, 1024, 64 * 1024, 1024 * 1024]
    tests = [
        ("encryption", encrypt_time),
        ("mac", mac_time),
        ("write", write_time),
        ("read", read_time),
        ("reference library", reference_time)
    ]

    file = open("demo_measurements.csv", "w")
    file.write("operation,bytes,samples,median_ms,p95_ms,MiB_per_second\n")

    for size in sizes:
        data = os.urandom(size)
        for name, test in tests:
            for i in range(WARMUP):
                test(data)

            times = []
            for i in range(SAMPLES):
                times.append(test(data))

            times.sort()
            median = statistics.median(times)
            p95 = times[int(len(times) * 0.95)]
            speed = (size / 1024 / 1024) / (median / 1000)

            print(name, size, "bytes | median", round(median, 3),
                  "ms | p95", round(p95, 3), "ms |", round(speed, 2), "MiB/s")
            file.write(f"{name},{size},{SAMPLES},{median},{p95},{speed}\n")

    file.close()
    print("Saved in demo_measurements.csv")


answer = input("\nRun measurements? (y/n): ")
if answer == "y":
    run_measurements()
