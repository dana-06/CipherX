from protocol import validate_record,create_record,encode_record,receive_record,send_record
from aead_integration import aead_encrypt,aead_decrypt
import os
import unittest
import socket
import subprocess
import sys
import threading
import time
class test_cipher(unittest.TestCase):
    def setUp(self):
        self.record=create_record("session0",1,"A_TO_B",b"hello",b"tag")
    def test_replay(self):
        with self.assertRaises(ValueError):
            validate_record(self.record,"session0",2,"A_TO_B")
    def test_session_id(self):
        with self.assertRaisesRegex(ValueError,"session id"):
            validate_record(self.record,"session2",1,"A_TO_B")
    def test_direction(self):
        with self.assertRaises(ValueError):
            validate_record(self.record,"session0",1,"B_TO_A")
    def test_incomplete_record(self):
        class fake_socket:
            def __init__(self,data):
                self.data=data
            def recv(self,size):
                part=self.data[:size]
                self.data=self.data[size:]
                return part
        encoded_Record=encode_record(self.record)
        incompelte=encoded_Record[:-3]
        sock=fake_socket(incompelte)
        with self.assertRaises(ConnectionError):
            receive_record(sock)
    def test_partial_tcp_reads(self):
        sender,receiver=socket.socketpair()
        def send_slowly():
            for byte in encode_record(self.record):
                sender.send(bytes([byte]))
                time.sleep(0.001)
        thread=threading.Thread(target=send_slowly)
        thread.start()
        self.assertEqual(receive_record(receiver),self.record)
        thread.join()
        sender.close()
        receiver.close()
    def test_cut_connection(self):
        A,B=socket.socketpair()
        A.close()
        self.assertIsNone(receive_record(B))
        B.close()
    def test_reconnect(self):
        broker=subprocess.Popen([sys.executable,"broker.py"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        A=None
        B=None
        A2=None
        B2=None
        def connect():
            for i in range(30):
                try:
                    client=socket.create_connection(("127.0.0.1",5000),timeout=3)
                    return client
                except OSError:
                    time.sleep(0.2)
            raise RuntimeError("broker didn't start")
        try:
            A=connect()
            B=connect()
            session1_a=receive_record(A)
            session1_b=receive_record(B)
            self.assertEqual(session1_a["session_id"],session1_b["session_id"])
            old=session1_a["session_id"]
            A.close()
            B.close()
            time.sleep(1)
            A2=connect()
            B2=connect()
            session2_a=receive_record(A2)
            session2_b=receive_record(B2)
            new=session2_a["session_id"]
            self.assertEqual(new,session2_b["session_id"])
            self.assertNotEqual(old,new)
            key,nonce=os.urandom(32),bytes(12)
            ciphertext,tag=aead_encrypt(key,nonce,b"after reconnect")
            send_record(A2,create_record(new,1,"A_TO_B",ciphertext,tag))
            got=receive_record(B2)
            validate_record(got,new,1,"A_TO_B")
            plain=aead_decrypt(key,nonce,bytes.fromhex(got["ciphertext"]),bytes.fromhex(got["tag"]))
            self.assertEqual(plain,b"after reconnect")
        finally:
            for i in [A,B,A2,B2]:
                if i is not None:
                    i.close()
            broker.terminate()
            broker.wait()
if __name__=="__main__":
    unittest.main()