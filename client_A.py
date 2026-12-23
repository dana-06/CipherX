import socket 
import json
import threading
import hmac
import hashlib
import os
from protocol import send_record,create_record,receive_record,validate_record
from aead_integration import aead_encrypt,aead_decrypt
from event_logger import EventLogger
from generate_trace import write_trace

local_host="127.0.0.1"
port=5000
logger=EventLogger(role="Client A")

def derive_key(master_key,session_id,direction):
    data=session_id.encode("utf-8")+direction.encode("ascii")
    return hmac.new(master_key,data,hashlib.sha256).digest()

def create_aad(session_id,sequence_number,direction,record_type="message",filename=None,last=False):
    metadata={
        "session_id":session_id,
        "sequence_number":sequence_number,
        "direction":direction,
        "type":record_type,
        "filename":filename,
        "last":last}
    return json.dumps(metadata,separators=(",",":"),sort_keys=True).encode("utf-8")

def make_nonce(counter):
    return bytes(4)+counter.to_bytes(8,"little")
stop_event = threading.Event()

def receive_message(client):
    global receive_counter
    expected_sequence=1
    received_file=None
    while True:
        try:
            record=receive_record(client)
            if record is None:
                if received_file is not None:
                    print(f"\n[ERROR]:file incomplete, missing from sequence {expected_sequence}")
                    logger.log_event("Connection Lost","FAILED","file incomplete",session_id,expected_sequence,"B_TO_A",new_message=False)
                print("client discconected")
                stop_event.set()
                client.close()                
                break
            logger.log_event("Record Received","SUCCESS","Encrypted record received from Broker",record.get("session_id"),record.get("sequence_number"),record.get("direction"))
            validate_record(record,session_id,expected_sequence,"B_TO_A")
            logger.log_event("Metadata Validation","SUCCESS","Session, sequence and direction are valid",record["session_id"],record["sequence_number"],record["direction"])
            record_type=record["type"]
            filename=record["filename"]
            last=record["last"]
            aad=create_aad(record["session_id"],record["sequence_number"],record["direction"],record_type,filename,last)
            if receive_counter>=2**64:
                raise ValueError(f"\n[ERROR] Nonce counter exhausted")
            nonce=make_nonce(receive_counter)
            tag=bytes.fromhex(record["tag"])
            ciphertext=bytes.fromhex(record["ciphertext"])
            plaintext=aead_decrypt(key_b_to_a,nonce,ciphertext,tag,aad)
            receive_counter+=1
            logger.log_event("Authentication","SUCCESS","Message authentication succeeded",record["session_id"],record["sequence_number"],record["direction"])
            if record_type=="message":
                if received_file is not None:
                    raise ValueError("file interrupt")
                print(f"\n[RECEIVED] sequence{expected_sequence}:{plaintext.decode('utf-8')}")
                logger.log_event("Message Accepted","SUCCESS","Message authenticated and decoded successfully",record["session_id"],record["sequence_number"],record["direction"],message=plaintext.decode("utf-8"))
            elif record_type=="file":
                if filename is not None:
                    if received_file is not None:
                        raise ValueError("another file being received")
                    safe_file=os.path.basename(filename)
                    received_file=open("received"+safe_file,"wb")
                    print(f"\n[RECEIVING FILE]:{safe_file}")
                if received_file is None:
                    raise ValueError("file has no name")
                received_file.write(plaintext)
                logger.log_event("File Chunk Accepted","SUCCESS","File chunk authenticated and written",record["session_id"],record["sequence_number"],record["direction"])
                if last:
                    received_file.close()
                    received_file=None
                    print("[END FILE]")
                    logger.log_event("File Received","SUCCESS","Last chunk received, file closed",record["session_id"],record["sequence_number"],record["direction"])
            else:
                raise ValueError("unknown record type")
            expected_sequence+=1
        except (OSError,KeyError,ValueError,ConnectionError,TypeError) as error:
            print(f"error:{error}")
            print("disconnecting")
            logger.log_event("Record Rejected","FAILED",str(error),session_id,expected_sequence,"B_TO_A")
            stop_event.set()
            client.close()
            break
client=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
client.connect((local_host,port))
print("client_A connected to server")
session_record=receive_record(client)
session_id=session_record["session_id"]
master_key=bytes(range(32))
key_a_to_b=derive_key(master_key,session_id,"A_TO_B")
key_b_to_a=derive_key(master_key,session_id,"B_TO_A")
send_counter=0
receive_counter=0
sequence_number=1
print(f"session {session_id}")
receive_thread=threading.Thread(target=receive_message,args=(client,),daemon=True) # create background thread that handle receive message while main handle sending
receive_thread.start()
while not stop_event.is_set():
    type=input("what do you wanna send message or file (m/f):")
    if type=="m":
        message=input("[YOU]:")
        if stop_event.is_set():
            break
        if message.lower()=="exit":
            break
        aad=create_aad(session_id,sequence_number,"A_TO_B")
        if send_counter>=2**64:
            print(f"\n[ERROR] Nonce counter exhausted")
            stop_event.set()
            break
        nonce=make_nonce(send_counter)
        write_trace(key_a_to_b,1,nonce)
        ciphertext,tag=aead_encrypt(key_a_to_b,nonce,message.encode("utf-8"),aad)
        record=create_record(session_id,sequence_number,"A_TO_B",ciphertext,tag)
        send_record(client,record)
        sequence_number+=1
        send_counter+=1
    elif type=="f":
        record_type="file"
        filename=input("[ENTER FILE NAME]:")
        try:
            with open (filename,"rb") as file:
                data=file.read()
        except FileNotFoundError:
                print("\n[ERROR]file not exist")
                continue
        if len(data)==0:
            chunks=[b""]
        else:
            chunks=[data[i:i+1024] for i in range(0,len(data),1024)]
        for index,chunk in enumerate(chunks):
            if stop_event.is_set():
                break
            last=(index==len(chunks)-1)
            chunk_filename=filename if index==0 else None
            aad=create_aad(session_id,sequence_number,"A_TO_B",record_type,chunk_filename,last)
            if send_counter>=2**64:
                print(f"\n[ERROR] Nonce counter exhausted")
                stop_event.set()
                break
            nonce=make_nonce(send_counter)
            if index==0:
                write_trace(key_a_to_b,1,nonce)
            ciphertext,tag=aead_encrypt(key_a_to_b,nonce,chunk,aad)
            record=create_record(session_id,sequence_number,"A_TO_B",ciphertext,tag,record_type,chunk_filename,last)
            send_record(client,record)
            sequence_number+=1
            send_counter+=1


client.close()

