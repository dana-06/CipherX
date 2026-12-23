import json,struct

def create_record(session_id,sequence_number,direction,ciphertext,tag,record_type="message",filename=None,last=False):
    record={
        "version":1,
        "session_id":session_id,
        "sequence_number":sequence_number,
        "direction":direction,
        "ciphertext":ciphertext.hex(),            
        "tag":tag.hex(),
        "type":record_type,
        "filename":filename,
        "last":last
    }
    return record

def encode_record(record):
    data=json.dumps(record).encode("utf-8") # json take dictinory and convert it into json format then encode it to bytes
    return struct.pack("!I",len(data))+data # send record lenght as 4 byte as header  then record
def receive_exact(sock,size):
    data=b""
    while len(data)<size:
        part=sock.recv(size-len(data)) #receive remaining bytes b. tcp send data in multiple parts
        if not part:
            return None
        data+=part
    return data
def receive_record(sock):
    header=receive_exact(sock,4)
    if header is None:
        return None
    lenght=struct.unpack("!I",header)[0]
    if lenght>1_000_000:
        raise ValueError("too larg data")
    data=receive_exact(sock,lenght)
    if data is None:
        raise ConnectionError("incomplete record")
    return json.loads(data.decode("utf-8")) # return it back to dictionary and decode it back to string
def send_record(sock,record):
    data=encode_record(record)
    sock.sendall(data)
def validate_record(record,session_id,sequence_number,direction):
    if record["session_id"]!=session_id:
        raise ValueError("\n[ERROR]:invalid session id")
    if record["version"]!=1:
        raise ValueError("\n[ERROR]:invalid version")
    if record["sequence_number"]!=sequence_number:
        raise ValueError("\n[ERROR]:invalid sequnce number")
    if record["direction"]!=direction:
        raise ValueError("\n[ERROR]:invalid direction")
    