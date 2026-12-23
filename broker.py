import socket 
import threading
import secrets
from protocol import receive_record,send_record,encode_record
from event_logger import EventLogger
local_host="127.0.0.1" 
port =5000
clients={}
pair_ended=threading.Event() # makes server know if client is disconnected
logger=EventLogger(role="Broker")
def handle_client(connection,name):
    print(f"{name} is connected")
    while True:
        try:
            record=receive_record(connection)
            if record is None:
                break
            logger.log_event("Record Received","SUCCESS",f"Encrypted record received from {name}",record.get("session_id"),record.get("sequence_number"),record.get("direction"))
            print(f"{name} send record {record['sequence_number']}")
            for name2,connection2 in list(clients.items()):
                if name2!=name:
                    send_record(connection2,record)
                    logger.log_event("Record Forwarded","SUCCESS",f"Record forwarded to {name2}",record.get("session_id"),record.get("sequence_number"),record.get("direction"))
        except (OSError,ConnectionError,ValueError,KeyError) as error:
            logger.log_event("Record Processing","FAILED",str(error))
            print(f"{name} has error {error}")
            break
    print(f"{name} is disconnected")
    pair_ended.set()
    connection.close()
server=socket.socket(socket.AF_INET,socket.SOCK_STREAM) #make server tcp and ipv4
server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1) #make server reuse same address after restarting
server.bind((local_host,port)) #assign ip address , port to server
server.listen(2)# make server ready to accept tcp connection and pending 2 in queue limit
print("server is waiting ")
try:
    while True:
        clients.clear()#remove prevouis pair before accept new ones
        pair_ended.clear()
        threads=[]
        for name in ["client_A","client_B"]: #here we assign socket and ip address for every client
            connection,address=server.accept()
            clients[name]=connection
            print(f"{name} connect from {address}")
        logger.clear()#new session starts with an empty log
        session_id=secrets.token_hex(16)
        for connection in clients.values():
            send_record(connection,{"type":"session","session_id":session_id})
        print(f"new session id {session_id}")
        for name,connection in clients.items(): # create separate thread for every client
            thread=threading.Thread(target=handle_client,args=(connection,name),daemon=True)
            thread.start()
            threads.append(thread)
        print("both clients connected")
        pair_ended.wait()# wait until one client is disconnected
        print("current session ended")
        for connection in list(clients.values()): #close both connection
            connection.close()
        for thread in threads:#wait until both threads finish
            thread.join()
        clients.clear()

except KeyboardInterrupt:
    print("server shut down")
    server.close()
