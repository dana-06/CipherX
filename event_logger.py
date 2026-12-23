import json
import os
import threading
import time
from datetime import datetime, timezone

from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent

EVENT_FILE = PROJECT_DIR / "visualizer" / "communication_trace.json"


class EventLogger:

    def __init__(self, filename=EVENT_FILE, role="System"):
        self.filename = str(Path(filename).resolve())
        self.role = role
        self.lock = threading.Lock()

        os.makedirs(os.path.dirname(self.filename), exist_ok=True)

        # create the file with an empty list if it does not exist yet
        if not os.path.exists(self.filename):
            self.save([])

        print(f"[LOG] {self.role} writes events to: {os.path.abspath(self.filename)}")

    # broker, client A and client B are separate processes writing the same file,
    # so a lock FILE makes them take turns (a thread lock only works inside one process)
    def acquire(self):
        lockfile = self.filename + ".lock"
        start = time.time()
        while True:
            try:
                os.close(os.open(lockfile, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
                return
            except FileExistsError:
                if time.time() - start > 5:
                    os.remove(lockfile)   # left over from a crashed process
                time.sleep(0.01)

    def release(self):
        try:
            os.remove(self.filename + ".lock")
        except OSError:
            pass

    def load(self):
        try:
            with open(self.filename, "r") as file:
                return json.load(file)
        except (FileNotFoundError, json.JSONDecodeError):
            return []

    def save(self, events):
        with open(self.filename, "w") as file:
            json.dump(events, file, indent=4)

    def clear(self):
        # start a fresh log so the page only shows the current session
        with self.lock:
            self.acquire()
            try:
                self.save([])
            finally:
                self.release()

    # One "message" = one (session, sequence, direction) triple.
    # Broker, Client A and Client B all log the same triple for the same message,
    # so when the triple changes, a NEW message has arrived and the old log is dropped.
    @staticmethod
    def message_key(entry):
        if entry.get("sequence_number") is None:
            return None          # errors without a sequence do not start a message
        return (entry.get("session_id"),
                entry.get("sequence_number"),
                entry.get("direction"))

    def log_event(self, event, status, details="",
                  session_id=None, sequence_number=None,
                  direction=None, new_message=None,
                  message=None):

        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "role": self.role,
            "event": event,
            "status": status,
            "details": details,
            "session_id": session_id,
            "sequence_number": sequence_number,
            "direction": direction,
            "message": message      # decoded text of the message (optional)
        }

        with self.lock:
            self.acquire()
            try:
                events = self.load()

                # new_message=True  -> always start a fresh log
                # new_message=False -> never clear
                # new_message=None  -> clear automatically when the message changes
                if new_message is None:
                    key = self.message_key(entry)
                    last_key = None
                    for old in reversed(events):
                        last_key = self.message_key(old)
                        if last_key is not None:
                            break
                    new_message = key is not None and last_key is not None and key != last_key

                if new_message:
                    events = []

                events.append(entry)
                self.save(events)
            finally:
                self.release()

        print(f"[LOG] {self.role}: {event} - {status}")