import json
import os
from pathlib import Path

from chacha20_core import chacha20_function_block

TRACE_FILE = Path(__file__).resolve().parent / "visualizer" / "trace.json"


def write_trace(key, counter, nonce):
    # builds the trace for ONE chacha20 block with the real key/counter/nonce
    trace = []
    chacha20_function_block(key, counter, nonce, trace)

    TRACE_FILE.parent.mkdir(parents=True, exist_ok=True)

    # write to a temp file then replace, so the page never reads half a file
    temp = TRACE_FILE.with_name(f"trace.{os.getpid()}.tmp")
    with open(temp, "w") as file:
        json.dump(trace, file, indent=4)
    os.replace(temp, TRACE_FILE)

    return len(trace)


