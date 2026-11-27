"""Only mode-selection messages confirmed against the native reference client."""

import struct

from radmin_wire import FrameError


MODES = {"file": 4, "view": 6}


def mode_request(mode):
    if mode not in MODES:
        raise ValueError("Only the observed file and view modes are supported")
    return b"\x1a" + struct.pack(">I", MODES[mode])


def parse_mode_request(payload):
    if not isinstance(payload, bytes) or len(payload) != 5 or payload[0] != 0x1A:
        raise FrameError("Invalid mode-selection request")
    number = struct.unpack_from(">I", payload, 1)[0]
    for name, value in MODES.items():
        if value == number:
            return name
    raise FrameError("Unrecognized mode-selection value")
