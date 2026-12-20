"""Drive two local Dolphin GameCube test pads over the emulator's DSU protocol."""

import argparse
import json
from pathlib import Path
import select
import socket
import struct
import time
import zlib


HOST = "127.0.0.1"
VERSION, PORTS, DATA = 0x100000, 0x100001, 0x100002
HEADER = struct.Struct("<4sHHII")
PAD = struct.Struct("<BBBB6sBB")
CONTROLS = {
    "A": (13, 255), "B": (14, 255), "X": (15, 255), "Y": (12, 255),
    "Z": (16, 255), "L": (19, 255), "R": (18, 255), "START": (0, 8),
    "UP": (5, 255), "DOWN": (5, 0), "LEFT": (4, 0), "RIGHT": (4, 255),
    "CUP": (7, 255), "CDOWN": (7, 0), "CLEFT": (6, 0), "CRIGHT": (6, 255),
    "DUP": (7, 255), "DDOWN": (5, 255), "DLEFT": (4, 255), "DRIGHT": (6, 255),
}


def packet(kind, block):
    payload = struct.pack("<I", kind) + block
    data = HEADER.pack(b"DSUS", 1001, len(payload), 0, 26817) + payload
    return data[:8] + struct.pack("<I", zlib.crc32(data)) + data[12:]


def pad_info(index):
    return PAD.pack(index, 2, 2, 1, bytes((2, 0, 0, 0, 0, index + 1)), 5, 1)


def data_info(index, counter, controls):
    buttons = bytearray(20)
    buttons[4:8] = bytes((128, 128, 128, 128))
    for control in controls:
        position, amount = CONTROLS[control]
        if control in ("DUP", "DDOWN", "DLEFT", "DRIGHT"):
            position += 4
        buttons[position] = amount
    motion = struct.pack("<Qffffff", time.monotonic_ns() // 1000, 0, 0, 1, 0, 0, 0)
    return pad_info(index) + struct.pack("<I", counter) + buttons + bytes(12) + motion


def serve(state_path, dsu_port):
    trace_path = state_path.with_suffix(".jsonl")
    if state_path.exists():
        raise FileExistsError(state_path)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as pads, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as console, \
            trace_path.open("x", encoding="utf-8", buffering=1) as trace:
        pads.bind((HOST, dsu_port))
        console.bind((HOST, 0))
        state = {"dsu_port": pads.getsockname()[1], "control_port": console.getsockname()[1]}
        with state_path.open("x", encoding="utf-8") as output:
            json.dump(state, output)
        print(json.dumps(state), flush=True)
        clients = {}
        active = [([], 0), ([], 0)]
        tick, counter = time.monotonic(), 0
        while True:
            ready, _, _ = select.select([pads, console], [], [], max(0, tick - time.monotonic()))
            now = time.monotonic()
            for channel in ready:
                try:
                    request, peer = channel.recvfrom(512)
                except ConnectionResetError:
                    continue
                if channel == console:
                    try:
                        action = json.loads(request)
                        if action["action"] == "stop":
                            channel.sendto(b'{"ok":true}', peer)
                            return
                        if action["action"] == "status":
                            info = {"ok": True, "registered_pads": sorted(i + 1 for (_, i) in clients)}
                            channel.sendto(json.dumps(info).encode("ascii"), peer)
                            continue
                        index = action["pad"] - 1
                        controls = action["controls"]
                        period = action["seconds"]
                        if index not in (0, 1) or not controls or any(c not in CONTROLS for c in controls) or not 0.04 <= period <= 6:
                            raise ValueError("invalid controls, duration or pad")
                        if not any(i == index and expires > now for (_, i), expires in clients.items()):
                            raise ValueError("Dolphin has not registered that controller")
                        if active[index][1] > now:
                            raise ValueError("that controller already has an active input")
                        active[index] = (controls, now + period)
                        trace.write(json.dumps({**action, "utc_seconds": time.time()}) + "\n")
                        channel.sendto(b'{"ok":true}', peer)
                    except (KeyError, TypeError, ValueError) as error:
                        channel.sendto(json.dumps({"ok": False, "error": str(error)}).encode("ascii"), peer)
                    continue
                if not request.startswith(b"DSUC") or len(request) < 20:
                    continue
                kind = struct.unpack_from("<I", request, 16)[0]
                if kind == VERSION:
                    pads.sendto(packet(VERSION, struct.pack("<HH", 1001, 0)), peer)
                elif kind == PORTS:
                    for index in (0, 1):
                        pads.sendto(packet(PORTS, pad_info(index)), peer)
                elif kind == DATA and len(request) >= 22:
                    flags, index = request[20:22]
                    if flags == 1 and index in (0, 1):
                        clients[peer, index] = now + 3
            if now >= tick:
                tick = now + 1 / 60
                counter = (counter + 1) & 0xFFFFFFFF
                clients = {key: expires for key, expires in clients.items() if expires > now}
                for peer, index in clients:
                    controls, until = active[index]
                    pads.sendto(packet(DATA, data_info(index, counter, controls if until > now else [])), peer)


def control(state_path, command):
    target = json.loads(state_path.read_text(encoding="utf-8"))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.sendto(json.dumps(command).encode("ascii"), (HOST, target["control_port"]))
        response, _ = sock.recvfrom(1024)
    result = json.loads(response)
    if not result["ok"]:
        raise ValueError(result["error"])
    print(json.dumps(result))
    if command["action"] == "press":
        time.sleep(command["seconds"] + 0.08)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("state", type=Path)
    modes = parser.add_subparsers(dest="action", required=True)
    listener = modes.add_parser("serve")
    listener.add_argument("--dsu-port", type=int, default=0)
    modes.add_parser("status")
    modes.add_parser("stop")
    press = modes.add_parser("press")
    press.add_argument("pad", type=int, choices=(1, 2))
    press.add_argument("controls", nargs="+", choices=tuple(CONTROLS))
    press.add_argument("--seconds", type=float, default=0.13)
    args = parser.parse_args()
    try:
        if args.action == "serve":
            serve(args.state, args.dsu_port)
        else:
            command = {key: value for key, value in vars(args).items() if key != "state"}
            control(args.state, command)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    main()
