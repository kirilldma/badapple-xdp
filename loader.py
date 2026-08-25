#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""
Standalone Python loader for Bad Apple HD XDP streaming server.
Supports direct BPF map population and XDP attachment via ctypes / libbpf / pyroute2 / bpftool.
"""

import os
import sys
import time
import struct
import signal
import ctypes
import argparse
import subprocess

MAX_CHUNKS = 32768
CHUNK_PAYLOAD_LEN = 1400
XDP_FLAGS_SKB_MODE = 2
XDP_FLAGS_DRV_MODE = 4

class ChunkData(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_uint16),
        ("data", ctypes.c_uint8 * CHUNK_PAYLOAD_LEN)
    ]

def find_libbpf():
    candidates = ["libbpf.so.1", "libbpf.so.0", "libbpf.so"]
    for lib in candidates:
        try:
            return ctypes.CDLL(lib)
        except OSError:
            continue
    return None

def load_with_libbpf(ifname, bpf_obj_path, chunks_path, skb_mode=False):
    libbpf = find_libbpf()
    if not libbpf:
        print("[!] libbpf shared library not found in library path, falling back to C loader or bpftool...")
        return False

    libbpf.bpf_object__open_file.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
    libbpf.bpf_object__open_file.restype = ctypes.c_void_p

    libbpf.bpf_object__load.argtypes = [ctypes.c_void_p]
    libbpf.bpf_object__load.restype = ctypes.c_int

    libbpf.bpf_object__find_program_by_name.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    libbpf.bpf_object__find_program_by_name.restype = ctypes.c_void_p

    libbpf.bpf_program__fd.argtypes = [ctypes.c_void_p]
    libbpf.bpf_program__fd.restype = ctypes.c_int

    libbpf.bpf_object__find_map_fd_by_name.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    libbpf.bpf_object__find_map_fd_by_name.restype = ctypes.c_int

    libbpf.bpf_map_update_elem.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64]
    libbpf.bpf_map_update_elem.restype = ctypes.c_int

    libbpf.bpf_xdp_attach.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint32, ctypes.c_void_p]
    libbpf.bpf_xdp_attach.restype = ctypes.c_int

    libbpf.bpf_xdp_detach.argtypes = [ctypes.c_int, ctypes.c_uint32, ctypes.c_void_p]
    libbpf.bpf_xdp_detach.restype = ctypes.c_int

    libc = ctypes.CDLL("libc.so.6")
    libc.if_nametoindex.argtypes = [ctypes.c_char_p]
    libc.if_nametoindex.restype = ctypes.c_uint

    ifindex = libc.if_nametoindex(ifname.encode())
    if ifindex == 0:
        print(f"[-] Invalid interface: {ifname}")
        return False

    print(f"[*] Opening BPF object '{bpf_obj_path}' via libbpf...")
    obj = libbpf.bpf_object__open_file(bpf_obj_path.encode(), None)
    if not obj:
        print("[-] Failed to open BPF object")
        return False

    if libbpf.bpf_object__load(obj) != 0:
        print("[-] Failed to load BPF object into kernel")
        return False

    prog = libbpf.bpf_object__find_program_by_name(obj, b"badapple_streamer")
    if not prog:
        print("[-] Failed to find badapple_streamer program")
        return False

    prog_fd = libbpf.bpf_program__fd(prog)
    chunks_fd = libbpf.bpf_object__find_map_fd_by_name(obj, b"chunks")
    total_fd = libbpf.bpf_object__find_map_fd_by_name(obj, b"total_chunks_map")

    if chunks_fd < 0 or total_fd < 0:
        print("[-] Failed to find BPF maps")
        return False

    print(f"[*] Populating BPF array map from '{chunks_path}'...")
    count = 0
    with open(chunks_path, "rb") as fp:
        record_size = struct.calcsize(f"<H{CHUNK_PAYLOAD_LEN}s")
        while count < MAX_CHUNKS:
            chunk = fp.read(record_size)
            if not chunk or len(chunk) < record_size:
                break
            key = ctypes.c_uint32(count)
            c_chunk = (ctypes.c_char * record_size).from_buffer_copy(chunk)
            ret = libbpf.bpf_map_update_elem(chunks_fd, ctypes.byref(key), ctypes.byref(c_chunk), 0)
            if ret != 0:
                print(f"[-] Failed to update element {count}")
                return False
            count += 1

    key_zero = ctypes.c_uint32(0)
    val_count = ctypes.c_uint32(count)
    libbpf.bpf_map_update_elem(total_fd, ctypes.byref(key_zero), ctypes.byref(val_count), 0)
    print(f"[+] Loaded {count} HD chunks successfully")

    flags = XDP_FLAGS_SKB_MODE if skb_mode else XDP_FLAGS_DRV_MODE
    print(f"[*] Attaching XDP program to {ifname} (ifindex {ifindex})...")
    ret = libbpf.bpf_xdp_attach(ifindex, prog_fd, flags, None)
    if ret != 0 and not skb_mode:
        print("[!] Native XDP failed, retrying in generic SKB mode...")
        flags = XDP_FLAGS_SKB_MODE
        ret = libbpf.bpf_xdp_attach(ifindex, prog_fd, flags, None)

    if ret != 0:
        print(f"[-] Failed to attach XDP: {ret}")
        return False

    print(f"[+] Running! Telnet to port 23 on {ifname}. Press Ctrl+C to stop.")

    def handle_sig(sig, frame):
        print("\n[*] Detaching XDP...")
        libbpf.bpf_xdp_detach(ifindex, flags, None)
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    while True:
        time.sleep(1)

def main():
    parser = argparse.ArgumentParser(description="Bad Apple HD XDP Python Loader")
    parser.add_argument("-i", "--interface", required=True, help="Network interface (e.g. eth0, lo)")
    parser.add_argument("-b", "--bpf-obj", default="badapple.bpf.o", help="BPF object file")
    parser.add_argument("-c", "--chunks", default="chunks.bin", help="Binary chunks file")
    parser.add_argument("-s", "--skb-mode", action="store_true", help="Force SKB mode")
    parser.add_argument("-u", "--unload", action="store_true", help="Unload XDP from interface")
    args = parser.parse_args()

    if args.unload:
        cmd = ["ip", "link", "set", "dev", args.interface, "xdp", "off"]
        subprocess.run(cmd)
        print(f"[+] Unloaded XDP from {args.interface}")
        return

    if not os.path.exists(args.bpf_obj):
        print(f"[-] BPF object '{args.bpf_obj}' not found. Run 'make' first.")
        sys.exit(1)

    if not os.path.exists(args.chunks):
        print(f"[-] Chunks file '{args.chunks}' not found. Run 'python3 src/preprocess.py' first.")
        sys.exit(1)

    loader_bin = "./loader" if os.path.exists("./loader") else "./src/loader"
    if os.path.exists(loader_bin) and os.access(loader_bin, os.X_OK):
        cmd = [loader_bin, "-i", args.interface, "-b", args.bpf_obj, "-c", args.chunks]
        if args.skb_mode:
            cmd.append("-s")
        try:
            subprocess.run(cmd)
        except KeyboardInterrupt:
            pass
        return

    load_with_libbpf(args.interface, args.bpf_obj, args.chunks, skb_mode=args.skb_mode)

if __name__ == "__main__":
    main()
