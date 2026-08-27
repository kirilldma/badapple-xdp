Bad Apple!! eBPF/XDP Telnet Streamer
====================================
(proudly hosted on freestyle.sh)

What is it?
-----------
A driver-level video streaming service that serves the Bad Apple animation
over TCP port 23 (Telnet) directly from the XDP network hook via XDP_TX.
Zero user-space runtime overhead; TCP handshake and packet generation are
handled entirely within the BPF subsystem.

Preview
-------
2602:f470:40:1:6e1b:540d:4be0:5d82 no pass and login (telnet)

Requirements
------------
- Linux kernel >= 5.8
- Clang / LLVM >= 10
- libbpf-dev, libelf-dev, zlib
- ffmpeg or python3-opencv (for pre-rendering)

Build & Install
---------------
To build the BPF object and user-space loader:

    $ make all

To preprocess the video into MTU-sized binary chunks:

    $ make chunks.bin

Or run the unattended setup script:

    # ./install.sh

Running
-------
Attach the XDP program to an interface:

    # ./loader -i eth0

For virtual interfaces (veth/WSL2/Hyper-V), use generic SKB mode:

    # ./loader -i eth0 -s

To detach:

    # ./loader -i eth0 -u

Connect
-------
From any client:

    $ telnet <host> 23

License
-------
This project is licensed under the GNU General Public License version 2 (GPL-2.0).
eBPF kernel programs invoking BPF helper routines (such as bpf_xdp_adjust_tail)
require GPL-compatible licensing by the in-kernel BPF verifier.
