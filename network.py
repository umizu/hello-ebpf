from bcc import BPF
import socket
import os

interface = "eno2"

b = BPF(src_file="network.c")

f = b.load_func("socket_filter", BPF.SOCKET_FILTER)
BPF.attach_raw_socket(f, interface)
fd = f.sock
sock = socket.fromfd(fd, socket.PF_PACKET, socket.SOCK_RAW, socket.IPPROTO_IP)
sock.setblocking(True)

print("ready")

try:
    while True:
        # b.trace_print()
        packet_str = sock.recv(4096)
        src_ip = socket.inet_ntoa(packet_str[26:30])
        print(f"userspace data from: {src_ip}")
except KeyboardInterrupt:
    print("\n unloading")

exit()
