import socket
import subprocess


def serve(port=8080):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    while True:
        conn, addr = srv.accept()
        # Run a fixed, whitelisted reporting command for each client.
        out = subprocess.check_output(["/bin/uname", "-a"])
        conn.sendall(out)
        conn.close()
