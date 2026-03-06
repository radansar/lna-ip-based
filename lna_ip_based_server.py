import socket
import struct
import threading
import argparse
import time
import sys
from datetime import datetime, UTC

# ------------ Configuration ------------
HOST = "0.0.0.0"
PORT = 443
VERBOSE = True
# ---------------------------------------

record_lock = threading.Lock()
recorded_sequence = []   # list of (b1, b2, b3) tuples in arrival order
seen_ips = set()         # deduplicate browser retries

listening = True


def eprint(*args, **kwargs):
    """Unbuffered output via stderr."""
    with record_lock:
        print(*args, file=sys.stderr, **kwargs)


def record_attempt(dest_ip, client_addr):
    global recorded_sequence, seen_ips

    ts = datetime.now(UTC).isoformat()
    parts = dest_ip.split(".")

    if len(parts) != 4 or parts[0] != "127":
        return

    try:
        b1, b2, b3 = int(parts[1]), int(parts[2]), int(parts[3])
    except ValueError:
        return

    # End signal: 127.0.0.1 (standard loopback, always reachable)
    if b1 == 0 and b2 == 0 and b3 == 1:
        eprint(f"[{ts}] End signal received from {client_addr}")
        decode_message()
        with record_lock:
            recorded_sequence.clear()
            seen_ips.clear()
        return

    with record_lock:
        is_dup = dest_ip in seen_ips
        if not is_dup:
            seen_ips.add(dest_ip)
            recorded_sequence.append((b1, b2, b3))

    if is_dup:
        if VERBOSE:
            eprint(f"[{ts}] Duplicate ignored: {dest_ip}")
        return

    if VERBOSE:
        eprint(f"[{ts}] {client_addr} -> {dest_ip}")


def set_rst_and_close(conn):
    try:
        linger_struct = struct.pack('ii', 1, 0)
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger_struct)
    except Exception as e:
        if VERBOSE:
            eprint("Warning: setting SO_LINGER failed:", e)
    try:
        conn.close()
    except Exception:
        pass


def accept_loop(sock):
    sock.settimeout(1.0)
    eprint(f"Listener started on port {PORT}")
    while listening:
        try:
            conn, addr = sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        except Exception as e:
            if VERBOSE:
                eprint(f"Accept error: {e}")
            break

        try:
            dest_ip, _ = conn.getsockname()
            record_attempt(dest_ip, addr)
        except Exception as e:
            if VERBOSE:
                eprint(f"Error recording attempt: {e}")

        set_rst_and_close(conn)

    eprint("Listener stopped")


def decode_message():
    with record_lock:
        snapshot = list(recorded_sequence)

    if not snapshot:
        print("\nNo data to decode", file=sys.stderr)
        return

    byte_list = []
    for b1, b2, b3 in snapshot:
        byte_list.extend([b1, b2, b3])

    # Strip trailing null padding from last packet
    while byte_list and byte_list[-1] == 0:
        byte_list.pop()

    if not byte_list:
        print("\nNo data to decode", file=sys.stderr)
        return

    try:
        text = bytes(byte_list).decode("utf-8", errors="replace")
        print("\nDecoded UTF-8 message:", file=sys.stderr)
        print(text, file=sys.stderr)
    except Exception as e:
        print("Decode failed:", e, file=sys.stderr)


def main():
    global VERBOSE, PORT, listening

    parser = argparse.ArgumentParser(description="Stealth IP listener")
    parser.add_argument("-p", "--port", type=int, default=PORT,
                        help=f"TCP port to listen on (default: {PORT})")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Enable verbose logging")
    args = parser.parse_args()
    VERBOSE = args.verbose
    PORT = args.port

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, PORT))
    sock.listen()

    t = threading.Thread(target=accept_loop, args=(sock,), daemon=True)
    t.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        eprint("\nShutting down...")
    finally:
        listening = False
        sock.close()
        time.sleep(0.5)
        decode_message()


if __name__ == "__main__":
    main()
