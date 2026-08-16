import socket
import threading
import argparse


results = []
lock = threading.Lock()


def scan_port(target, port, timeout):
    try:
        # A short timeout prevents the scanner from waiting too long on filtered ports.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)

            result = sock.connect_ex((target, port))

            if result == 0:
                banner = ""

                try:
                    # Send a generic probe so services may return a readable banner.
                    sock.sendall(b"\r\n")
                    data = sock.recv(1024)

                    # Decode bytes safely because network banners may contain non-UTF-8 data.
                    banner = data.decode("utf-8", errors="replace").strip()
                except (socket.timeout, OSError):
                    banner = "No banner"

                with lock:
                    # The lock prevents multiple threads from modifying the shared list simultaneously.
                    results.append((port, "Open", banner))

    except (socket.timeout, ConnectionRefusedError, OSError):
        pass


def main():
    parser = argparse.ArgumentParser(
        description="Multithreaded TCP port scanner with banner grabbing"
    )

    parser.add_argument("target", help="Target IPv4 address")
    parser.add_argument(
        "start_port",
        type=int,
        help="Starting port number"
    )
    parser.add_argument(
        "end_port",
        type=int,
        help="Ending port number"
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=1.0,
        help="Socket timeout in seconds (default: 1)"
    )

    args = parser.parse_args()

    if not (1 <= args.start_port <= 65535):
        parser.error("Starting port must be between 1 and 65535")

    if not (1 <= args.end_port <= 65535):
        parser.error("Ending port must be between 1 and 65535")

    if args.start_port > args.end_port:
        parser.error("Starting port must not be greater than ending port")

    try:
        socket.inet_aton(args.target)
    except OSError:
        parser.error("Invalid IPv4 address")

    threads = []

    for port in range(args.start_port, args.end_port + 1):
        thread = threading.Thread(
            target=scan_port,
            args=(args.target, port, args.timeout)
        )

        threads.append(thread)
        thread.start()

    for thread in threads:
        thread.join()

    results.sort()

    print("\nPort | State | Banner")
    print("-" * 70)

    for port, state, banner in results:
        print(f"{port:<4} | {state:<5} | {banner}")


if __name__ == "__main__":
    main()
