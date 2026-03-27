import socket
import sys
import threading
import argparse
from datetime import datetime
from queue import Queue

# -------------------------------
# Configuration
# -------------------------------
MAX_THREADS = 100
timeout = 1.0           # seconds
log_file = "scan_results.txt"

# -------------------------------
# Function to scan a single port
# -------------------------------
def scan_port(host, port, open_ports):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        if result == 0:
            print(f"[+] Port {port} is OPEN")
            open_ports.append(port)
        sock.close()
    except socket.error as e:
        # Silently ignore connection errors (they are not open)
        pass
    except Exception as e:
        print(f"[-] Error scanning port {port}: {e}")

# -------------------------------
# Worker thread function
# -------------------------------
def worker(host, queue, open_ports):
    while True:
        port = queue.get()
        if port is None:
            break
        scan_port(host, port, open_ports)
        queue.task_done()

# -------------------------------
# Main scanner
# -------------------------------
def main():
    parser = argparse.ArgumentParser(description="TCP Port Scanner")
    parser.add_argument("host", help="Target host (IP or domain)")
    parser.add_argument("ports", help="Port(s) to scan: e.g., 80 or 20-100")
    parser.add_argument("-t", "--threads", type=int, default=50,
                        help=f"Number of threads (default: 50, max: {MAX_THREADS})")
    parser.add_argument("-to", "--timeout", type=float, default=1.0,
                        help="Connection timeout in seconds (default: 1.0)")

    args = parser.parse_args()

    # Resolve hostname to IP
    try:
        target_ip = socket.gethostbyname(args.host)
    except socket.gaierror:
        print("[-] Invalid hostname or IP address.")
        sys.exit(1)

    # Parse port range
    try:
        if "-" in args.ports:
            start, end = map(int, args.ports.split("-"))
            ports = range(start, end + 1)
        else:
            ports = [int(args.ports)]
    except ValueError:
        print("[-] Invalid port specification. Use a single port or range like 20-100.")
        sys.exit(1)

    # Validate thread count
    num_threads = min(args.threads, MAX_THREADS)
    timeout = args.timeout

    print(f"\n[*] Scanning {target_ip} ({args.host})")
    print(f"[*] Ports: {ports[0]}-{ports[-1]}")
    print(f"[*] Threads: {num_threads}")
    print(f"[*] Timeout: {timeout}s\n")
    start_time = datetime.now()

    open_ports = []
    queue = Queue()

    # Fill queue with ports
    for port in ports:
        queue.put(port)

    # Create and start threads
    threads = []
    for _ in range(num_threads):
        t = threading.Thread(target=worker, args=(target_ip, queue, open_ports))
        t.start()
        threads.append(t)

    # Wait for all ports to be processed
    queue.join()

    # Stop threads
    for _ in range(num_threads):
        queue.put(None)
    for t in threads:
        t.join()

    # Summary
    elapsed = datetime.now() - start_time
    print(f"\n[+] Scan completed in {elapsed.total_seconds():.2f} seconds")
    print(f"[+] Total open ports: {len(open_ports)}")
    if open_ports:
        print("[+] Open ports:", sorted(open_ports))

    # Log results to file
    with open(log_file, "w") as f:
        f.write(f"Scan report for {args.host} ({target_ip})\n")
        f.write(f"Date: {datetime.now()}\n")
        f.write(f"Ports scanned: {ports[0]}-{ports[-1]}\n")
        f.write(f"Open ports: {sorted(open_ports)}\n")
    print(f"[+] Log saved to {log_file}")

if __name__ == "__main__":
    main()