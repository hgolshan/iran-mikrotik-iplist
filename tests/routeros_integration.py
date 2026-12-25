#!/usr/bin/env python3
"""Disposable RouterOS CHR integration test for install.rsc and the updater.

The test boots the official MikroTik CHR container image with QEMU, imports
install.rsc from a local HTTPS server, and verifies the single IR address list
(public and local/private entries with distinct comments), removal of the
legacy IR-LOCAL list, the installed update script, the scheduler, and
preservation of a user-defined LOCAL list entry.

Requirements:
  - Docker (uses KVM when available and falls back to TCG)
  - Python packages from requirements-test.txt (cryptography)
  - A freshly generated iran_ipv4.rsc (run "python generate.py" first)

Set CHR_IMAGE to override the default mikrotik/chr:7.25.3 image.
"""

import ipaddress
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
except ImportError:
    print(
        "ERROR: cryptography is required for the RouterOS integration test.\n"
        "Install it with: python -m pip install -r requirements-test.txt",
        file=sys.stderr,
    )
    sys.exit(2)

ROOT = Path(__file__).resolve().parents[1]
CHR_IMAGE = os.environ.get("CHR_IMAGE", "mikrotik/chr:7.25.3")
UPSTREAM_LIST_URL = (
    "https://raw.githubusercontent.com/hgolshan/iran-mikrotik-iplist/main/"
    "iran_ipv4.rsc"
)
LOGIN_TIMEOUT = int(os.environ.get("CHR_LOGIN_TIMEOUT", "300"))
COMMAND_TIMEOUT = int(os.environ.get("CHR_COMMAND_TIMEOUT", "60"))
SERIAL_CONTAINER_PORT = 4444
SENTINEL_LOCAL = "203.0.113.7"
STALE_IR = "203.0.113.9"
STALE_LOCAL = "203.0.113.8"


def log(message):
    print(f"[chr-it] {message}", flush=True)


def docker(*args, check=True, timeout=180):
    result = subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    if check and result.returncode != 0:
        raise RuntimeError(
            f"docker {' '.join(args)} failed with exit code {result.returncode}\n"
            f"{result.stdout}\n{result.stderr}"
        )
    return result


def ensure_docker():
    try:
        docker("info", "--format", "{{.ServerVersion}}", timeout=30)
    except FileNotFoundError as e:
        raise RuntimeError("Docker CLI was not found in PATH.") from e
    except subprocess.TimeoutExpired as e:
        raise RuntimeError("Docker daemon did not respond.") from e


def ensure_image():
    inspect = docker("image", "inspect", CHR_IMAGE, check=False)
    if inspect.returncode == 0:
        return
    log(f"Pulling CHR image {CHR_IMAGE} ...")
    subprocess.run(["docker", "pull", CHR_IMAGE], check=True)


def start_container(name):
    qemu_script = r"""
set -e
if [ -e /dev/kvm ]; then
    set -- -accel kvm -cpu host
else
    set -- -accel tcg,split-wx=on
fi
img=$(ls /diskimage/*.img | head -n 1)
exec qemu-system-x86_64 "$@" -m 512M -smp 1 -display none -monitor none \
    -serial telnet:0.0.0.0:4444,server=on,wait=off \
    -drive file="$img",format=raw \
    -netdev user,id=net0 -device virtio-net-pci,netdev=net0
"""
    args = ["run", "-d", "--name", name, "--privileged"]
    if sys.platform.startswith("linux"):
        args += ["--add-host", "host.docker.internal:host-gateway"]
    args += [
        "-p",
        "127.0.0.1::4444",
        "--entrypoint",
        "/bin/sh",
        CHR_IMAGE,
        "-c",
        qemu_script,
    ]
    log(f"Starting disposable CHR container {name} ({CHR_IMAGE}) ...")
    docker(*args)


def wait_for_container(name):
    time.sleep(1)
    state = docker("inspect", "-f", "{{.State.Running}}", name).stdout.strip()
    if state != "true":
        logs = docker("logs", name, check=False)
        raise RuntimeError(
            f"CHR container exited early:\n{logs.stdout}\n{logs.stderr}"
        )


def get_serial_port(name):
    deadline = time.time() + 20
    while time.time() < deadline:
        result = docker("port", name, f"{SERIAL_CONTAINER_PORT}/tcp", check=False)
        if result.returncode == 0 and result.stdout.strip():
            endpoint = result.stdout.strip().splitlines()[0]
            return int(endpoint.rsplit(":", 1)[1])
        time.sleep(0.5)
    raise RuntimeError("Could not determine the published serial port.")


def get_host_ip(name):
    result = docker(
        "exec", name, "getent", "hosts", "host.docker.internal", check=False
    )
    if result.returncode == 0:
        for line in result.stdout.splitlines():
            parts = line.split()
            if parts:
                return parts[0]
    hosts = docker("exec", name, "cat", "/etc/hosts", check=False)
    for line in hosts.stdout.splitlines():
        parts = line.split()
        if len(parts) > 1 and "host.docker.internal" in parts[1:]:
            return parts[0]
    raise RuntimeError(
        "Could not resolve host.docker.internal inside the CHR container."
    )


def generate_certificates(directory, host_ip):
    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Iran IPList Integration CA")]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host_ip)])
    san = [
        x509.IPAddress(ipaddress.ip_address(host_ip)),
        x509.DNSName("host.docker.internal"),
    ]
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    directory = Path(directory)
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    (directory / "ca.crt").write_bytes(ca_pem)
    (directory / "server.crt").write_bytes(
        server_cert.public_bytes(serialization.Encoding.PEM)
    )
    (directory / "server.key").write_bytes(
        server_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return ca_pem, directory / "server.crt", directory / "server.key"


def find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("0.0.0.0", 0))
        return sock.getsockname()[1]


def start_file_servers(
    http_files, https_files, cert_path, key_path, https_port
):
    class Handler(BaseHTTPRequestHandler):
        files = {}

        def do_GET(self):
            data = self.files.get(self.path.split("?", 1)[0])
            if data is None:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, fmt, *args):
            pass

    def make_server(files, port, use_tls):
        handler = type("FileHandler", (Handler,), {"files": files})
        server = ThreadingHTTPServer(("0.0.0.0", port), handler)
        if use_tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(cert_path), str(key_path))
            server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server

    http_server = make_server(http_files, 0, use_tls=False)
    https_server = make_server(https_files, https_port, use_tls=True)
    return http_server, https_server


class RouterOSConsole:
    PAGER = b"[Q quit|D dump|C-z pause]"

    def __init__(self, host, port, password="iptest123"):
        self.sock = socket.create_connection((host, port), timeout=10)
        self.sock.settimeout(0.05)
        self.password = password
        self.buf = b""
        self.telnet_pending = b""
        self.eula_pages = 0
        self.pager_dumps = 0
        self.dsr_replies = 0

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def _filter_telnet(self, data):
        data = self.telnet_pending + data
        self.telnet_pending = b""
        out = bytearray()
        i = 0
        while i < len(data):
            byte = data[i]
            if byte != 255:
                out.append(byte)
                i += 1
                continue
            if i + 1 >= len(data):
                self.telnet_pending = data[i:]
                break
            command = data[i + 1]
            if command in (251, 252, 253, 254):
                if i + 2 >= len(data):
                    self.telnet_pending = data[i:]
                    break
                option = data[i + 2]
                if command == 251:  # WILL -> DO
                    self.sock.sendall(bytes([255, 253, option]))
                elif command == 253:  # DO -> WILL
                    self.sock.sendall(bytes([255, 251, option]))
                elif command == 252:  # WONT -> DONT
                    self.sock.sendall(bytes([255, 254, option]))
                elif command == 254:  # DONT -> WONT
                    self.sock.sendall(bytes([255, 252, option]))
                i += 3
                continue
            if command == 250:  # Subnegotiation ... IAC SE
                end = data.find(bytes([255, 240]), i + 2)
                if end == -1:
                    self.telnet_pending = data[i:]
                    break
                i = end + 2
                continue
            if command == 255:  # Escaped IAC
                out.append(255)
                i += 2
                continue
            i += 2
        return bytes(out)

    def _pump(self):
        received = False
        while True:
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                raise ConnectionError("RouterOS serial connection closed.")
            received = True
            filtered = self._filter_telnet(chunk)
            if filtered:
                self.buf += filtered
                while b"\x1b[6n" in self.buf:
                    self.dsr_replies += 1
                    self.buf = self.buf.replace(b"\x1b[6n", b"", 1)
                    self.sock.sendall(b"\x1b[24;80R")
        return received

    @staticmethod
    def _clean(data):
        text = data.decode("utf-8", "replace")
        text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "")
        text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)
        text = re.sub(r"\x1b[=>cZ]", "", text)
        return text

    def _send_line(self, value):
        self.buf = b""
        self.sock.sendall(value.encode("utf-8") + b"\r")

    def login(self, timeout=LOGIN_TIMEOUT):
        self._send_line("")
        deadline = time.time() + timeout
        last_data = time.time()
        while time.time() < deadline:
            if self._pump():
                last_data = time.time()
            if time.time() - last_data < 0.2:
                continue

            text = self._clean(self.buf)
            tail = text[-300:].rstrip()
            low = tail.lower()
            if re.search(r"\[admin@[^\]]+\]\s*>$", tail):
                self.buf = b""
                return
            if re.search(r"(?:^|\n)repeat new password>$", low):
                self._send_line(self.password)
            elif re.search(r"(?:^|\n)new password>$", low):
                self._send_line(self.password)
            elif re.search(r"login:$", low):
                self._send_line("admin")
            elif re.search(r"(?:^|\n)password:$", low):
                self._send_line("")
            else:
                self.eula_pages += 1
                self._send_line("")
            last_data = time.time()
        tail = self._clean(self.buf)[-1000:]
        raise TimeoutError(f"Timed out waiting for RouterOS login prompt:\n{tail}")

    def run(self, command, timeout=COMMAND_TIMEOUT):
        self._send_line(command)
        deadline = time.time() + timeout
        last_data = time.time()
        while time.time() < deadline:
            if self._pump():
                last_data = time.time()
            while self.PAGER in self.buf:
                self.buf = self.buf.replace(self.PAGER, b"", 1)
                self.pager_dumps += 1
                self.sock.sendall(b"D")
                last_data = time.time()
            if time.time() - last_data < 0.35:
                continue
            text = self._clean(self.buf)
            if re.search(r"\[admin@[^\]]+\]\s*>\s*$", text):
                self.buf = b""
                return text
        tail = self._clean(self.buf)[-1500:]
        raise TimeoutError(
            f"Timed out running RouterOS command: {command!r}\n"
            f"--- console tail ---\n{tail}"
        )


def query(console, name, expr, timeout=COMMAND_TIMEOUT):
    output = console.run(f':put ("{name}=" . ({expr}))', timeout=timeout)
    candidates = []
    for line in output.splitlines():
        line = line.strip()
        if not line.startswith(name + "="):
            continue
        value = line[len(name) + 1 :].strip()
        if any(char in value for char in '"()[]{}\t'):
            continue
        candidates.append(value)
    if not candidates:
        raise AssertionError(
            f"Could not find {name}= value in RouterOS output:\n{output}"
        )
    return candidates[-1]


def query_policy(console, expr, timeout=COMMAND_TIMEOUT):
    output = console.run(f":put ({expr})", timeout=timeout)
    allowed = {
        "ftp",
        "read",
        "write",
        "test",
        "local",
        "policy",
        "reboot",
        "romon",
        "sensitive",
        "sniff",
        "dude",
    }
    for line in reversed(output.splitlines()):
        candidate = line.strip()
        if not candidate:
            continue
        parts = {part.strip() for part in re.split(r"[;,]", candidate) if part.strip()}
        if parts and parts <= allowed:
            return parts
    raise AssertionError(f"Could not parse RouterOS policy output:\n{output}")


def wait_for(console, name, expr, predicate, timeout, interval=2):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            last = query(console, name, expr)
            if predicate(last):
                return last
        except (AssertionError, TimeoutError):
            pass
        time.sleep(interval)
    raise AssertionError(f"Timed out waiting for {name} (last={last!r})")


def assert_fetch_finished(output, description):
    if "status: finished" not in output:
        raise AssertionError(f"{description} failed:\n{output}")


def parse_expected_prefixes(list_content):
    total_match = re.search(
        r"^# Total IR Prefixes: (\d+)$", list_content, re.MULTILINE
    )
    public_match = re.search(
        r"^# Public Iranian Prefixes: (\d+)$", list_content, re.MULTILINE
    )
    local_match = re.search(
        r"^# Local/Private Prefixes: (\d+)$", list_content, re.MULTILINE
    )
    first_ir_match = re.search(
        r'^add list=IR-new address=(\S+) comment="Iran GeoIP"$',
        list_content,
        re.MULTILINE,
    )
    first_local_match = re.search(
        r'^add list=IR-new address=(\S+) comment="Iran GeoIP local"$',
        list_content,
        re.MULTILINE,
    )
    if not (
        total_match
        and public_match
        and local_match
        and first_ir_match
        and first_local_match
    ):
        raise AssertionError("iran_ipv4.rsc is missing expected header or entries.")
    total = int(total_match.group(1))
    public_count = int(public_match.group(1))
    local_count = int(local_match.group(1))
    if total != public_count + local_count:
        raise AssertionError(
            f"Unexpected IR total {total} != {public_count} + {local_count}"
        )
    if "add list=IR-LOCAL" in list_content:
        raise AssertionError("iran_ipv4.rsc must not add a separate IR-LOCAL list.")
    return (
        total,
        public_count,
        local_count,
        first_ir_match.group(1),
        first_local_match.group(1),
    )


def validate_installed_state(
    console,
    expected_ir,
    expected_public,
    expected_local,
    first_ir,
    first_local,
):
    ir_count = int(
        query(console, "IRCOUNT", '[:len [/ip firewall address-list find list="IR"]]')
    )
    if ir_count != expected_ir:
        raise AssertionError(f"IR count {ir_count} != expected {expected_ir}")

    legacy_count = int(
        query(
            console,
            "LEGACYCOUNT",
            '[:len [/ip firewall address-list find list="IR-LOCAL"]]',
        )
    )
    if legacy_count != 0:
        raise AssertionError(
            f"Legacy IR-LOCAL list still has {legacy_count} entries."
        )

    public_comment_count = int(
        query(
            console,
            "PUBLICCOMMENTCOUNT",
            '[:len [/ip firewall address-list find where list="IR" '
            'comment="Iran GeoIP"]]',
        )
    )
    local_comment_count = int(
        query(
            console,
            "LOCALCOMMENTCOUNT",
            '[:len [/ip firewall address-list find where list="IR" '
            'comment="Iran GeoIP local"]]',
        )
    )
    if public_comment_count != expected_public:
        raise AssertionError(
            f"Public IR comment count {public_comment_count} != {expected_public}"
        )
    if local_comment_count != expected_local:
        raise AssertionError(
            f"Local IR comment count {local_comment_count} != {expected_local}"
        )

    first_ir_present = query(
        console,
        "IRFIRST",
        f'[:len [/ip firewall address-list find list="IR" address="{first_ir}"]]',
    )
    first_local_present = query(
        console,
        "LOCALFIRST",
        f'[:len [/ip firewall address-list find list="IR" address="{first_local}"]]',
    )
    if first_ir_present != "1" or first_local_present != "1":
        raise AssertionError("Expected public/local entries were not found in IR.")

    sentinel = query(
        console,
        "LOCALSENTINEL",
        f'[:len [/ip firewall address-list find list="LOCAL" '
        f'address="{SENTINEL_LOCAL}"]]',
    )
    if sentinel != "1":
        raise AssertionError("User-defined LOCAL sentinel entry was not preserved.")

    script_count = query(
        console,
        "SCRIPTCOUNT",
        '[:len [/system script find where name="iran-iplist-update"]]',
    )
    scheduler_count = query(
        console,
        "SCHEDCOUNT",
        '[:len [/system scheduler find where name="Update-IR-IP"]]',
    )
    if script_count != "1" or scheduler_count != "1":
        raise AssertionError(
            f"Expected one script and one scheduler, got {script_count} / "
            f"{scheduler_count}"
        )

    interval = query(
        console,
        "SCHEDINTERVAL",
        '[/system scheduler get [find where name="Update-IR-IP"] interval]',
    )
    if interval not in ("1w00:00:00", "7d"):
        raise AssertionError(f"Unexpected scheduler interval: {interval!r}")

    sched_policy = query_policy(
        console,
        '[/system scheduler get [find where name="Update-IR-IP"] policy]',
    )
    script_policy = query_policy(
        console,
        '[/system script get [find where name="iran-iplist-update"] policy]',
    )
    required_policy = {"ftp", "read", "write", "test"}
    if sched_policy != required_policy or script_policy != required_policy:
        raise AssertionError(
            f"Unexpected policies: scheduler={sched_policy}, "
            f"script={script_policy}"
        )


def run_integration():
    list_path = ROOT / "iran_ipv4.rsc"
    installer_path = ROOT / "install.rsc"
    if not list_path.is_file():
        raise AssertionError("iran_ipv4.rsc not found; run python generate.py first.")
    if not installer_path.is_file():
        raise AssertionError("install.rsc not found.")

    list_content = list_path.read_text(encoding="utf-8")
    (
        expected_ir,
        expected_public,
        expected_local,
        first_ir,
        first_local,
    ) = parse_expected_prefixes(list_content)
    installer = installer_path.read_text(encoding="utf-8")
    if installer.count(UPSTREAM_LIST_URL) != 2:
        raise AssertionError(
            "install.rsc must contain the upstream list URL exactly twice "
            "(installer download and embedded update script)."
        )

    container = f"iran-iplist-chr-it-{os.getpid()}-{int(time.time())}"
    console = None
    http_server = None
    https_server = None
    temp_dir = tempfile.mkdtemp(prefix="iran-iplist-chr-")
    container_started = False
    try:
        ensure_docker()
        ensure_image()
        start_container(container)
        container_started = True
        wait_for_container(container)
        serial_port = get_serial_port(container)
        host_ip = get_host_ip(container)
        url_host = f"[{host_ip}]" if ":" in host_ip else host_ip
        log(f"Serial port 127.0.0.1:{serial_port}, host address {host_ip}")

        ca_pem, cert_path, key_path = generate_certificates(temp_dir, host_ip)
        https_port = find_free_port()
        test_list_url = f"https://{url_host}:{https_port}/iran_ipv4.rsc"
        adapted_installer = installer.replace(UPSTREAM_LIST_URL, test_list_url)
        http_server, https_server = start_file_servers(
            {"/ca.crt": ca_pem},
            {
                "/iran_ipv4.rsc": list_content.encode("utf-8"),
                "/install_test.rsc": adapted_installer.encode("utf-8"),
            },
            cert_path,
            key_path,
            https_port,
        )
        http_port = http_server.server_address[1]
        log(f"Local test servers: HTTP {http_port}, HTTPS {https_port}")

        console = RouterOSConsole("127.0.0.1", serial_port)
        log("Waiting for CHR boot, license page-through, and login ...")
        console.login()
        log(
            "Logged in "
            f"(EULA pages={console.eula_pages}, DSR replies={console.dsr_replies})."
        )

        wait_for(
            console,
            "DHCP",
            '[:len [/ip dhcp-client find where status="bound"]]',
            lambda value: value == "1",
            timeout=120,
        )
        log("RouterOS network is up.")

        log("Importing test CA certificate ...")
        output = console.run(
            f'/tool fetch url="http://{url_host}:{http_port}/ca.crt" '
            "dst-path=ca.crt"
        )
        assert_fetch_finished(output, "CA certificate fetch")
        console.run('/certificate import file-name=ca.crt passphrase=""')
        trusted = int(
            query(
                console,
                "TRUSTED",
                "[:len [/certificate find where trusted=yes]]",
            )
        )
        if trusted < 1:
            raise AssertionError("Test CA certificate was not imported as trusted.")

        console.run(
            "/ip firewall address-list add list=LOCAL "
            f'address={SENTINEL_LOCAL} comment="integration sentinel"'
        )
        # Simulate a router upgraded from the older two-list layout.
        console.run(
            "/ip firewall address-list add list=IR-LOCAL "
            f'address={STALE_LOCAL} comment="legacy local entry"'
        )

        log("Fetching and importing install.rsc over HTTPS ...")
        output = console.run(
            f'/tool fetch url="https://{url_host}:{https_port}/install_test.rsc" '
            "dst-path=install_test.rsc check-certificate=yes-without-crl"
        )
        assert_fetch_finished(output, "install.rsc fetch")
        console.run("/import install_test.rsc")
        validate_installed_state(
            console,
            expected_ir,
            expected_public,
            expected_local,
            first_ir,
            first_local,
        )
        log(
            f"Installer verified: IR={expected_ir} "
            f"({expected_public} public + {expected_local} local), "
            "legacy IR-LOCAL removed, LOCAL sentinel preserved, "
            "script and scheduler installed."
        )

        log("Testing installed iran-iplist-update script ...")
        console.run(
            "/ip firewall address-list add list=IR "
            f'address={STALE_IR} comment="stale IR entry"'
        )
        console.run(
            "/ip firewall address-list add list=IR-LOCAL "
            f'address={STALE_LOCAL} comment="stale legacy local entry"'
        )
        console.run(
            "/system script run iran-iplist-update",
            timeout=max(COMMAND_TIMEOUT, 90),
        )
        validate_installed_state(
            console,
            expected_ir,
            expected_public,
            expected_local,
            first_ir,
            first_local,
        )
        stale_ir = query(
            console,
            "STALEIR",
            '[:len [/ip firewall address-list find list="IR" '
            f'address="{STALE_IR}"]]',
        )
        if stale_ir != "0":
            raise AssertionError("Stale IR entry was not removed.")
        log_count = int(
            query(
                console,
                "UPDATELOG",
                '[:len [/log find where message~"Iran GeoIP: list updated"]]',
            )
        )
        if log_count < 1:
            raise AssertionError("Update script did not log its success message.")
        temp_left = query(
            console,
            "TEMPLEFT",
            '[:len [/file find where name="iran_ipv4_new.rsc"]]',
        )
        list_file = query(
            console,
            "LISTFILE",
            '[:len [/file find where name="iran_ipv4.rsc"]]',
        )
        if temp_left != "0" or list_file != "1":
            raise AssertionError(
                f"Unexpected files after update: temp={temp_left}, list={list_file}"
            )
        log(
            "Updater verified: stale entries replaced, LOCAL sentinel preserved, "
            "update logged."
        )

        log("Re-running installer to verify idempotent refresh ...")
        console.run("/import install_test.rsc", timeout=max(COMMAND_TIMEOUT, 90))
        validate_installed_state(
            console,
            expected_ir,
            expected_public,
            expected_local,
            first_ir,
            first_local,
        )
        log("Installer re-run verified: still one script and one scheduler.")
        log(
            "PASS: RouterOS CHR integration test passed "
            f"(pager dumps={console.pager_dumps})."
        )
    finally:
        if console is not None:
            console.close()
        for server in (http_server, https_server):
            if server is not None:
                try:
                    server.shutdown()
                    server.server_close()
                except Exception:
                    pass
        if container_started:
            docker("rm", "-f", container, check=False)
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    try:
        run_integration()
    except Exception as exc:
        print(f"[chr-it] FAIL: {exc}", file=sys.stderr)
        raise
