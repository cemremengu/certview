"""Exercise a built certview with a disposable local CA. Requires Python 3 and openssl."""
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading

binary = Path(sys.argv[1]).resolve()
root = Path(__file__).resolve().parents[1]

def check(*args, data=None, ok=True):
    result = subprocess.run([binary, *args], input=data, capture_output=True, timeout=20)
    assert (result.returncode == 0) == ok, (args, result.stderr)
    assert b'\x1b' not in result.stdout
    return result.stdout.decode() if ok else result.stderr.decode()

def openssl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)

def live():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("server.crt", "server.key")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(15)
        listener.listen()
        def accept():
            with listener.accept()[0] as conn:
                with ctx.wrap_socket(conn, server_side=True):
                    pass
        worker = threading.Thread(target=accept, daemon=True)
        worker.start()
        report = json.loads(check("--ca-file", "ca.pem", "--json",
                                  "127.0.0.1:" + str(listener.getsockname()[1])))
        worker.join(15)
        return report["trust"]

def test():
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3",
            "-subj", "/CN=certview test root", "-addext", "basicConstraints=critical,CA:TRUE",
            "-keyout", "ca.key", "-out", "ca.pem")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=server.test",
            "-keyout", "server.key", "-out", "server.csr")
    for ip in ("127.0.0.1", "127.0.0.2"):
        Path("ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature\n"
                               "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:server.test,IP:"+ip+"\n")
        openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-set_serial", "42", "-extfile", "ext", "-days", "2", "-out", "server.crt")
        trust = live()
        assert trust["verified"] == (ip == "127.0.0.1"), trust
        assert trust["hostname"] == "127.0.0.1"
    openssl("x509", "-in", "server.crt", "-outform", "DER", "-out", "binary.cer")
    pem = Path("server.crt").read_bytes()
    chain = pem + Path("ca.pem").read_bytes()
    der = Path("binary.cer").read_bytes()
    assert not json.loads(check("-j","server.crt"))["trust"]["verified"]
    assert not json.loads(check("-j",data=chain))["trust"]["verified"]
    report = json.loads(check("-j","--ca-file","ca.pem",data=chain))
    assert len(report["certificates"]) == 2
    assert report["trust"]["verified"]
    assert report["trust"]["path"] == ["certview test root","server.test"]
    leaf = report["certificates"][0]
    assert leaf["ca"] is False and leaf["serial_number"] == "2A"
    assert leaf["post_quantum"] == {"status": "no", "public_key": False, "signature": False}
    assert "No — classical key and signature" in check("server.crt")
    openssl("req", "-x509", "-newkey", "ML-DSA-65", "-nodes", "-days", "3", "-subj", "/CN=pq root",
            "-keyout", "pq.key", "-out", "pq.pem")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "pq.pem", "-CAkey", "pq.key",
            "-set_serial", "7", "-days", "2", "-out", "mixed.crt")
    pq = json.loads(check("-j","pq.pem"))["certificates"][0]
    assert pq["post_quantum"]["status"] == "ready" and pq["public_key"] == "ML-DSA-65", pq
    assert "Yes — post-quantum key and signature" in check("pq.pem")
    assert json.loads(check("-j","mixed.crt"))["certificates"][0]["post_quantum"]["status"] == "partial"
    assert leaf["sha256"] == json.loads(check("-j","binary.cer"))["certificates"][0]["sha256"]
    assert "Subject Alternative Names" in check("server.crt")
    assert "Key usage" in check("--no-color","-",data=der)
    assert "Fingerprints" not in check("--expiry","server.crt")
    assert "Verified" in check("--ca-file","ca.pem","-c","server.crt")
    assert "X509v3" in check("-d","server.crt")
    private = Path("server.key").read_bytes()
    verbose = check("--verbose",data=private+pem)
    assert "BEGIN CERTIFICATE" in verbose and "PRIVATE KEY" not in verbose
    assert "no X.509" in check("-",data=private,ok=False)
    for invalid in (b"", b"bad", der+b"foo", pem+b"-----BEGIN CERTIFICATE-----"):
        check("-",data=invalid,ok=False)
    check("--tui","server.crt",ok=False)
    check("-j","-e","server.crt",ok=False)
    check("missing.crt",ok=False)
    check("--oops",ok=False)
    if os.name == "posix":
        tui()
    print("Passed certificate, TLS, CLI and terminal checks")

def tui():
    import fcntl, pty, select, struct, termios, time
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ,struct.pack("HHHH",28,90,0,0))
    initial = termios.tcgetattr(slave)
    proc = subprocess.Popen([binary,"--tui","--no-color","server.crt"], stdin=slave,stdout=slave,stderr=slave)
    def see(marker):
        capture=b""
        deadline=time.monotonic()+8
        while marker not in capture and time.monotonic()<deadline:
            if select.select([master],[],[],0.3)[0]:
                capture+=os.read(master,65536)
        assert marker in capture, capture[-500:]
    try:
        for tab in [b"[General]",b"[Details]",b"[Certification Path]"]:
            see(tab)
            os.write(master,b"q" if b"Path" in tab else b"\t")
        assert proc.wait(timeout=5)==0
        assert termios.tcgetattr(slave)==initial
    finally:
        if proc.poll() is None: proc.kill()
        os.close(master)
        os.close(slave)

with tempfile.TemporaryDirectory() as work:
    original = os.getcwd()
    try:
        os.chdir(work)
        test()
    finally:
        os.chdir(original)
