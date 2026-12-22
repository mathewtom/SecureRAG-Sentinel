"""Exercise the actual Rego policies against an isolated loopback OPA server."""

import os
import socket
import subprocess
import time

import httpx
import pytest


@pytest.fixture(scope="session")
def opa_server():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = "127.0.0.1:%d" % sock.getsockname()[1]
    url = "http://" + address
    process = subprocess.Popen([
        os.getenv("OPA_BIN", "opa"), "run", "--server", "--addr", address,
        "--authorization=basic", "--skip-version-check", "--log-level=error", "policies",
    ])
    try:
        with httpx.Client(timeout=1, trust_env=False) as client:
            for _ in range(100):
                if process.poll() is not None:
                    pytest.fail("OPA stopped before readiness")
                try:
                    if client.get(url + "/health").status_code == 200:
                        break
                except httpx.TransportError:
                    pass
                time.sleep(0.05)
            else:
                pytest.fail("OPA did not become ready")
        with pytest.MonkeyPatch.context() as env:
            env.setenv("OPA_URL", url)
            yield url
    finally:
        process.terminate()
        process.wait(timeout=5)
