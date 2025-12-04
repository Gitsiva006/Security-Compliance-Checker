import time
from typing import Tuple
import paramiko
from config import DEFAULT_SSH_TIMEOUT
class SSHClientWrapper:
    def __init__(self, host: str, port: int, username: str, password: str):
        # Allow IPv6-style [addr] and keep it harmless for IPv4
        self.host = host.strip("[]")
        self.port = port
        self.username = username
        self.password = password
        self.client: paramiko.SSHClient | None = None

    def connect(self) -> None:
        """
        Establish an SSH connection if not already connected.
        """
        if self.client is not None:
            return

        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        self.client.connect(
            hostname=self.host,
            port=self.port,
            username=self.username,
            password=self.password,
            timeout=DEFAULT_SSH_TIMEOUT,
            auth_timeout=DEFAULT_SSH_TIMEOUT,
            banner_timeout=DEFAULT_SSH_TIMEOUT,
            look_for_keys=False,   # don't search local SSH keys
            allow_agent=False,     # don't use SSH agent
        )

    def run_command(self, command: str) -> Tuple[str, str, int]:
        
        if self.client is None:
            self.connect()

        assert self.client is not None  # for type checkers

        transport = self.client.get_transport()
        if transport is None or not transport.is_active():
            # Reconnect if needed
            self.client = None
            self.connect()
            transport = self.client.get_transport()

        chan = transport.open_session()
        chan.settimeout(DEFAULT_SSH_TIMEOUT)
        chan.exec_command(command)

        stdout_chunks: list[str] = []
        stderr_chunks: list[str] = []
        exit_status: int | None = None

        deadline = time.time() + DEFAULT_SSH_TIMEOUT

        try:
            while True:
                # Read stdout if available
                if chan.recv_ready():
                    data = chan.recv(4096)
                    if data:
                        stdout_chunks.append(data.decode("utf-8", errors="ignore"))

                # Read stderr if available
                if chan.recv_stderr_ready():
                    data = chan.recv_stderr(4096)
                    if data:
                        stderr_chunks.append(data.decode("utf-8", errors="ignore"))

                # Check if command finished
                if chan.exit_status_ready():
                    exit_status = chan.recv_exit_status()
                    break

                # Timeout condition
                if time.time() > deadline:
                    exit_status = 124  # timeout-like status
                    break

                # Avoid busy-waiting
                time.sleep(0.1)
        finally:
            chan.close()

        out = "".join(stdout_chunks) if stdout_chunks else "(no stdout)"
        err = "".join(stderr_chunks) if stderr_chunks else ""

        return out, err, exit_status

    def close(self) -> None:
        """
        Close the SSH connection.
        """
        if self.client is not None:
            self.client.close()
            self.client = None
