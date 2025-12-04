from .base import BaseCheck, CheckResult
class FirewallEnabledCheck(BaseCheck):
    @property
    def check_id(self) -> str:
        return "LINUX_FIREWALL_ENABLED"

    @property
    def name(self) -> str:
        return "Firewall is enabled"

    @property
    def severity(self) -> str:
        return "HIGH"

    def run(self, ssh_client) -> CheckResult:
        # Try UFW first, then firewalld
        cmd = "sudo ufw status 2>/dev/null || sudo systemctl is-active firewalld 2>/dev/null"
        out, err, code = ssh_client.run_command(cmd)
        text = (out + err).lower()

        if "active" in text:
            status = "PASS"
            details = out.strip() or "Firewall appears to be active."
        else:
            status = "FAIL"
            details = (out + err).strip() or "Firewall appears to be disabled or not installed."

        remediation = (
            "Ensure a host-based firewall is installed and enabled. "
            "For example, on Ubuntu: 'sudo apt install ufw && sudo ufw enable'. "
            "Define rules to restrict unnecessary inbound/outbound traffic."
        )

        return CheckResult(
            check_id=self.check_id,
            name=self.name,
            status=status,
            severity=self.severity,
            details=details,
            remediation=remediation,
        )
class SSHRootLoginCheck(BaseCheck):
    @property
    def check_id(self) -> str:
        return "LINUX_SSH_ROOT_LOGIN"

    @property
    def name(self) -> str:
        return "SSH root login is disabled"

    @property
    def severity(self) -> str:
        return "HIGH"

    def run(self, ssh_client) -> CheckResult:
        cmd = "grep -Ei '^PermitRootLogin' /etc/ssh/sshd_config || echo 'PermitRootLogin not set'"
        out, err, code = ssh_client.run_command(cmd)
        text = out.strip().lower()

        if "permitrootlogin" in text and "no" in text:
            status = "PASS"
            details = out.strip()
        else:
            status = "FAIL"
            details = out.strip() or "PermitRootLogin is not explicitly set to 'no'."

        remediation = (
            "Edit /etc/ssh/sshd_config and set 'PermitRootLogin no'. "
            "Then restart SSH: 'sudo systemctl restart sshd' or 'sudo systemctl restart ssh'."
        )

        return CheckResult(
            check_id=self.check_id,
            name=self.name,
            status=status,
            severity=self.severity,
            details=details,
            remediation=remediation,
        )
class PasswordMinLengthCheck(BaseCheck):
    @property
    def check_id(self) -> str:
        return "LINUX_PASSWORD_MIN_LENGTH"

    @property
    def name(self) -> str:
        return "Password minimum length is hardened"

    @property
    def severity(self) -> str:
        return "MEDIUM"

    def run(self, ssh_client) -> CheckResult:
        cmd = "grep -E '^PASS_MIN_LEN' /etc/login.defs || echo 'PASS_MIN_LEN not set'"
        out, err, code = ssh_client.run_command(cmd)
        line = out.strip()

        status = "WARN"
        details = line or "PASS_MIN_LEN not set in /etc/login.defs."
        remediation = (
            "Set PASS_MIN_LEN in /etc/login.defs to at least 12 (e.g., 'PASS_MIN_LEN 12'). "
            "Consider combining with PAM password quality modules."
        )

        try:
            if "PASS_MIN_LEN" in line:
                parts = line.split()
                min_len = int(parts[-1])
                if min_len >= 12:
                    status = "PASS"
                else:
                    status = "FAIL"
                    details = f"PASS_MIN_LEN is {min_len}, which is below recommended 12."
        except Exception:
            # leave as WARN
            pass

        return CheckResult(
            check_id=self.check_id,
            name=self.name,
            status=status,
            severity=self.severity,
            details=details,
            remediation=remediation,
        )
class WorldWritableFilesCheck(BaseCheck):
    @property
    def check_id(self) -> str:
        return "LINUX_WORLD_WRITABLE_FILES"

    @property
    def name(self) -> str:
        return "World-writable files are limited"

    @property
    def severity(self) -> str:
        return "MEDIUM"

    def run(self, ssh_client) -> CheckResult:
        # Count world-writable files (excluding /proc, /sys, etc.)
        cmd = "sudo find / -xdev -type f -perm -0002 2>/dev/null | head -n 50 | wc -l"
        out, err, code = ssh_client.run_command(cmd)

        try:
            count = int(out.strip())
        except ValueError:
            count = -1

        if count == 0:
            status = "PASS"
            details = "No world-writable regular files detected in root filesystem."
        elif 0 < count <= 5:
            status = "WARN"
            details = f"{count} world-writable files detected (first 50 checked)."
        else:
            status = "FAIL"
            details = f"{count} world-writable files detected (first 50 checked)."

        remediation = (
            "Review world-writable files using 'find / -xdev -type f -perm -0002'. "
            "Restrict permissions using chmod, and avoid granting global write unless necessary."
        )
        return CheckResult(
            check_id=self.check_id,
            name=self.name,
            status=status,
            severity=self.severity,
            details=details,
            remediation=remediation,
        )
def get_all_linux_checks():
    return [
        FirewallEnabledCheck(),
        SSHRootLoginCheck(),
        PasswordMinLengthCheck(),
        WorldWritableFilesCheck(),
    ]
