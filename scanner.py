# scanner.py (unchanged)

from typing import List, Dict, Any
from ssh_client import SSHClientWrapper
from checks.linux import get_all_linux_checks
from checks.base import CheckResult
def run_scan(target: Dict[str, Any]) -> List[CheckResult]:
    ssh = SSHClientWrapper(
        host=target["host"],
        port=target.get("port", 22),
        username=target["username"],
        password=target["password"],
    )

    results: List[CheckResult] = []
    try:
        ssh.connect()
        checks = get_all_linux_checks()

        for check in checks:
            try:
                result = check.run(ssh)
                results.append(result)
            except Exception as e:
                results.append(
                    CheckResult(
                        check_id=check.check_id,
                        name=check.name,
                        status="FAIL",
                        severity=check.severity,
                        details=f"Check execution error: {e}",
                        remediation="Review and fix the check implementation or server configuration.",
                    )
                )
    finally:
        ssh.close()

    return results
