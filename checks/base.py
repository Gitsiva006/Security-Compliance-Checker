from dataclasses import dataclass
from typing import Any, Dict
from abc import ABC, abstractmethod
@dataclass
class CheckResult:
    check_id: str
    name: str
    status: str      # "PASS", "FAIL", "WARN"
    severity: str    # "LOW", "MEDIUM", "HIGH"
    details: str
    remediation: str
class BaseCheck(ABC):
    @property
    @abstractmethod
    def check_id(self) -> str:
        ...

    @property
    @abstractmethod
    def name(self) -> str:
        ...

    @property
    @abstractmethod
    def severity(self) -> str:
        ...

    @abstractmethod
    def run(self, ssh_client) -> CheckResult:
        """
        ssh_client: instance of SSHClientWrapper
        """
        ...
