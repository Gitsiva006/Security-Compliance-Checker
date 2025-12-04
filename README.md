# 🔐 Automated Security Compliance Checker

A lightweight and extensible tool that performs **remote Linux security baseline checks via SSH** and generates a **professional HTML compliance report** with scores, risk categories, and remediation guidance.
This project is ideal for IT security monitoring, DevOps audits, cloud server hardening, and cybersecurity learning

## 🚀 Features
✔ SSH-based remote scanning (no agent or installation required)  
✔ Detects critical configuration vulnerabilities including:
- Firewall status
- SSH root login policy
- Password hardening policy
- World-writable files
✔ Categorizes results into PASS / WARN / FAIL  
✔ Computes a **Compliance Score (0 – 100)**  
✔ Provides **remediation steps** for each finding  
✔ Generates an interactive **HTML dashboard report**

The full report includes:
- Risk snapshot
- Check severity
- Findings details
- Remediation steps

📁 Example report located in `reports/example-report.html`

## 🧩 Tech Stack

| Component | Technology |
|----------|-------------|
| Programming Language | Python 3 |
| Remote Access | Paramiko (SSH) |
| Reporting | HTML + Jinja2 |
| Platform | Works on Windows, Linux & Cloud servers |




