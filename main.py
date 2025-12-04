import argparse
from scanner import run_scan
from report import generate_html_report
def main():
    parser = argparse.ArgumentParser(
        description="Automated Security Compliance Checker"
    )
    parser.add_argument(
        "--host",
        required=True,
        help="Target server IP or hostname (e.g., 192.168.1.10)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=22,
        help="SSH port (default: 22)",
    )
    parser.add_argument(
        "--username",
        required=True,
        help="SSH username (e.g., ubuntu, root, ec2-user)",
    )
    parser.add_argument(
        "--password",
        required=True,
        help="SSH password for the target user",
    )

    args = parser.parse_args()

    target = {
        "host": args.host,
        "port": args.port,
        "username": args.username,
        "password": args.password,
    }

    target_name = f"{args.username}@{args.host}:{args.port}"

    print(f"[*] Running compliance scan on target: {target_name}")

    results = run_scan(target)

    # Basic console summary
    for r in results:
        print(f"[{r.status}] {r.check_id} - {r.name}")

    report_path = generate_html_report(target_name, results)
    print(f"[*] HTML report generated at: {report_path}")


if __name__ == "__main__":
    main()
