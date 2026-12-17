import random
from datetime import datetime, timedelta


def generate_logs(filename="auth.log"):
    base_time = datetime(2026, 12, 17, 10, 0, 0)
    normal_ips = ["192.168.1.10", "192.168.1.24", "10.0.0.15", "172.16.0.8"]
    attacker_ip = "203.0.113.88"

    lines = []

    for i in range(25):
        ts = (base_time + timedelta(seconds=i * 18)).strftime("%b %d %H:%M:%S")
        ip = random.choice(normal_ips)
        user = random.choice(["devuser", "deploy", "ubuntu"])
        if random.random() < 0.8:
            lines.append(
                f"{ts} soc-lab sshd[1024]: Accepted password for {user} from {ip} port {random.randint(40000, 60000)} ssh2"
            )
        else:
            lines.append(
                f"{ts} soc-lab sshd[1024]: Failed password for {user} from {ip} port {random.randint(40000, 60000)} ssh2"
            )

    attack_start = base_time + timedelta(minutes=8)
    for j in range(9):
        ts = (attack_start + timedelta(seconds=j * 12)).strftime("%b %d %H:%M:%S")
        target_user = "root" if j % 2 == 0 else "admin"
        lines.append(
            f"{ts} soc-lab sshd[2048]: Failed password for invalid user {target_user} from {attacker_ip} port {51000 + j} ssh2"
        )

    ts_after = (attack_start + timedelta(seconds=120)).strftime("%b %d %H:%M:%S")
    lines.append(
        f"{ts_after} soc-lab sshd[2048]: Accepted password for root from {attacker_ip} port 51099 ssh2"
    )

    with open(filename, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"[+] Generated {len(lines)} sample log entries in '{filename}'")


if __name__ == "__main__":
    generate_logs()
