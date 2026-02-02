import re
import argparse
from collections import Counter
from pathlib import Path

EVENT_PATTERNS = {
    "FAILED_LOGIN": r"Failed password",
    "INVALID_USER": r"Invalid user",
    "SUCCESS_LOGIN": r"Accepted password",
}


FAILED_PATTERN = re.compile(r"Failed password.*from (?P<ip>\d+\.\d+\.\d+\.\d+)")

IP_PATTERN = re.compile(r"from (?P<ip>\d+\.\d+\.\d+\.\d+)")


def read_lines(path: Path) -> list[str]:
    if not path.exists():
        raise FileNotFoundError(f"Log dosyası bulunamadı: {path}")
    return path.read_text(encoding="utf-8", errors="ignore").splitlines()

def extract_failed_ips(lines: list[str]) -> list[str]:
    ips = []
    for line in lines:
        m = FAILED_PATTERN.search(line)
        if m:
            ips.append(m.group("ip"))
    return ips

def classify_event(line: str) -> str | None:
    for event, pattern in EVENT_PATTERNS.items():
        if re.search(pattern, line):
            return event
    return None

def extract_ip(line: str) -> str | None:
    m = IP_PATTERN.search(line)
    return m.group("ip") if m else None

def write_report_txt(  #Writes only Report
    out_path: Path,
    log_path: Path,
    event_counter: Counter,
    ip_event_counter: dict[str, Counter],
    top_failed: list[tuple[str, int]],
    alerts: list[str],
):
    lines = []

    lines.append(f"Log dosyası: {log_path.resolve()}")
    lines.append("")

    lines.append("Event dağılımı:")
    for event, count in event_counter.most_common():
        lines.append(f"- {event}: {count}")
    lines.append("")

    lines.append("IP bazlı event özeti:")
    for ip, ev_counter in sorted(ip_event_counter.items()):
        lines.append(f"- {ip}")
        for ev, cnt in ev_counter.most_common():
            lines.append(f"   {ev}: {cnt}")
    lines.append("")

    lines.append("En çok failed login gelen IP'ler:")
    for ip, cnt in top_failed:
        lines.append(f"- {ip}: {cnt}")
    lines.append("")

    lines.append("Alarmlar:")
    if alerts:
        for alert in alerts:
            lines.append(f"- {alert}")
    else:
        lines.append("- Alarm yok")

    out_path.write_text("\n".join(lines), encoding="utf-8")



def main():
    parser = argparse.ArgumentParser(description="System Log Analyzer (MVP)")
    parser.add_argument("--file", type=str, default="logs/auth.log", help="Log dosyası yolu")
    parser.add_argument("--threshold", type=int, default=3, help="Alarm eşiği (>=)")
    args = parser.parse_args()

    log_path = Path(args.file)

    lines = read_lines(log_path)
    failed_ips = extract_failed_ips(lines)

    event_list = []
    for line in lines:
        event = classify_event(line)
        if event:
            event_list.append(event)
        
    event_counter = Counter(event_list)

    print("\nEvent dağılımı:")
    for event, count in event_counter.items():
        print(f"- {event}: {count}")

    print("\nIP BAZLI EVENT OZETI BASLIYOR")
     
        
    # IP -> event sayımı
    ip_event_counter = {}

    for line in lines:
        ip = extract_ip(line)
        event = classify_event(line)

        if ip and event:
            if ip not in ip_event_counter:
                ip_event_counter[ip] = Counter()
            ip_event_counter[ip][event] += 1

    print("\nIP bazlı event özeti:")
    for ip, ev_counter in sorted(ip_event_counter.items()):
        print(f"- {ip}")
        for ev, cnt in ev_counter.most_common():
            print(f"   {ev}: {cnt}")
    
    print(f"Okunan dosya: {log_path.resolve()}")
    print(f"Toplam satır: {len(lines)}")
    print(f"Failed login sayısı: {len(failed_ips)}")

    counter = Counter(failed_ips)

    print("\nEn çok failed login gelen IP'ler:")
    for ip, count in counter.most_common(10):
        print(f"- {ip}: {count}")
    # Alarm hesapla (threshold)
    suspicious = [ip for ip, c in counter.items() if c >= args.threshold]
    if suspicious:
        print(f"\n🚨 ALARM (>= {args.threshold} failed): {', '.join(suspicious)}")
    else:
        print("\nAlarm yok.")

    # Rapor için veriler
    top_failed = counter.most_common(10)
    alerts = [
        f"Brute-force şüphesi: {ip} (failed >= {args.threshold})"
        for ip in suspicious
    ]

    write_report_txt(
        out_path=Path("report.txt"),
        log_path=log_path,
        event_counter=event_counter,
        ip_event_counter=ip_event_counter,
        top_failed=top_failed,
        alerts=alerts,
    )

    print("\n✅ report.txt dosyası oluşturuldu")

if __name__ == "__main__":
    main()

