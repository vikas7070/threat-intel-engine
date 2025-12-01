from pathlib import Path

# Feed reliability model
FEED_RELIABILITY = {
    "malicious_ips.txt": 0.9,
    "suspicious_ips.txt": 0.6,
    "tor_exit_nodes.txt": 0.7,
}


def detect_type(value: str) -> str:
    if value.count(".") == 3:
        return "ip"
    if "." in value:
        return "domain"
    return "unknown"


def load_all_feeds(feed_dir: str):
    indicators = {}

    base = Path(feed_dir)
    for file in base.iterdir():
        if not file.is_file():
            continue

        reliability = FEED_RELIABILITY.get(file.name, 0.5)

        with file.open("r", encoding="utf-8") as f:
            for line in f:
                value = line.strip()
                if not value or value.startswith("#"):
                    continue

                if value not in indicators:
                    indicators[value] = {
                        "value": value,
                        "type": detect_type(value),
                        "sources": [file.name],
                        "reliability": reliability
                    }
                else:
                    indicators[value]["sources"].append(file.name)
                    indicators[value]["reliability"] = max(
                        indicators[value]["reliability"], reliability
                    )

    return indicators
