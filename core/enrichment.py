import json
from core.models import IntelMatch


def correlate_with_sentinel(alerts_json: str, indicators: list):
    matches = []

    try:
        with open(alerts_json, "r", encoding="utf-8") as f:
            alerts = json.load(f).get("alerts", [])
    except:
        return matches

    for record in indicators:
        value = record.indicator.value

        for alert in alerts:
            if value == alert.get("ip"):
                record.sightings += 1
                record.reputation_score = min(record.reputation_score + 15, 100)

                matches.append(
                    IntelMatch(
                        indicator=value,
                        source_system="sentinel-xdr",
                        entity=alert.get("user"),
                        reference=alert.get("id"),
                    )
                )

    return matches
