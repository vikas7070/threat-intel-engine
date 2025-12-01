import argparse
import json
from pathlib import Path

from core.feed_loader import load_all_feeds
from core.store import IndicatorStore
from core.models import Indicator
from core.reputation import score_indicator
from core.enrichment import correlate_with_sentinel


def main():
    parser = argparse.ArgumentParser(description="Threat Intelligence Engine v1")
    parser.add_argument("--feeds", default="data/feeds")
    parser.add_argument("--sentinel", help="Sentinel JSON output")
    parser.add_argument("--out", default="reports/intel-report.json")
    args = parser.parse_args()

    print("[+] Loading feeds...")
    raw_indicators = load_all_feeds(args.feeds)

    store = IndicatorStore()

    for data in raw_indicators.values():
        indicator = Indicator(
            value=data["value"],
            type=data["type"],
            sources=data["sources"],
            reliability=data["reliability"],
        )
        store.add(indicator)

    print("[+] Scoring indicators...")
    records = [score_indicator(i) for i in store.all()]

    matches = []
    if args.sentinel:
        print("[+] Correlating with Sentinel-XDR...")
        matches = correlate_with_sentinel(args.sentinel, records)

    print("\n=== THREAT INTELLIGENCE SUMMARY ===\n")

    records.sort(key=lambda r: r.reputation_score, reverse=True)

    for r in records[:15]:
        print(f"[{r.risk_level}] {r.indicator.value} "
              f"(score={r.reputation_score}, sightings={r.sightings})")

    report = {
        "indicators": [
            {
                "value": r.indicator.value,
                "type": r.indicator.type,
                "sources": r.indicator.sources,
                "reliability": r.indicator.reliability,
                "labels": r.indicator.labels,
                "score": r.reputation_score,
                "risk": r.risk_level,
                "sightings": r.sightings
            }
            for r in records
        ],
        "matches": [
            {
                "indicator": m.indicator,
                "system": m.source_system,
                "entity": m.entity,
                "reference": m.reference
            }
            for m in matches
        ]
    }

    out = Path(args.out)
    out.parent.mkdir(exist_ok=True)

    with out.open("w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"\n[+] Intelligence report saved to {out.resolve()}")


if __name__ == "__main__":
    main()
