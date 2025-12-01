from core.models import Indicator, IntelRecord


def score_indicator(indicator: Indicator) -> IntelRecord:
    score = 10

    # type weight
    if indicator.type == "ip":
        score += 30
        indicator.labels.append("network")
    elif indicator.type == "domain":
        score += 20
        indicator.labels.append("infrastructure")

    # feed reliability
    score += int(indicator.reliability * 40)

    # seen in many feeds
    if len(indicator.sources) > 1:
        score += 15
        indicator.labels.append("multi-feed")

    # pattern insight
    text = indicator.value.lower()
    if any(k in text for k in ["malware", "c2", "bot", "rat", "trojan"]):
        score += 25
        indicator.labels.append("malicious-pattern")

    # classify
    if score >= 85:
        risk = "CRITICAL"
    elif score >= 65:
        risk = "HIGH"
    elif score >= 40:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    return IntelRecord(
        indicator=indicator,
        reputation_score=min(score, 100),
        risk_level=risk,
    )
