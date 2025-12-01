from core.models import Indicator


class IndicatorStore:
    def __init__(self):
        self.data = {}

    def add(self, indicator: Indicator):
        if indicator.value not in self.data:
            self.data[indicator.value] = indicator
        else:
            existing = self.data[indicator.value]
            existing.sources = list(set(existing.sources + indicator.sources))
            existing.reliability = max(existing.reliability, indicator.reliability)
            existing.labels = list(set(existing.labels + indicator.labels))

    def all(self):
        return list(self.data.values())
