import math


def squash(x: float, k: float = 2.5) -> float:
    """Map an accumulated risk weight (>=0) to a 0..1 score."""
    return round(1 - math.exp(-max(x, 0) / k), 4)
