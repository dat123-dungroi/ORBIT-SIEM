SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

def max_severity(s1: str, s2: str) -> str:
    r1 = SEVERITY_RANK.get((s1 or "low").lower(), 1)
    r2 = SEVERITY_RANK.get((s2 or "low").lower(), 1)
    return s1.lower() if r1 >= r2 else s2.lower()
