"""Transparent score. Everything that affects a grade is in this file.

1. Start at 100.
2. Each rule that fired subtracts the weight of its worst finding, plus a quarter
   of the weight of every further finding. One rule never costs more than twice
   the weight of its worst finding, so one noisy rule cannot decide the grade alone.
3. A critical finding caps the score at 39. A high finding caps it at 79.
4. A >= 90, B >= 80, C >= 70, D >= 60, otherwise F.
"""
SEVERITIES = ("critical", "high", "medium", "low")
WEIGHTS = {"critical": 40, "high": 20, "medium": 8, "low": 2}
CAPS = {"critical": 39, "high": 79}
GRADES = (("A", 90), ("B", 80), ("C", 70), ("D", 60), ("F", 0))


def grade_findings(pairs):
    """`pairs` is an iterable of (rule_id, severity). Returns (grade, score)."""
    by_rule = {}
    for rule_id, severity in pairs:
        by_rule.setdefault(rule_id, []).append(WEIGHTS[severity])
    lost = 0.0
    for weights in by_rule.values():
        worst = max(weights)
        lost += min(2 * worst, worst + (sum(weights) - worst) / 4)
    score = max(0, int(100 - lost))
    worst_seen = {w for weights in by_rule.values() for w in weights}
    for severity, cap in CAPS.items():
        if WEIGHTS[severity] in worst_seen:
            score = min(score, cap)
    return next(g for g, floor in GRADES if score >= floor), score
