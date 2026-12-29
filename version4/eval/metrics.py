"""Small statistics used by the reports."""
import math


def wilson(successes, total, z=1.96):
    """95% Wilson score interval for a proportion, as percentages. None when total is 0."""
    if not total:
        return None
    p = successes / total
    denom = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denom
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denom
    return (round(100 * max(0.0, centre - half), 1), round(100 * min(1.0, centre + half), 1))


def confusion(pairs):
    """pairs: iterable of (truth: bool, predicted: bool)."""
    tp = fp = fn = tn = 0
    for truth, predicted in pairs:
        if predicted and truth:
            tp += 1
        elif predicted:
            fp += 1
        elif truth:
            fn += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = None
    if precision is not None and recall is not None:
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": precision, "recall": recall, "f1": f1}


def fmt(value):
    return "n/a" if value is None else f"{value:.2f}"


def fmt_share(k, n):
    """k of n as a fraction with its 95% interval, for precision, recall and the like."""
    if not n:
        return "n/a"
    low, high = wilson(k, n)
    return f"{k / n:.2f} ({low / 100:.2f}-{high / 100:.2f})"
