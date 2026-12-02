from app import config
from app.detectors import ml, rules


def detect(text: str, use_ml: bool | None = None) -> tuple[float, list[str]]:
    """Returns (score 0-1, triggered rule names).
    Rules score r aur ML probability p: p>=0.5 ho to hit record hota hai. Combine:
      * koi rule independently flag nahi kiya (hits khaali) -> max(r, p)   (dampened 'mention' matches ML ko boost nahi karte)
      * kam se kam ek rule ne flag kiya                      -> noisy-OR(r, p) (do kamzor, alag signals milkar escalate hote hain)"""
    use_ml = config.USE_ML if use_ml is None else use_ml
    score, hits = rules.scan(text)
    if use_ml:
        p = ml.predict(text)
        if p is not None and p >= 0.5:
            hits = hits + [f"ml:{p:.2f}"]
            score = 1 - (1 - score) * (1 - p) if any(not h.startswith(('ml:', 'obf:')) for h in hits[:-1]) else max(score, p)
    return round(score, 4), hits
