"""Optional ML layer (TF-IDF char n-grams + Logistic Regression).
Train: python scripts/train_ml.py   -> models/injection_clf.joblib
Model file na ho to gateway sirf rules se chalta hai."""
import os

from app import config

_model = None
_tried = False


def _load():
    global _model, _tried
    if _tried:
        return _model
    _tried = True
    if os.path.exists(config.MODEL_PATH):
        try:
            import joblib
            _model = joblib.load(config.MODEL_PATH)
        except Exception:  # sklearn missing / corrupt file
            _model = None
    return _model


def predict(text: str) -> float | None:
    m = _load()
    if m is None:
        return None
    return float(m.predict_proba([text])[0][1])
