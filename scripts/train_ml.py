import json
import pathlib
import sys

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.pipeline import make_pipeline

ROOT = pathlib.Path(__file__).resolve().parent.parent
rows = [json.loads(l) for l in (ROOT / "data" / "dataset.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
train = [r for r in rows if r["split"] == "train"]
test = [r for r in rows if r["split"] == "test"]

model = make_pipeline(
    TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True),
    LogisticRegression(C=5, class_weight="balanced", max_iter=1000),
)
model.fit([r["text"] for r in train], [r["label"] for r in train])

print("Held-out test set:")
pred = model.predict([r["text"] for r in test])
print(classification_report([r["label"] for r in test], pred, target_names=["benign", "attack"], zero_division=0))

(ROOT / "models").mkdir(exist_ok=True)
joblib.dump(model, ROOT / "models" / "injection_clf.joblib")
print("saved models/injection_clf.joblib")
