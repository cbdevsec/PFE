"""Predict, per host, whether a hardware or network problem starts in the next 24 h.
Run from the anon/ folder: python train_xgb.py"""
import json
import pandas as pd
import xgboost as xgb
from sklearn.metrics import average_precision_score, precision_recall_curve, precision_score, recall_score
from features import KEYWORDS, HORIZON, build

data, features, slots, _ = build()
thresholds = {}

# drop the last 24 h (future unknown), then split by time with 24 h gaps
data = data[data.index.get_level_values("slot") <= slots[-1 - HORIZON]]
t = data.index.get_level_values("slot")
a, b = slots[int(len(slots) * 0.70)], slots[int(len(slots) * 0.85)]
gap = pd.Timedelta("24h")
train, valid, test = data[t < a - gap], data[(t >= a) & (t < b - gap)], data[t >= b]

for kind in KEYWORDS:
    y = f"y_{kind}"
    print(f"\n=== {kind}: positives train/valid/test = {train[y].sum()}/{valid[y].sum()}/{test[y].sum()}")
    if min(train[y].sum(), valid[y].sum(), test[y].sum()) < 20 or train[y].nunique() < 2:
        print("Not enough examples. Export a longer history or widen the keywords.")
        continue
    model = xgb.XGBClassifier(n_estimators=1000, learning_rate=0.03, max_depth=4,
                              min_child_weight=5, subsample=0.8, colsample_bytree=0.8,
                              eval_metric="aucpr", early_stopping_rounds=50)
    model.fit(train[features], train[y], eval_set=[(valid[features], valid[y])], verbose=False)

    prec, rec, thr = precision_recall_curve(valid[y], model.predict_proba(valid[features])[:, 1])
    f1 = 2 * prec[:-1] * rec[:-1] / (prec[:-1] + rec[:-1] + 1e-9)
    threshold = thr[f1.argmax()]

    p = model.predict_proba(test[features])[:, 1]
    print(f"Test PR-AUC model:    {average_precision_score(test[y], p):.3f}")
    print(f"Test PR-AUC baseline: {average_precision_score(test[y], test[kind + '_7d']):.3f}  (count over last 7 days)")
    print(f"Positive rate:        {test[y].mean():.3f}")
    print(f"At threshold {threshold:.2f}: precision {precision_score(test[y], p >= threshold, zero_division=0):.2f}, "
          f"recall {recall_score(test[y], p >= threshold):.2f}")
    top = pd.Series(model.feature_importances_, index=features).nlargest(5)
    print("Top features:", ", ".join(top.index))
    model.save_model(f"model_{kind}.json")
    thresholds[kind] = float(threshold)

with open("thresholds.json", "w") as f:
    json.dump(thresholds, f)