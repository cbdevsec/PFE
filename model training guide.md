# XGBoost Model Building Guide: Training and Testing on the Wazuh + Zabbix + GLPI Dataset

A step-by-step guide to build, train, tune, evaluate, explain and deploy an **XGBoost** model using the curated dataset produced in the *Data Collection Guide* (`train.parquet`, `val.parquet`, `test.parquet`).

> This guide assumes the **supervised** setup: one row = one host in one time window, with a binary `label` (for example "incident in the next 24 h"). Variants for multi-class, regression and the no-label case are in section 14.

---

## Table of contents

1. [What you are building](#1-what-you-are-building)
2. [Step 0: Environment and project layout](#2-step-0-environment-and-project-layout)
3. [Step 1: Load the data and check it](#3-step-1-load-the-data-and-check-it)
4. [Step 2: Define features and target](#4-step-2-define-features-and-target)
5. [Step 3: Prepare features for XGBoost](#5-step-3-prepare-features-for-xgboost)
6. [Step 4: Build baselines first](#6-step-4-build-baselines-first)
7. [Step 5: Train the first XGBoost model](#7-step-5-train-the-first-xgboost-model)
8. [Step 6: Handle class imbalance](#8-step-6-handle-class-imbalance)
9. [Step 7: Evaluate correctly](#9-step-7-evaluate-correctly)
10. [Step 8: Choose the decision threshold](#10-step-8-choose-the-decision-threshold)
11. [Step 9: Tune hyperparameters (walk-forward validation)](#11-step-9-tune-hyperparameters-walk-forward-validation)
12. [Step 10: Final training and the one-time test](#12-step-10-final-training-and-the-one-time-test)
13. [Step 11: Explain the model](#13-step-11-explain-the-model)
14. [Variants: multi-class, regression, no labels](#14-variants-multi-class-regression-no-labels)
15. [Step 12: Save, load and run inference](#15-step-12-save-load-and-run-inference)
16. [Step 13: Monitoring and retraining](#16-step-13-monitoring-and-retraining)
17. [Troubleshooting](#17-troubleshooting)
18. [Full training script](#18-full-training-script)
19. [Final checklist](#19-final-checklist)

---

## 1. What you are building

```
data/curated/train.parquet ─┐
data/curated/val.parquet  ──┼─► features + target ─► XGBoost ─► probability of incident
data/curated/test.parquet ──┘                          │
                                                       ├─► threshold ─► alert / no alert
                                                       └─► SHAP ─► explanation per prediction
```

**Why XGBoost fits this data:**
- Handles **tabular** data with mixed numeric and categorical columns.
- Handles **missing values natively** (important for Zabbix gaps).
- Does not need feature scaling.
- Captures non-linear interactions (for example high CPU *and* many failed logins).
- Works well with imbalanced data when configured properly.
- Fast, and easy to explain with SHAP.

**Roles of the three splits (never mix them):**

| Split | Used for |
|---|---|
| `train` | Fitting the model |
| `val` | Early stopping, hyperparameter tuning, choosing the threshold |
| `test` | **One** final evaluation. Never used for any decision |

---

## 2. Step 0: Environment and project layout

```bash
source .venv/bin/activate
pip install xgboost scikit-learn pandas pyarrow numpy matplotlib shap optuna joblib
python -c "import xgboost; print(xgboost.__version__)"   # use 2.x
```

Add to the project from the first guide:

```
ml-dataset/
├── data/curated/{train,val,test}.parquet
├── models/                 # saved models and metadata
├── reports/                # metrics, plots, SHAP figures
└── src/
    ├── train.py            # full pipeline (section 18)
    ├── tune.py             # Optuna search
    ├── evaluate.py
    └── predict.py          # inference
```

Set a global random seed everywhere (`SEED = 42`) for reproducibility.

---

## 3. Step 1: Load the data and check it

```python
import pandas as pd, numpy as np

SEED = 42
train = pd.read_parquet("data/curated/train.parquet")
val   = pd.read_parquet("data/curated/val.parquet")
test  = pd.read_parquet("data/curated/test.parquet")

for name, d in [("train", train), ("val", val), ("test", test)]:
    print(f"{name:5s} rows={len(d):>9,}  hosts={d.master_id.nunique():>4}  "
          f"period={d.window_start.min():%Y-%m-%d} -> {d.window_start.max():%Y-%m-%d}  "
          f"positives={d.label.mean():.3%}")
```

**Stop and fix before training if:**
- Any split has **zero or very few positives** (fewer than ~50 is hard to learn or evaluate). Widen the time range or relax the label definition.
- Periods overlap between splits (leakage).
- The positive rate differs wildly between splits (note it, it affects metrics).
- `(master_id, window_start)` has duplicates.

```python
assert train.window_start.max() < val.window_start.min() < test.window_start.min()
assert not train.duplicated(["master_id", "window_start"]).any()
```

---

## 4. Step 2: Define features and target

Separate **identifiers** (not features) from **features**.

```python
TARGET = "label"
ID_COLS = ["master_id", "window_start"]       # keep for analysis, NOT for training

# Optional: columns that would leak the label or are circular. Add yours here.
LEAKY = []        # e.g. ["wz_high_sev"] if your label is derived from high-severity Wazuh alerts

CAT_COLS = ["type", "os_name", "manufacturer", "model", "location"]   # from GLPI
CAT_COLS = [c for c in CAT_COLS if c in train.columns]

FEATURES = [c for c in train.columns
            if c not in ID_COLS + [TARGET] + LEAKY]
NUM_COLS = [c for c in FEATURES if c not in CAT_COLS]
print(len(FEATURES), "features:", len(NUM_COLS), "numeric,", len(CAT_COLS), "categorical")
```

Rules for the feature list:
- **Never** use `master_id` or `window_start` as features. The model would memorize hosts or dates and fail on new ones.
- Remove any feature that **uses information from after the window** (review the data guide, section 11).
- Remove features that are constant or more than ~99% missing.

```python
nunique = train[FEATURES].nunique(dropna=False)
const = nunique[nunique <= 1].index.tolist()
FEATURES = [c for c in FEATURES if c not in const]
```

---

## 5. Step 3: Prepare features for XGBoost

XGBoost needs almost no preprocessing. You only handle categoricals and column types.

### 5.1 Categorical columns (native support)

Use pandas `category` dtype with **the same categories in all splits**, learned from train only. Unknown categories in val/test become `NaN`, which XGBoost handles.

```python
def prepare(df, cat_cols, cat_maps=None):
    X = df[FEATURES].copy()
    if cat_maps is None:                       # fit on train only
        cat_maps = {}
        for c in cat_cols:
            X[c] = X[c].fillna("unknown").astype(str)
            vc = X[c].value_counts()
            keep = vc[vc >= 20].index          # group rare categories
            X[c] = X[c].where(X[c].isin(keep), "other")
            cat_maps[c] = sorted(X[c].unique())
    for c in cat_cols:                         # apply to every split
        X[c] = X[c].fillna("unknown").astype(str)
        X[c] = pd.Categorical(X[c], categories=cat_maps[c])   # unseen -> NaN
    for c in X.columns.difference(cat_cols):   # numeric dtypes
        X[c] = pd.to_numeric(X[c], errors="coerce").astype("float32")
    return X, cat_maps

X_train, CAT_MAPS = prepare(train, CAT_COLS)
X_val,   _        = prepare(val,   CAT_COLS, CAT_MAPS)
X_test,  _        = prepare(test,  CAT_COLS, CAT_MAPS)
y_train, y_val, y_test = train[TARGET].values, val[TARGET].values, test[TARGET].values
```

> Note: in `prepare`, the rare-category grouping on train happens once. For val/test, categories absent from `CAT_MAPS` (including "other" candidates) simply become `NaN`. This is acceptable; it mimics real-world unseen assets.

### 5.2 What you do **not** need

| Action | Needed for XGBoost? |
|---|---|
| Scaling / standardization | No |
| Imputing missing values | No (keep `NaN` and the `_missing` flags) |
| One-hot encoding | No (use native categorical, or one-hot if you prefer) |
| Log transforms for skewed counts | No (trees are invariant), optional for readability |
| Removing outliers | No, and often harmful here (outliers may be real incidents) |

---

## 6. Step 4: Build baselines first

A model is only "good" relative to a baseline. Always compute these on **val** before XGBoost:

```python
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler

# 1) Prevalence baseline: PR-AUC of a random model equals the positive rate
print("Random PR-AUC ~", y_val.mean())

# 2) Simple rule baseline: "many Wazuh alerts recently" or "high CPU"
rule_score = val["wz_alert_count_roll24"].fillna(0)          # adapt to your columns
print("Rule PR-AUC:", average_precision_score(y_val, rule_score))

# 3) Logistic regression on numeric features
lr = make_pipeline(SimpleImputer(strategy="median"), StandardScaler(),
                   LogisticRegression(max_iter=1000, class_weight="balanced"))
lr.fit(X_train[NUM_COLS], y_train)
p = lr.predict_proba(X_val[NUM_COLS])[:, 1]
print("LogReg PR-AUC:", average_precision_score(y_val, p), " ROC-AUC:", roc_auc_score(y_val, p))
```

If XGBoost does not clearly beat the rule baseline, the problem is usually the **label or features**, not the algorithm.

---

## 7. Step 5: Train the first XGBoost model

```python
import xgboost as xgb

model = xgb.XGBClassifier(
    objective="binary:logistic",
    n_estimators=2000,            # upper bound; early stopping picks the real number
    learning_rate=0.05,
    max_depth=6,
    min_child_weight=5,
    subsample=0.8,
    colsample_bytree=0.8,
    reg_lambda=1.0,
    reg_alpha=0.0,
    gamma=0.0,
    tree_method="hist",
    enable_categorical=True,
    eval_metric="aucpr",          # PR-AUC: right metric for rare positives
    early_stopping_rounds=100,
    n_jobs=-1,
    random_state=SEED,
)

model.fit(
    X_train, y_train,
    eval_set=[(X_train, y_train), (X_val, y_val)],
    verbose=50,
)
print("Best iteration:", model.best_iteration, " best val aucpr:", model.best_score)
```

**How early stopping works:** training stops when the *last* `eval_set` (here `val`) has not improved for 100 rounds. It keeps the best iteration, so you do not guess `n_estimators`.

### 7.1 Learning curves (diagnose overfitting)

```python
import matplotlib.pyplot as plt
res = model.evals_result()
plt.plot(res["validation_0"]["aucpr"], label="train")
plt.plot(res["validation_1"]["aucpr"], label="val")
plt.axvline(model.best_iteration, ls="--", c="gray")
plt.xlabel("boosting round"); plt.ylabel("PR-AUC"); plt.legend()
plt.savefig("reports/learning_curve.png", dpi=150, bbox_inches="tight")
```

| What you see | Meaning | Action |
|---|---|---|
| Train ≈ val, both low | Underfitting | Deeper trees, more features, lower regularization |
| Train high, val much lower | Overfitting | Lower `max_depth`, raise `min_child_weight`, `gamma`, `reg_lambda`, lower `subsample`/`colsample` |
| Val peaks early then drops | Overfitting after a point | Early stopping handles it; lower `learning_rate` |
| Val noisy | Few positives | Get more data, or use fewer/stronger features |

---

## 8. Step 6: Handle class imbalance

Incidents are rare, often under 1%. Three tools, from simplest to heaviest:

### 8.1 `scale_pos_weight` (recommended start)

```python
neg, pos = (y_train == 0).sum(), (y_train == 1).sum()
spw = neg / pos
print("scale_pos_weight =", round(spw, 1))
model.set_params(scale_pos_weight=spw)
```

Heuristic: try `spw`, `sqrt(spw)` and `1`. A full ratio sometimes over-weights positives and destroys precision. Compare on **val PR-AUC** (not accuracy).

### 8.2 Undersampling negatives

Keep all positives and a random 10-30% of negatives (or all negatives *near* incidents). Faster, but the probabilities are no longer calibrated (see 10.3).

### 8.3 What to avoid

- **SMOTE on time-series/host data**: it creates unrealistic synthetic rows mixing different hosts and times. Prefer weights.
- **Optimizing accuracy**: a model that always says "no incident" has 99% accuracy.
- **Resampling val/test**: they must keep the real distribution.

---

## 9. Step 7: Evaluate correctly

### 9.1 Metrics

| Metric | Use | Note |
|---|---|---|
| **PR-AUC** (average precision) | Main metric with rare positives | Baseline equals prevalence |
| **ROC-AUC** | Secondary, ranking quality | Looks optimistic when positives are rare |
| **Precision / Recall / F1 at a threshold** | Operational quality | Depends on threshold |
| **Recall at fixed precision** (for example precision >= 0.5) | What the SOC/ops team actually cares about | |
| **False alarms per day** | Alert fatigue | Count of false positives / days / hosts |
| **Confusion matrix** | Understand error types | |
| **Brier score / calibration curve** | If you use probabilities as risk | |

```python
from sklearn.metrics import (average_precision_score, roc_auc_score, precision_recall_curve,
                             precision_score, recall_score, f1_score, confusion_matrix,
                             brier_score_loss, classification_report)

def report(y, proba, thr, name=""):
    pred = (proba >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    out = {
        "split": name,
        "pr_auc": average_precision_score(y, proba),
        "roc_auc": roc_auc_score(y, proba),
        "threshold": thr,
        "precision": precision_score(y, pred, zero_division=0),
        "recall": recall_score(y, pred),
        "f1": f1_score(y, pred),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "brier": brier_score_loss(y, proba),
    }
    return out

proba_val = model.predict_proba(X_val)[:, 1]
print(report(y_val, proba_val, 0.5, "val"))
```

### 9.2 Evaluate by slices

Aggregate metrics can hide failures. Check performance per:
- **Asset type / OS / location** (is it only good on servers?)
- **Time period** (month by month: is it stable?)
- **Hosts never seen in training** (generalization)

```python
v = val.assign(proba=proba_val)
for col in ["type", "os_name"]:
    for k, g in v.groupby(col):
        if g.label.sum() >= 5:
            print(col, k, round(average_precision_score(g.label, g.proba), 3), int(g.label.sum()))
```

### 9.3 Event-level evaluation (more realistic)

Consecutive windows around one incident are highly correlated. Report also: "of the N real incidents, how many had **at least one** alert in the 24 h before them (lead time)?" and "how many alerts were raised per true incident?". This is what operators feel in practice.

---

## 10. Step 8: Choose the decision threshold

The default `0.5` is almost never right for imbalanced data. Choose it on **val**, based on a business requirement.

### 10.1 Pick by target precision (fewer false alarms)

```python
prec, rec, thr = precision_recall_curve(y_val, proba_val)
prec, rec = prec[:-1], rec[:-1]          # align with thr (thr has len-1 entries)

TARGET_PRECISION = 0.50
ok = prec >= TARGET_PRECISION
THRESHOLD = thr[ok][np.argmax(rec[ok])] if ok.any() else 0.5
print("Threshold:", THRESHOLD, " precision:", prec[ok].max() if ok.any() else None)
```

### 10.2 Pick by F-beta or by cost

```python
beta = 2                                   # beta > 1 favors recall
fbeta = (1 + beta**2) * prec * rec / (beta**2 * prec + rec + 1e-12)
THRESHOLD = thr[np.argmax(fbeta)]
```

Or minimize an explicit cost: `cost = C_FN * FN + C_FP * FP` (a missed incident usually costs far more than a false alarm).

### 10.3 Calibration (if you show probabilities as "risk %")

Weighted or undersampled models produce probabilities that are not real probabilities. Calibrate on val:

```python
from sklearn.isotonic import IsotonicRegression
iso = IsotonicRegression(out_of_bounds="clip").fit(proba_val, y_val)
proba_val_cal = iso.predict(proba_val)
# at inference: iso.predict(model.predict_proba(X)[:, 1])
```

Fix the threshold **once**, then do not change it after seeing test results.

---

## 11. Step 9: Tune hyperparameters (walk-forward validation)

A single val split is noisy when positives are few. Use **walk-forward** folds on train+val data, always training on the past and validating on the future (with a gap equal to the prediction horizon).

### 11.1 Walk-forward folds

```python
trval = pd.concat([train, val]).sort_values("window_start").reset_index(drop=True)
GAP = pd.Timedelta("24h")                       # = prediction horizon

def walk_forward(df, n_folds=4, min_train_frac=0.5):
    t_min, t_max = df.window_start.min(), df.window_start.max()
    span = t_max - t_min
    start = t_min + span * min_train_frac
    step = (t_max - start) / n_folds
    for i in range(n_folds):
        cut = start + step * i
        tr_idx = df.index[df.window_start < cut - GAP]
        va_idx = df.index[(df.window_start >= cut) & (df.window_start < cut + step)]
        yield tr_idx, va_idx

folds = list(walk_forward(trval))
```

### 11.2 Optuna search

```python
import optuna
from sklearn.metrics import average_precision_score

def objective(trial):
    params = dict(
        objective="binary:logistic", tree_method="hist", enable_categorical=True,
        eval_metric="aucpr", n_estimators=1500, early_stopping_rounds=75,
        n_jobs=-1, random_state=SEED,
        learning_rate=trial.suggest_float("learning_rate", 0.01, 0.2, log=True),
        max_depth=trial.suggest_int("max_depth", 3, 9),
        min_child_weight=trial.suggest_float("min_child_weight", 1, 50, log=True),
        subsample=trial.suggest_float("subsample", 0.5, 1.0),
        colsample_bytree=trial.suggest_float("colsample_bytree", 0.4, 1.0),
        gamma=trial.suggest_float("gamma", 0, 10),
        reg_lambda=trial.suggest_float("reg_lambda", 1e-2, 50, log=True),
        reg_alpha=trial.suggest_float("reg_alpha", 1e-3, 10, log=True),
        scale_pos_weight=trial.suggest_float("scale_pos_weight", 1, spw),
    )
    scores = []
    for tr_idx, va_idx in folds:
        Xtr, _ = prepare(trval.loc[tr_idx], CAT_COLS)                 # fit categories on fold-train
        Xtr, cm = prepare(trval.loc[tr_idx], CAT_COLS)
        Xva, _  = prepare(trval.loc[va_idx], CAT_COLS, cm)
        ytr, yva = trval.loc[tr_idx, TARGET].values, trval.loc[va_idx, TARGET].values
        if yva.sum() < 3:                                              # skip folds without positives
            continue
        m = xgb.XGBClassifier(**params)
        m.fit(Xtr, ytr, eval_set=[(Xva, yva)], verbose=False)
        scores.append(average_precision_score(yva, m.predict_proba(Xva)[:, 1]))
    return float(np.mean(scores)) if scores else 0.0

study = optuna.create_study(direction="maximize", sampler=optuna.samplers.TPESampler(seed=SEED))
study.optimize(objective, n_trials=60, show_progress_bar=True)
print(study.best_value, study.best_params)
```

### 11.3 Hyperparameter cheat sheet

| Parameter | Effect | Typical range | If overfitting |
|---|---|---|---|
| `learning_rate` | Step size per tree | 0.01 - 0.2 | Lower (and more trees) |
| `max_depth` | Tree complexity | 3 - 9 | Lower |
| `min_child_weight` | Minimum samples/hessian in a leaf | 1 - 50 | Higher (very important for rare positives) |
| `subsample` | Row sampling per tree | 0.5 - 1.0 | Lower |
| `colsample_bytree` | Feature sampling per tree | 0.4 - 1.0 | Lower |
| `gamma` | Minimum gain to split | 0 - 10 | Higher |
| `reg_lambda` / `reg_alpha` | L2 / L1 regularization | 0 - 50 | Higher |
| `scale_pos_weight` | Weight of positives | 1 - neg/pos | Tune on PR-AUC |
| `max_delta_step` | Helps with extreme imbalance | 0 - 10 | Try 1 if unstable |

Tuning order that works well: (1) fix `learning_rate=0.05` and early stopping, (2) tune `max_depth` + `min_child_weight`, (3) `subsample` + `colsample_bytree`, (4) regularization and `scale_pos_weight`, (5) lower `learning_rate` for the final model.

Do not spend hours on tuning. Better **features and labels** usually bring far more than hyperparameters.

---

## 12. Step 10: Final training and the one-time test

### 12.1 Refit with the best parameters

Option A (simplest and safe): keep `train` for fitting and `val` for early stopping, as in step 5, with `study.best_params`.

Option B (more data): refit on `train+val` with a **fixed** number of trees equal to the best iteration found (scaled slightly, for example x1.1).

```python
best = study.best_params
final = xgb.XGBClassifier(
    objective="binary:logistic", tree_method="hist", enable_categorical=True,
    eval_metric="aucpr", n_estimators=3000, early_stopping_rounds=100,
    n_jobs=-1, random_state=SEED, **best)
final.fit(X_train, y_train, eval_set=[(X_val, y_val)], verbose=100)
```

Re-select the threshold on val with this final model (section 10).

### 12.2 One-time test evaluation

```python
proba_test = final.predict_proba(X_test)[:, 1]
print(report(y_test, proba_test, THRESHOLD, "test"))

import json, os
os.makedirs("reports", exist_ok=True)
json.dump({k: float(v) if isinstance(v, (np.floating, float)) else int(v) if isinstance(v, (np.integer, int)) else v
           for k, v in report(y_test, proba_test, THRESHOLD, "test").items()},
          open("reports/test_metrics.json", "w"), indent=2)
```

Plots to save in `reports/`: precision-recall curve (val and test), confusion matrix, calibration curve, metric per month.

**Interpreting the result honestly**
- Test PR-AUC much lower than val: you over-tuned on val, or the data drifted.
- Test close to val: good sign of generalization.
- Report confidence intervals with a bootstrap, because few positives means high variance:

```python
rng = np.random.default_rng(SEED)
aps = []
for _ in range(500):
    idx = rng.integers(0, len(y_test), len(y_test))
    if y_test[idx].sum() > 0:
        aps.append(average_precision_score(y_test[idx], proba_test[idx]))
print("PR-AUC 95% CI:", np.percentile(aps, [2.5, 97.5]))
```

(For a stricter version, resample whole hosts or whole days instead of rows, since neighboring windows are correlated.)

**Never go back to tune after looking at test.** If you must, the test set is burnt: collect a new later period as a fresh test set.

---

## 13. Step 11: Explain the model

### 13.1 Built-in feature importance

```python
imp = pd.Series(final.get_booster().get_score(importance_type="gain")).sort_values(ascending=False)
print(imp.head(20))
imp.head(25)[::-1].plot.barh(figsize=(7, 8)); plt.title("Feature importance (gain)")
plt.savefig("reports/feature_importance.png", dpi=150, bbox_inches="tight")
```

Prefer `gain` over `weight`: it reflects how much each feature improves the predictions.

### 13.2 SHAP values (per-prediction explanations)

XGBoost can compute SHAP contributions natively, with no extra library needed:

```python
dtest = xgb.DMatrix(X_test, enable_categorical=True)
contrib = final.get_booster().predict(dtest, pred_contribs=True)   # shape (n, n_features + 1)
shap_df = pd.DataFrame(contrib[:, :-1], columns=X_test.columns, index=test.index)
bias = contrib[:, -1]

# Top reasons for the 5 highest-risk windows
top = np.argsort(-proba_test)[:5]
for i in top:
    reasons = shap_df.iloc[i].sort_values(key=abs, ascending=False).head(5)
    print(test.iloc[i][["master_id", "window_start"]].to_dict(), round(float(proba_test[i]), 3))
    print(reasons.round(3).to_string(), "\n")

# Global importance: mean |SHAP|
shap_df.abs().mean().sort_values(ascending=False).head(20)
```

With the `shap` library you can also draw summary plots:

```python
import shap
explainer = shap.TreeExplainer(final)
sv = explainer(X_test.sample(min(5000, len(X_test)), random_state=SEED))
shap.summary_plot(sv, show=False); plt.savefig("reports/shap_summary.png", dpi=150, bbox_inches="tight")
```

### 13.3 Sanity-check the explanations

- Do the top features make operational sense (failed logins, disk full, repeated reboots)? If the top feature is something strange such as `zbx_uptime_missing`, look for **leakage** or data-collection artifacts.
- A single feature that explains almost everything (for example `wz_max_level` when the label is derived from Wazuh levels) signals a **circular label**.
- Compare the importance of GLPI static features: if asset `model` dominates, the model may be recognizing specific hosts rather than behavior.

---

## 14. Variants: multi-class, regression, no labels

### 14.1 Multi-class (for example incident type: none / network / security / hardware)

```python
model = xgb.XGBClassifier(objective="multi:softprob", num_class=4, eval_metric="mlogloss",
                          tree_method="hist", enable_categorical=True,
                          early_stopping_rounds=100, n_estimators=2000, random_state=SEED)
# sample weights to balance classes
from sklearn.utils.class_weight import compute_sample_weight
w = compute_sample_weight("balanced", y_train)
model.fit(X_train, y_train, sample_weight=w, eval_set=[(X_val, y_val)])
```
Metrics: macro-F1, per-class recall, confusion matrix. Labels must be integers `0..K-1`.

### 14.2 Regression (for example "time to failure" or "number of alerts next hour")

```python
reg = xgb.XGBRegressor(objective="reg:squarederror",   # "count:poisson" for counts
                       eval_metric="rmse", tree_method="hist", enable_categorical=True,
                       early_stopping_rounds=100, n_estimators=2000, learning_rate=0.05)
reg.fit(X_train, y_train_reg, eval_set=[(X_val, y_val_reg)])
```
Metrics: MAE, RMSE, and always compare against the "predict the last value" baseline.

### 14.3 No labels

XGBoost is supervised and needs a target. If you have **no reliable labels**:
- Use **Isolation Forest**, One-Class SVM or an autoencoder for anomaly detection, then evaluate on the few known incidents.
- Or create **weak labels** (Zabbix high-severity problems, Wazuh level >= 12) and train XGBoost to predict them, clearly documenting that the label is a proxy.
- Or use a **hybrid**: anomaly scores from an unsupervised model become features for XGBoost once you collect some labeled incidents.

---

## 15. Step 12: Save, load and run inference

### 15.1 Save everything needed to reproduce predictions

```python
import json, joblib, datetime
os.makedirs("models", exist_ok=True)
final.save_model("models/xgb_incident_v1.json")            # portable, version-safe format

meta = {
    "created_at": datetime.datetime.utcnow().isoformat() + "Z",
    "xgboost_version": xgb.__version__,
    "features": list(X_train.columns),
    "categorical_features": CAT_COLS,
    "category_maps": CAT_MAPS,
    "threshold": float(THRESHOLD),
    "target": "incident ticket within next 24h",
    "window": "1h",
    "train_period": [str(train.window_start.min()), str(train.window_start.max())],
    "test_metrics": json.load(open("reports/test_metrics.json")),
    "best_params": best,
}
json.dump(meta, open("models/xgb_incident_v1_meta.json", "w"), indent=2)
joblib.dump(iso, "models/calibrator_v1.joblib")            # if you calibrated
```

### 15.2 Inference on new data

New rows must go through the **same pipeline** as training: same windows (1 h), same Zabbix/Wazuh/GLPI features, same cleaning, same column order and category maps.

```python
# src/predict.py
import json, numpy as np, pandas as pd, xgboost as xgb

meta = json.load(open("models/xgb_incident_v1_meta.json"))
model = xgb.XGBClassifier(); model.load_model("models/xgb_incident_v1.json")

def to_matrix(df):
    X = df.reindex(columns=meta["features"]).copy()          # same order; missing columns -> NaN
    for c in meta["categorical_features"]:
        X[c] = pd.Categorical(X[c].fillna("unknown").astype(str),
                              categories=meta["category_maps"][c])
    for c in X.columns.difference(meta["categorical_features"]):
        X[c] = pd.to_numeric(X[c], errors="coerce").astype("float32")
    return X

def score(df):
    p = model.predict_proba(to_matrix(df))[:, 1]
    return pd.DataFrame({"master_id": df["master_id"], "window_start": df["window_start"],
                         "risk": p, "alert": (p >= meta["threshold"]).astype(int)})
```

**Operational loop (for example every hour):**
1. Pull the last hour from Wazuh, Zabbix, GLPI (reuse the collection scripts, incremental mode).
2. Clean and shape with the same code (import it, do not copy it).
3. Compute rolling/lag features using the stored recent history.
4. `score()` and send alerts above the threshold (with the top 3 SHAP reasons).
5. Log inputs, predictions and (later) real outcomes, to monitor performance.

---

## 16. Step 13: Monitoring and retraining

| What to monitor | How | Action threshold (example) |
|---|---|---|
| **Data drift** | Compare feature distributions now vs. training (PSI or KS test) | PSI > 0.25 on key features |
| **Missing-data rate** | % NaN per feature per day | Sudden jump = collector broken |
| **Prediction drift** | Distribution of risk scores, alert rate | Alert rate doubles or drops to 0 |
| **Performance** | PR-AUC, recall, precision once real labels arrive (tickets close later) | Drop > 20% vs. test |
| **Infrastructure changes** | New hosts, new Wazuh rules, Zabbix template updates | Re-check features and retrain |

**Retraining policy:** retrain on a schedule (monthly or quarterly) and on triggers (drift, performance drop, major infrastructure change). Always train on a rolling window of recent data, validate on the newest period, keep the previous model for rollback, and version both model and dataset (`xgb_incident_v2`, `dataset_v2`).

---

## 17. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Val PR-AUC near the positive rate | Features carry no signal, or label too noisy | Revisit the label definition, add features, check joins between sources |
| Val PR-AUC is suspiciously perfect (> 0.95) | Leakage (future info, circular label, `master_id`, duplicated windows) | Audit features; inspect SHAP top features; check the time gap |
| Great val, bad test | Over-tuning on val, drift, or too few positives | Walk-forward CV, simpler model, more data, bootstrap CIs |
| Model predicts all zeros | Imbalance not handled, or threshold too high | `scale_pos_weight`, lower threshold chosen via PR curve |
| Too many false alarms | Threshold too low, weak precision | Raise threshold to a target precision, add aggregation (alert only on 2 consecutive windows), add features |
| `ValueError: DataFrame.dtypes ... must be int, float, bool or category` | Object/string columns left in X | Convert to `category` or numeric in `prepare()` |
| Categorical error at predict time | Different categories than training | Reuse `category_maps` from metadata |
| `early_stopping_rounds` error | Missing `eval_set` | Provide `eval_set`; in XGBoost 2.x pass early stopping in the constructor |
| Training is slow | Too many rows/features | `tree_method="hist"`, `max_bin=128`, `device="cuda"` for GPU, subsample negatives |
| Results change between runs | Random seeds, threading | Fix `random_state`, `subsample` seeds; accept small variance |
| Results differ between train and serving | Feature code differs between pipelines | Single shared feature function; unit tests on sample data |

---

## 18. Full training script

A compact end-to-end version (`src/train.py`) that ties the main steps together:

```python
# src/train.py
import json, os, datetime
import numpy as np, pandas as pd, xgboost as xgb
from sklearn.metrics import (average_precision_score, roc_auc_score, precision_recall_curve,
                             precision_score, recall_score, f1_score, confusion_matrix)

SEED, TARGET = 42, "label"
ID_COLS = ["master_id", "window_start"]
LEAKY = []                                                   # fill in if needed
CAT_COLS = ["type", "os_name", "manufacturer", "model", "location"]
TARGET_PRECISION = 0.50
os.makedirs("models", exist_ok=True); os.makedirs("reports", exist_ok=True)

# 1. Load
train = pd.read_parquet("data/curated/train.parquet")
val   = pd.read_parquet("data/curated/val.parquet")
test  = pd.read_parquet("data/curated/test.parquet")
CAT_COLS = [c for c in CAT_COLS if c in train.columns]
FEATURES = [c for c in train.columns if c not in ID_COLS + [TARGET] + LEAKY]

# 2. Prepare
def prepare(df, cat_maps=None):
    X = df[FEATURES].copy()
    if cat_maps is None:
        cat_maps = {}
        for c in CAT_COLS:
            s = X[c].fillna("unknown").astype(str)
            vc = s.value_counts(); s = s.where(s.isin(vc[vc >= 20].index), "other")
            cat_maps[c] = sorted(s.unique())
    for c in CAT_COLS:
        s = X[c].fillna("unknown").astype(str)
        X[c] = pd.Categorical(s, categories=cat_maps[c])
    for c in X.columns.difference(CAT_COLS):
        X[c] = pd.to_numeric(X[c], errors="coerce").astype("float32")
    return X, cat_maps

X_tr, CAT_MAPS = prepare(train); X_va, _ = prepare(val, CAT_MAPS); X_te, _ = prepare(test, CAT_MAPS)
y_tr, y_va, y_te = train[TARGET].values, val[TARGET].values, test[TARGET].values

# 3. Train
spw = (y_tr == 0).sum() / max((y_tr == 1).sum(), 1)
model = xgb.XGBClassifier(
    objective="binary:logistic", tree_method="hist", enable_categorical=True,
    eval_metric="aucpr", n_estimators=3000, early_stopping_rounds=100,
    learning_rate=0.05, max_depth=6, min_child_weight=5, subsample=0.8,
    colsample_bytree=0.8, reg_lambda=1.0, scale_pos_weight=np.sqrt(spw),
    n_jobs=-1, random_state=SEED)
model.fit(X_tr, y_tr, eval_set=[(X_va, y_va)], verbose=100)

# 4. Threshold on validation
p_va = model.predict_proba(X_va)[:, 1]
prec, rec, thr = precision_recall_curve(y_va, p_va)
prec, rec = prec[:-1], rec[:-1]
ok = prec >= TARGET_PRECISION
THR = float(thr[ok][np.argmax(rec[ok])]) if ok.any() else 0.5

# 5. One-time test evaluation
p_te = model.predict_proba(X_te)[:, 1]
pred = (p_te >= THR).astype(int)
tn, fp, fn, tp = confusion_matrix(y_te, pred, labels=[0, 1]).ravel()
metrics = {"val_pr_auc": float(average_precision_score(y_va, p_va)),
           "test_pr_auc": float(average_precision_score(y_te, p_te)),
           "test_roc_auc": float(roc_auc_score(y_te, p_te)),
           "threshold": THR,
           "test_precision": float(precision_score(y_te, pred, zero_division=0)),
           "test_recall": float(recall_score(y_te, pred)),
           "test_f1": float(f1_score(y_te, pred)),
           "tp": int(tp), "fp": int(fp), "fn": int(fn), "tn": int(tn)}
print(json.dumps(metrics, indent=2))

# 6. Save
model.save_model("models/xgb_incident_v1.json")
json.dump({"created_at": datetime.datetime.utcnow().isoformat() + "Z",
           "xgboost_version": xgb.__version__, "features": list(X_tr.columns),
           "categorical_features": CAT_COLS, "category_maps": CAT_MAPS,
           "threshold": THR, "metrics": metrics, "best_iteration": int(model.best_iteration)},
          open("models/xgb_incident_v1_meta.json", "w"), indent=2)
json.dump(metrics, open("reports/test_metrics.json", "w"), indent=2)
```

Run: `python src/train.py`

---

## 19. Final checklist

**Data**
- [ ] Train/val/test are chronological, with a gap, and each has positives
- [ ] No duplicates on `(master_id, window_start)`
- [ ] `master_id` and `window_start` excluded from features; leaky/circular features removed

**Modeling**
- [ ] Baselines computed (random, rule, logistic regression)
- [ ] Categoricals built from train categories only; numeric NaN kept
- [ ] XGBoost with early stopping on val and `eval_metric="aucpr"`
- [ ] Imbalance handled (`scale_pos_weight`), no SMOTE on host/time data
- [ ] Learning curves checked for over/underfitting
- [ ] Hyperparameters tuned with walk-forward CV (not random CV)

**Evaluation**
- [ ] Main metric PR-AUC, plus precision/recall/F-beta, false alarms per day
- [ ] Threshold chosen on val using a business target, then frozen
- [ ] Test evaluated **once**, with bootstrap confidence intervals
- [ ] Slice analysis (asset type, month, unseen hosts) done

**Explainability and delivery**
- [ ] Feature importance and SHAP reviewed, sanity-checked for leakage
- [ ] Model + metadata (features, categories, threshold, versions) saved
- [ ] Inference code reuses the training pipeline code
- [ ] Monitoring (drift, missing rates, alert rate, performance) and retraining plan defined

---

*Next steps: collect more months of data and more labeled incidents, add features from Wazuh MITRE tactics and GLPI ticket history, try LightGBM/CatBoost for comparison, and test a sequence model (LSTM/Transformer) only if the tree model plateaus.*
