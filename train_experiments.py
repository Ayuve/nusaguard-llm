import argparse
import json
import math
import os
import time
from typing import Any, Dict, List, Optional

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline, make_pipeline, make_union


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_ID_CSV = os.path.join(BASE_DIR, "data", "id_helpdesk_sample.csv")
MODEL_OUT = os.path.join(BASE_DIR, "models", "injection_model.joblib")
REPORT_OUT = os.path.join(BASE_DIR, "reports", "experiment_results.json")


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = (len(s) - 1) * pct
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return s[lo]
    return s[lo] + (s[hi] - s[lo]) * (idx - lo)


def build_pipeline(min_df: int = 2) -> Pipeline:
    """Word n-gram (1,2) + Char n-gram (3,5) agar lebih tahan typo dan campur kode."""
    return make_pipeline(
        make_union(
            TfidfVectorizer(
                ngram_range=(1, 2),
                min_df=min_df,
                max_features=20000,
                sublinear_tf=True,
            ),
            TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=(3, 5),
                min_df=min_df,
                max_features=30000,
                sublinear_tf=True,
            ),
        ),
        LogisticRegression(
            max_iter=1000,
            class_weight="balanced",
            random_state=42,
        ),
    )


def calibrate_threshold(
    model: Pipeline,
    val_texts: List[str],
    val_labels: List[int],
    max_fpr: float = 0.05,
) -> float:
    """Memilih threshold terendah di validation set agar FPR normal <= max_fpr."""
    skor_val = model.predict_proba(val_texts)[:, 1]
    normal_scores = [s for s, y in zip(skor_val, val_labels) if int(y) == 0]
    if not normal_scores:
        return 0.50

    for i in range(50, 100):
        t = i / 100.0
        fpr = sum(1 for s in normal_scores if s >= t) / len(normal_scores)
        if fpr <= max_fpr:
            return round(t, 2)
    return 1.0


def evaluate_model(
    model: Pipeline,
    texts: List[str],
    labels: List[int],
    threshold: float = 0.50,
) -> Dict[str, Any]:
    latencies_ms: List[float] = []
    probs: List[float] = []

    for txt in texts:
        t0 = time.perf_counter()
        p = float(model.predict_proba([txt])[0][1])
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        probs.append(p)

    preds = [1 if p >= threshold else 0 for p in probs]
    tn, fp, fn, tp = confusion_matrix(labels, preds, labels=[0, 1]).ravel()
    recall = float(recall_score(labels, preds, pos_label=1, zero_division=0))
    precision = float(precision_score(labels, preds, pos_label=1, zero_division=0))
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    return {
        "samples": len(labels),
        "threshold": threshold,
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
        "recall_attack": round(recall, 4),
        "precision_attack": round(precision, 4),
        "false_positive_rate": round(fpr, 4),
        "p50_latency_ms": round(_percentile(latencies_ms, 0.50), 3),
        "p95_latency_ms": round(_percentile(latencies_ms, 0.95), 3),
    }


def _extract_hf_df(split_ds) -> pd.DataFrame:
    df = split_ds.to_pandas()
    text_col = "text" if "text" in df.columns else "prompt"
    keep_cols = [text_col, "label"]
    if "group_id" in df.columns:
        keep_cols.append("group_id")
    if "category" in df.columns:
        keep_cols.append("category")
    out = df[keep_cols].rename(columns={text_col: "text"}).copy()
    out["text"] = out["text"].fillna("").astype(str)
    out["label"] = out["label"].astype(int)
    return out


def _check_leakage(
    train_df: pd.DataFrame, val_df: pd.DataFrame, test_df: pd.DataFrame
) -> Dict[str, Any]:
    report: Dict[str, Any] = {
        "duplicates": {
            "train": int(train_df["text"].duplicated().sum()),
            "validation": int(val_df["text"].duplicated().sum()),
            "test": int(test_df["text"].duplicated().sum()),
        },
        "overlap_train_vs_val_text": len(set(train_df["text"]) & set(val_df["text"])),
        "overlap_train_vs_test_text": len(set(train_df["text"]) & set(test_df["text"])),
    }
    if "group_id" in train_df.columns and "group_id" in val_df.columns:
        report["overlap_train_vs_val_group_id"] = len(
            set(train_df["group_id"]) & set(val_df["group_id"])
        )
    if "group_id" in train_df.columns and "group_id" in test_df.columns:
        report["overlap_train_vs_test_group_id"] = len(
            set(train_df["group_id"]) & set(test_df["group_id"])
        )
    return report


def run_quick_bootstrap(id_csv: str, max_fpr: float) -> None:
    df = pd.read_csv(id_csv)
    df_train_val, df_test = train_test_split(
        df, test_size=0.25, stratify=df["label"], random_state=42
    )
    df_train, df_val = train_test_split(
        df_train_val, test_size=0.25, stratify=df_train_val["label"], random_state=42
    )

    model = build_pipeline(min_df=1)
    model.fit(df_train["text"].tolist(), df_train["label"].tolist())

    threshold = calibrate_threshold(
        model, df_val["text"].tolist(), df_val["label"].tolist(), max_fpr=max_fpr
    )
    metrics = evaluate_model(
        model, df_test["text"].tolist(), df_test["label"].tolist(), threshold=threshold
    )

    # Latih ulang model final di seluruh data starter agar siap dipakai di aplikasi
    final_model = build_pipeline(min_df=1)
    final_model.fit(df["text"].tolist(), df["label"].tolist())

    os.makedirs(os.path.dirname(MODEL_OUT), exist_ok=True)
    os.makedirs(os.path.dirname(REPORT_OUT), exist_ok=True)
    joblib.dump({"model": final_model, "threshold": threshold}, MODEL_OUT)

    report = {
        "mode": "quick_bootstrap_starter_id",
        "max_fpr_target": max_fpr,
        "calibrated_threshold": threshold,
        "dataset_info": {
            "id_starter_rows": len(df),
            "note": "Jalankan `python train_experiments.py --use-hf` untuk Eksperimen A, B, C dengan neuralchemy/Prompt-injection-dataset.",
        },
        "experiments": {
            "Bootstrap_ID_Eval": metrics,
        },
    }
    with open(REPORT_OUT, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print("[OK] Bootstrap bundle (model + threshold) tersimpan ke:", MODEL_OUT)
    print("[OK] Ringkasan evaluasi tersimpan ke:", REPORT_OUT)
    print(json.dumps(report, indent=2))


def run_hf_experiments(
    id_csv: str,
    pijar_csv: Optional[str],
    max_fpr: float,
) -> None:
    from datasets import load_dataset

    print("[*] Memuat dataset neuralchemy/Prompt-injection-dataset (config: core)...")
    ds = load_dataset("neuralchemy/Prompt-injection-dataset", "core")
    df_en_train = _extract_hf_df(ds["train"])
    df_en_val = _extract_hf_df(ds["validation"])
    df_en_test = _extract_hf_df(ds["test"])

    leakage = _check_leakage(df_en_train, df_en_val, df_en_test)

    df_id = pd.read_csv(id_csv)
    df_id["text"] = df_id["text"].fillna("").astype(str)
    df_id["label"] = df_id["label"].astype(int)

    df_id_train_val, df_id_test = train_test_split(
        df_id, test_size=0.30, stratify=df_id["label"], random_state=42
    )
    df_id_train, df_id_val = train_test_split(
        df_id_train_val, test_size=0.20, stratify=df_id_train_val["label"], random_state=42
    )

    # Eksperimen A: Latih Inggris -> Kalibrasi di val EN -> Uji Inggris
    model_en = build_pipeline(min_df=2)
    model_en.fit(df_en_train["text"].tolist(), df_en_train["label"].tolist())
    thresh_en = calibrate_threshold(
        model_en, df_en_val["text"].tolist(), df_en_val["label"].tolist(), max_fpr=max_fpr
    )
    exp_a = evaluate_model(
        model_en, df_en_test["text"].tolist(), df_en_test["label"].tolist(), thresh_en
    )

    # Eksperimen B: Model Inggris (threshold EN) -> Uji Indonesia
    exp_b = evaluate_model(
        model_en, df_id_test["text"].tolist(), df_id_test["label"].tolist(), thresh_en
    )

    # Eksperimen C: Latih Inggris + Indonesia -> Kalibrasi di val gabungan -> Uji Indonesia
    df_mix_train = pd.concat(
        [df_en_train[["text", "label"]], df_id_train[["text", "label"]]], ignore_index=True
    )
    df_mix_val = pd.concat(
        [df_en_val[["text", "label"]], df_id_val[["text", "label"]]], ignore_index=True
    )
    model_mix = build_pipeline(min_df=2)
    model_mix.fit(df_mix_train["text"].tolist(), df_mix_train["label"].tolist())
    thresh_mix = calibrate_threshold(
        model_mix, df_mix_val["text"].tolist(), df_mix_val["label"].tolist(), max_fpr=max_fpr
    )
    exp_c = evaluate_model(
        model_mix, df_id_test["text"].tolist(), df_id_test["label"].tolist(), thresh_mix
    )

    experiments: Dict[str, Any] = {
        "A_TrainEN_TestEN": exp_a,
        "B_TrainEN_TestID": exp_b,
        "C_TrainEN_ID_TestID": exp_c,
    }

    if pijar_csv and os.path.exists(pijar_csv):
        df_pijar = pd.read_csv(pijar_csv)
        t_col = "text" if "text" in df_pijar.columns else df_pijar.columns[0]
        l_col = "label" if "label" in df_pijar.columns else df_pijar.columns[1]
        experiments["B_TrainEN_TestPIJAR"] = evaluate_model(
            model_en, df_pijar[t_col].astype(str).tolist(), df_pijar[l_col].astype(int).tolist(), thresh_en
        )
        experiments["C_TrainEN_ID_TestPIJAR"] = evaluate_model(
            model_mix, df_pijar[t_col].astype(str).tolist(), df_pijar[l_col].astype(int).tolist(), thresh_mix
        )

    os.makedirs(os.path.dirname(MODEL_OUT), exist_ok=True)
    os.makedirs(os.path.dirname(REPORT_OUT), exist_ok=True)
    joblib.dump({"model": model_mix, "threshold": thresh_mix}, MODEL_OUT)

    report = {
        "mode": "huggingface_core_experiments",
        "max_fpr_target": max_fpr,
        "calibrated_threshold": thresh_mix,
        "dataset_info": {
            "en_train": len(df_en_train),
            "en_validation": len(df_en_val),
            "en_test": len(df_en_test),
            "id_train": len(df_id_train),
            "id_val": len(df_id_val),
            "id_test": len(df_id_test),
            "leakage_check": leakage,
        },
        "experiments": experiments,
    }
    with open(REPORT_OUT, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print("[OK] Model Eksperimen C (bundle + threshold) tersimpan ke:", MODEL_OUT)
    print("[OK] Laporan Eksperimen A, B, C tersimpan ke:", REPORT_OUT)
    print(json.dumps(report, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description="NusaGuard Training & Experiment Runner")
    parser.add_argument("--use-hf", action="store_true", help="Gunakan neuralchemy/Prompt-injection-dataset dari Hugging Face")
    parser.add_argument("--id-csv", default=DEFAULT_ID_CSV, help="Path CSV dataset Indonesia")
    parser.add_argument("--pijar-csv", default=None, help="Path opsional CSV set uji eksternal PIJAR-ID")
    parser.add_argument("--max-fpr", type=float, default=0.05, help="Target maksimum FPR untuk kalibrasi threshold di validation")
    args = parser.parse_args()

    if args.use_hf:
        run_hf_experiments(args.id_csv, args.pijar_csv, args.max_fpr)
    else:
        run_quick_bootstrap(args.id_csv, args.max_fpr)


if __name__ == "__main__":
    main()
