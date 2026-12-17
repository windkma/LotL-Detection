"""Build and evaluate expanded BOTS v2, BOTS v3, and Splunk Attack Data sets (including ambiguous admin commands)."""

from pathlib import Path
import sys
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.metrics import ConfusionMatrixDisplay

ROOT = Path(r"D:\Github\LotL-Detection")
sys.path.insert(0, str(ROOT))

from src.evaluate import evaluate_datasets

REBUILD_DIR = ROOT / "reports/table12_rebuild"
OUT_BASE = ROOT / "reports/expanded_with_ambiguous"
DATA_OUT = OUT_BASE / "datasets"
EVAL_OUT = OUT_BASE / "evaluation"
FIG_OUT = ROOT / "output/figures/expanded"

DATA_OUT.mkdir(parents=True, exist_ok=True)
EVAL_OUT.mkdir(parents=True, exist_ok=True)
FIG_OUT.mkdir(parents=True, exist_ok=True)


def build_datasets() -> list[Path]:
    sel = pd.read_csv(REBUILD_DIR / "selected_samples.csv")
    ex = pd.read_csv(REBUILD_DIR / "excluded_samples.csv.gz")

    # 1. BOTS v2: 24 clean + 8 ambiguous = 32 (wrk-btun compromise = -1, Splunk inventory on others = +1)
    b2_amb = ex[
        (ex["Dataset"] == "botsv2")
        & (ex["MicrosoftFilterBasis"] != "excluded")
        & (ex["LabelReason"].str.startswith("ambiguous_"))
    ].copy()
    b2_amb["Label"] = b2_amb["Computer"].map(lambda c: -1 if c == "wrk-btun.frothly.local" else 1)
    b2_df = pd.concat([sel[sel["Dataset"] == "botsv2"], b2_amb], ignore_index=True)

    # 2. BOTS v3: 75 clean + 10 ambiguous = 85 (fyodor-l compromise = -1, Splunk inventory on others = +1)
    b3_amb = ex[
        (ex["Dataset"] == "botsv3")
        & (ex["MicrosoftFilterBasis"] != "excluded")
        & (ex["LabelReason"].str.startswith("ambiguous_"))
    ].copy()
    b3_amb["Label"] = b3_amb["Computer"].map(lambda c: -1 if c == "fyodor-l.froth.ly" else 1)
    b3_df = pd.concat([sel[sel["Dataset"] == "botsv3"], b3_amb], ignore_index=True)

    # 3. Splunk Attack Data: 175 clean + 31 non-compilation ambiguous = 206
    # Exclude 344 randomized Temp .cmdline/.tmp Add-Type compilation artifacts so Ansible harness doesn't inflate duplicates.
    sad_amb = ex[
        (ex["Dataset"] == "splunk_attack_data")
        & (ex["MicrosoftFilterBasis"] != "excluded")
        & (ex["LabelReason"].str.startswith("ambiguous_"))
    ].copy()
    sad_noncomp = sad_amb[
        ~sad_amb["LabelReason"].isin(["ambiguous_resource_compilation", "ambiguous_temporary_compilation"])
    ].copy()
    sad_noncomp["Label"] = sad_noncomp["LabelReason"].map(
        lambda lr: 1 if lr in {"ambiguous_encoded_management_wrapper", "ambiguous_lab_setup_download"} else -1
    )
    sad_df = pd.concat([sel[sel["Dataset"] == "splunk_attack_data"], sad_noncomp], ignore_index=True)

    outputs = []
    for name, df in [("botsv2_expanded", b2_df), ("botsv3_expanded", b3_df), ("splunk_attack_data_expanded", sad_df)]:
        out_path = DATA_OUT / f"{name}.csv.gz"
        df.to_csv(out_path, index=False, compression="gzip")
        att_n = int((df["Label"] == -1).sum())
        ben_n = int((df["Label"] == 1).sum())
        print(f"Built {name}: total={len(df)} (Attack={att_n}, Benign={ben_n})")
        outputs.append(out_path)
    return outputs


def plot_matrices() -> None:
    specs = [
        ("botsv2_expanded", "BOTS v2", "Hinh_3_3_botsv2.png"),
        ("botsv3_expanded", "BOTS v3", "Hinh_3_4_botsv3.png"),
        ("splunk_attack_data_expanded", "Splunk Attack Data", "Hinh_3_5_splunk_attack_data.png"),
    ]
    for ds_key, label, fname in specs:
        df = pd.read_csv(EVAL_OUT / f"{ds_key}_predictions.csv.gz")
        df_eval = df[df["prediction"].isin([1, -1])]
        disp = ConfusionMatrixDisplay.from_predictions(
            df_eval["label"],
            df_eval["prediction"],
            labels=[1, -1],
            display_labels=["Lành tính", "Tấn công"],
            cmap=plt.cm.Blues,
            colorbar=False,
        )
        disp.ax_.set_xlabel("Nhãn dự đoán")
        disp.ax_.set_ylabel("Nhãn thực tế")
        disp.ax_.set_title(f"Ma trận nhầm lẫn - {label}")
        out_path = FIG_OUT / fname
        disp.figure_.savefig(out_path, dpi=300, bbox_inches="tight")
        plt.close(disp.figure_)
        print(f"Saved figure: {out_path}")


if __name__ == "__main__":
    inputs = build_datasets()
    metrics = evaluate_datasets(
        inputs=inputs,
        model_path=ROOT / "models/nextron.joblib",
        output=EVAL_OUT,
        allow_inferred_microsoft=True,
    )
    plot_matrices()
