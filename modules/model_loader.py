"""Model Loader with Configurable Inference Concurrency (Phase 2-perf).

Loads the three trained classifiers (Network, Host, IAM), verifies
`feature_names_in_` alignment, and sets `n_jobs = 1` by default for
low-latency single-event inference. Training and large-batch accuracy
benchmarks can pass `n_jobs=-1`.
"""

from pathlib import Path
from typing import Any, Dict, Union
import joblib

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def load_models(
    models_dir: Union[str, Path] = PROJECT_ROOT / "models",
    n_jobs: int = 1,
) -> Dict[str, Any]:
    """Loads NETWORK, HOST, and IAM models and sets `n_jobs` on each."""
    mdir = Path(models_dir)
    if not mdir.is_absolute():
        mdir = PROJECT_ROOT / mdir

    specs = {
        "NETWORK": (mdir / "threat_detector.pkl", "python main.py"),
        "HOST": (mdir / "host_detector.pkl", "python modules/host_detection.py"),
        "IAM": (mdir / "iam_detector.pkl", "python modules/iam_detection.py"),
    }
    loaded: Dict[str, Any] = {}
    for domain, (path, remediation) in specs.items():
        if not path.exists():
            raise RuntimeError(
                f"Missing required {domain} model at {path}. "
                f"Remediation: run `{remediation}` to train/save models."
            )
        model = joblib.load(path)
        cols = getattr(model, "feature_names_in_", None)
        if cols is None or len(cols) == 0:
            raise RuntimeError(
                f"Model {path} lacks `feature_names_in_` metadata. "
                f"Remediation: retrain with `{remediation}`."
            )
        if hasattr(model, "n_jobs"):
            model.n_jobs = int(n_jobs)
        if domain == "NETWORK":
            loaded[domain] = model
        else:
            loaded[domain] = (model, list(cols))
    return loaded
