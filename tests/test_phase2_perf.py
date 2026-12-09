"""Tests for PHASE 2-perf: model_loader n_jobs=1 and feature-importance caching."""

import json
from pathlib import Path
import sys

import numpy as np
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from modules.detection import detect as net_detect
from modules.explainability import _IMPORTANCE_CACHE, explain_feature_contribution
from modules.host_dataset_generator import generate_host_events
from modules.host_detection import detect as host_detect
from modules.iam_dataset_generator import generate_iam_events
from modules.iam_detection import detect as iam_detect
from modules.model_loader import load_models


@pytest.mark.filterwarnings("ignore:.*delayed.*should be used with.*Parallel.*:UserWarning")
def test_model_loader_njobs1_vs_default_identical_1000_per_domain(monkeypatch):
    import sklearn.utils.parallel as _sk_parallel

    _orig_warn = _sk_parallel.warnings.warn

    def _filtered_warn(msg, *args, **kwargs):
        if "delayed" in str(msg) and "Parallel" in str(msg):
            return
        return _orig_warn(msg, *args, **kwargs)

    monkeypatch.setattr(_sk_parallel.warnings, "warn", _filtered_warn)

    models_1 = load_models(n_jobs=1)
    models_neg1 = load_models(n_jobs=-1)

    nm1 = models_1["NETWORK"]
    nm_neg = models_neg1["NETWORK"]
    assert nm1.n_jobs == 1
    assert nm_neg.n_jobs == -1

    hm1, hc = models_1["HOST"]
    hm_neg, _ = models_neg1["HOST"]
    assert hm1.n_jobs == 1
    assert hm_neg.n_jobs == -1

    im1, ic = models_1["IAM"]
    im_neg, _ = models_neg1["IAM"]
    assert im1.n_jobs == 1
    assert im_neg.n_jobs == -1

    rng = np.random.default_rng(101)
    base_feats = {c: 0.0 for c in nm1.feature_names_in_ if c != "Destination Port"}
    net_1000 = []
    for i in range(1000):
        f = dict(base_feats)
        f["Flow Packets/s"] = float(rng.uniform(1.0, 200000.0))
        net_1000.append({"event_id": i + 1, "features": f})
    host_1000 = generate_host_events(1000, 0.03, 101).to_dict(orient="records")
    iam_1000 = generate_iam_events(1000, 0.03, 101).to_dict(orient="records")

    for ev in net_1000:
        assert net_detect(nm1, ev)["prediction"] == net_detect(nm_neg, ev)["prediction"]
    for ev in host_1000:
        assert host_detect(hm1, hc, ev)["prediction"] == host_detect(hm_neg, hc, ev)["prediction"]
    for ev in iam_1000:
        assert iam_detect(im1, ic, ev)["prediction"] == iam_detect(im_neg, ic, ev)["prediction"]


def test_feature_importance_cache_byte_identical_and_spy_access_count():
    models = load_models(n_jobs=1)
    nm = models["NETWORK"]
    hm, hc = models["HOST"]
    im, ic = models["IAM"]

    rng = np.random.default_rng(55)
    base_feats = {c: 0.0 for c in nm.feature_names_in_ if c != "Destination Port"}
    net_100 = [{"event_id": i, "features": {**base_feats, "Flow Packets/s": float(i * 10)}} for i in range(100)]
    host_100 = generate_host_events(100, 0.05, 55).to_dict(orient="records")
    iam_100 = generate_iam_events(100, 0.05, 55).to_dict(orient="records")

    def _uncached_explain(model, cols, ev, top_n=5):
        imps = model.feature_importances_
        sorted_idx = np.argsort(imps)[::-1][:top_n]
        feat_dict = ev.get("features") if isinstance(ev.get("features"), dict) else ev
        out = []
        for idx in sorted_idx:
            fname = cols[idx]
            val = feat_dict.get(fname)
            if val is None:
                val = ev.get(fname)
            if val is None:
                for prefix in ("parent_process", "process_name", "auth_type", "logon_type", "auth_result"):
                    if fname.startswith(prefix + "_"):
                        target = fname[len(prefix) + 1 :]
                        actual = str(ev.get(prefix, ""))
                        val = 1 if actual.lower() == target.lower() else 0
                        break
            if val is None:
                val = "N/A"
            elif isinstance(val, (int, float, np.number)) and not isinstance(val, bool):
                val = round(float(val), 4)
            out.append({"feature": fname, "global_importance": round(float(imps[idx]), 4), "event_value": val})
        return out

    for m, cols, batch in [
        (nm, list(nm.feature_names_in_), net_100),
        (hm, hc, host_100),
        (im, ic, iam_100),
    ]:
        for ev in batch:
            cached = explain_feature_contribution(m, cols, ev, top_n=5)
            uncached = _uncached_explain(m, cols, ev, top_n=5)
            assert json.dumps(cached, sort_keys=True) == json.dumps(uncached, sort_keys=True)

    # Spy test: 100 explain calls access feature_importances_ at most once per model
    class _SpyModel:
        def __init__(self, real_imps):
            self._real_imps = real_imps
            self.access_count = 0

        @property
        def feature_importances_(self):
            self.access_count += 1
            return self._real_imps

    for cols, real_m in [(list(nm.feature_names_in_), nm), (hc, hm), (ic, im)]:
        spy = _SpyModel(real_m.feature_importances_)
        _IMPORTANCE_CACHE.pop(id(spy), None)
        ev = {c: 1.0 for c in cols}
        for _ in range(100):
            res = explain_feature_contribution(spy, cols, ev, top_n=5)
            assert len(res) == 5
        assert spy.access_count == 1
