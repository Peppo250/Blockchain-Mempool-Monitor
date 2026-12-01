import importlib.util
import sys
from pathlib import Path

from app.context import TARGET_ARG, decode_target

SPENDER = "11" * 20
MAX = "f" * 64


def _inference_features():
    path = Path(__file__).resolve().parents[2] / "inference_service" / "features.py"
    spec = importlib.util.spec_from_file_location("inference_features", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_selector_table_matches_inference_service():
    feats = _inference_features()
    assert TARGET_ARG == {sel: idx for sel, (_, idx) in feats.SELECTORS.items()}


def test_decode_target_matches_inference_service():
    feats = _inference_features()
    calls = [
        "0x095ea7b3" + "00" * 12 + SPENDER + MAX,                                # approve
        "0xa22cb465" + "00" * 12 + SPENDER + "0" * 63 + "1",                     # setApprovalForAll
        "0xd505accf" + "00" * 12 + "22" * 20 + "00" * 12 + SPENDER + MAX * 5,    # permit
        "0x23b872dd" + "00" * 12 + "22" * 20 + "00" * 12 + SPENDER + "0" * 64,   # transferFrom
        "0x", "0x12345678",
    ]
    for c in calls:
        mine = decode_target(c)
        theirs = feats.decode_target(c)
        assert (mine.lower() if mine else None) == theirs, c
    assert decode_target(calls[0]).lower() == "0x" + SPENDER
