import pytest
from triton_eval.metrics import INVALID, bootstrap, classification_report, mcnemar, to_binary

C = ["a", "b", "c"]
Y = ["a", "a", "a", "b", "b", "c"]
P = ["a", "a", "b", "b", None, "a"]  # None = model failure


def test_hand_computed():
    r = classification_report(Y, P, C)
    assert r["confusion_matrix"]["cols_pred"] == C + [INVALID]
    assert r["confusion_matrix"]["matrix"] == [[2, 1, 0, 0], [0, 1, 0, 1], [1, 0, 0, 0]]
    pc = r["per_class"]
    assert pc["a"] == {
        "precision": pytest.approx(2 / 3, abs=1e-6),
        "recall": pytest.approx(2 / 3, abs=1e-6),
        "f1": pytest.approx(2 / 3, abs=1e-6),
        "support": 3,
        "predicted": 3,
    }
    assert (pc["b"]["precision"], pc["b"]["recall"], pc["b"]["f1"]) == (0.5, 0.5, 0.5)
    assert (pc["c"]["precision"], pc["c"]["recall"], pc["c"]["f1"]) == (0.0, 0.0, 0.0)
    assert r["macro"]["f1"] == pytest.approx((2 / 3 + 0.5) / 3, abs=1e-6)
    assert r["weighted"]["f1"] == pytest.approx(0.5, abs=1e-6)
    assert r["micro"]["precision"] == 0.6 and r["micro"]["recall"] == 0.5
    assert r["micro"]["f1"] == pytest.approx(2 * 0.6 * 0.5 / 1.1, abs=1e-6)
    assert r["accuracy"] == 0.5 and r["invalid_predictions"] == 1 and r["n"] == 6


def test_macro_only_over_gold_present_classes():
    r = classification_report(["a", "a", "b"], ["a", "c", "b"], C)  # c never in gold, predicted once
    assert r["average_labels"] == ["a", "b"]
    assert r["per_class"]["c"]["predicted"] == 1 and r["per_class"]["c"]["precision"] == 0.0
    assert r["macro"]["recall"] == pytest.approx((0.5 + 1.0) / 2)


def test_perfect_and_matches_sklearn_if_available():
    r = classification_report(Y, Y, C)
    assert r["macro"]["f1"] == 1.0 and r["accuracy"] == 1.0
    sk = pytest.importorskip("sklearn.metrics")
    y2, p2 = Y, ["a", "a", "b", "b", "c", "a"]
    ours = classification_report(y2, p2, C)
    assert ours["macro"]["f1"] == pytest.approx(sk.f1_score(y2, p2, labels=C, average="macro", zero_division=0), abs=1e-6)


def test_unknown_gold_rejected():
    with pytest.raises(ValueError):
        classification_report(["z"], ["a"], C)


def test_binary_collapse():
    assert to_binary(
        ["malicious", "suspicious", "benign", None, "junk"], ["malicious", "suspicious"], ["malicious", "suspicious", "benign"]
    ) == ["escalate", "escalate", "benign", None, None]


def test_mcnemar_exact():
    m = mcnemar([True, True, True, False], [False, False, False, False])
    assert (m["a_right_b_wrong"], m["a_wrong_b_right"]) == (3, 0) and m["exact_p"] == 0.25
    assert mcnemar([True, False], [False, True])["exact_p"] == 1.0
    assert mcnemar([True], [True])["exact_p"] == 1.0


def test_bootstrap_deterministic_and_paired():
    y = ["a", "b"] * 50
    preds = {"x": ["a", "b"] * 50, "y": ["a", "a"] * 50}
    b1 = bootstrap(y, preds, ["a", "b"], n_boot=200, seed=3)
    b2 = bootstrap(y, preds, ["a", "b"], n_boot=200, seed=3)
    assert b1 == b2
    assert b1["systems"]["x"]["accuracy"] == [1.0, 1.0]
    lo, hi = b1["differences"]["y-x"]["accuracy"]
    assert hi < 0 and lo >= -0.7
