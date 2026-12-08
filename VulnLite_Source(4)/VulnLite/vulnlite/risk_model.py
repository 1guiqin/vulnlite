"""A small, explainable multinomial-logistic model for risk prioritization.

No data leaves the machine and no third-party ML dependency is required.
Training data is synthetic and generated from transparent security heuristics;
the model is a prioritization aid, not proof that a vulnerability is exploitable.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any

import numpy as np

from .models import (
    CATEGORY_RISK,
    RISK_ORDER,
    SEVERITY_SCORE,
    Category,
    Finding,
    RiskLevel,
    ScanResult,
)


FEATURE_NAMES = [
    "基础严重度",
    "类别风险",
    "证据置信度",
    "具备证据",
    "可利用性",
    "敏感性标记",
]

CATEGORY_EXPLOITABILITY = {
    Category.SQLI: 0.96,
    Category.XSS: 0.90,
    Category.PORT: 0.72,
    Category.DIRECTORY: 0.56,
    Category.IMAGE: 0.38,
    Category.CRAWL: 0.18,
}

CLASS_NAMES = [RiskLevel.LOW.value, RiskLevel.MEDIUM.value, RiskLevel.HIGH.value]


@dataclass
class RiskPrediction:
    level: str
    score: float
    probabilities: dict[str, float]


def _softmax(z: np.ndarray) -> np.ndarray:
    z = z - np.max(z, axis=1, keepdims=True)
    exp = np.exp(z)
    return exp / np.clip(exp.sum(axis=1, keepdims=True), 1e-12, None)


class RiskModel:
    _instance: "RiskModel | None" = None
    _lock = threading.Lock()

    def __init__(self, seed: int = 20240617, samples: int = 1800):
        self.rng = np.random.default_rng(seed)
        self.samples = samples
        self.class_names = CLASS_NAMES
        self._train()
        self.info: dict[str, Any] = {
            "name": "VulnLite-RiskNet v1",
            "algorithm": "多项式逻辑回归（Softmax）",
            "samples": samples,
            "features": len(FEATURE_NAMES),
            "feature_names": FEATURE_NAMES,
            "train_accuracy": round(float(self.train_accuracy), 3),
            "thresholds": {"high": 0.70, "medium": 0.49},
            "disclaimer": (
                "模型使用合成安全特征训练，仅用于风险排序；"
                "结论需结合人工复核与业务上下文。"
            ),
        }

    @classmethod
    def instance(cls) -> "RiskModel":
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    # ------------------------------------------------------------------
    # Training
    # ------------------------------------------------------------------
    def _synthetic_dataset(self) -> tuple[np.ndarray, np.ndarray]:
        n = self.samples
        severity = self.rng.choice([0.10, 0.31, 0.62, 0.92], n, p=[0.10, 0.30, 0.34, 0.26])
        category = self.rng.choice(
            [0.20, 0.34, 0.52, 0.64, 0.82, 0.95], n, p=[0.12, 0.18, 0.24, 0.18, 0.16, 0.12]
        )
        confidence = np.clip(self.rng.beta(5.0, 2.2, n), 0.25, 0.99)
        evidence = self.rng.binomial(1, 0.72, n).astype(float)
        exploitability = np.clip(
            category * 0.75 + self.rng.normal(0, 0.11, n), 0.05, 1.0
        )
        sensitive = self.rng.binomial(1, 0.28, n).astype(float)
        x = np.column_stack(
            [severity, category, confidence, evidence, exploitability, sensitive]
        )
        rule = (
            0.40 * severity
            + 0.20 * category
            + 0.22 * confidence
            + 0.08 * evidence
            + 0.06 * exploitability
            + 0.04 * sensitive
            + self.rng.normal(0, 0.016, n)
        )
        y = np.zeros(n, dtype=int)
        y[rule >= 0.49] = 1
        y[rule >= 0.70] = 2
        return x, y

    def _train(self) -> None:
        x, y = self._synthetic_dataset()
        self.mean = x.mean(axis=0)
        self.std = x.std(axis=0)
        self.std[self.std < 1e-8] = 1.0
        xs = (x - self.mean) / self.std
        xs = np.column_stack([np.ones(len(xs)), xs])
        onehot = np.eye(3)[y]
        d = xs.shape[1]
        self.weights = np.zeros((d, 3), dtype=float)
        lr = 0.23
        l2 = 0.015
        for _ in range(650):
            probs = _softmax(xs @ self.weights)
            gradient = xs.T @ (probs - onehot) / len(xs) + l2 * self.weights
            self.weights -= lr * gradient
        pred = np.argmax(xs @ self.weights, axis=1)
        self.train_accuracy = float((pred == y).mean())

    # ------------------------------------------------------------------
    # Inference
    # ------------------------------------------------------------------
    def _features(self, finding: Finding) -> np.ndarray:
        severity = SEVERITY_SCORE.get(finding.severity, 0.4)
        category = CATEGORY_RISK.get(finding.category, 0.40)
        confidence = float(max(0.0, min(1.0, finding.confidence)))
        evidence = 1.0 if finding.evidence else 0.0
        exploitability = CATEGORY_EXPLOITABILITY.get(finding.category, 0.4)
        sensitive = 1.0 if finding.metadata.get("sensitive") else 0.0
        return np.array([severity, category, confidence, evidence, exploitability, sensitive])

    def predict(self, finding: Finding) -> RiskPrediction:
        x = self._features(finding)
        xs = (x - self.mean) / self.std
        xs = np.concatenate([[1.0], xs])
        probs = _softmax((xs @ self.weights).reshape(1, -1))[0]
        index = int(np.argmax(probs))
        level = self.class_names[index]
        score = float(probs[2] * 0.95 + probs[1] * 0.55 + probs[0] * 0.16)
        return RiskPrediction(
            level=level,
            score=max(0.03, min(0.99, score)),
            probabilities={
                self.class_names[i]: round(float(probs[i]), 4) for i in range(3)
            },
        )

    def apply(self, findings: list[Finding]) -> None:
        for finding in findings:
            prediction = self.predict(finding)
            finding.risk_level = prediction.level
            finding.risk_score = round(prediction.score, 3)
            finding.metadata["ml_probabilities"] = prediction.probabilities
            finding.metadata["ml_model"] = self.info["name"]


def apply_ml_and_aggregate(result: ScanResult, model: RiskModel | None = None) -> None:
    model = model or RiskModel.instance()
    model.apply(result.findings)
    if not result.findings:
        result.risk_score = 0.03
        result.risk_level = RiskLevel.INFO.value
        return
    top = max(result.findings, key=lambda item: item.risk_score)
    bonus = min(0.05, 0.012 * max(0, result.high_count - 1))
    result.risk_score = round(min(0.99, top.risk_score + bonus), 3)
    result.risk_level = max(
        (finding.risk_level for finding in result.findings),
        key=lambda level: RISK_ORDER.get(level, 0),
    )
