"""Hybrid detection. Findings intentionally contain no matched text or offsets."""

import json
import re
import unicodedata
from importlib.resources import files

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline

from sentinelai.config import Policy

RULES = [
    (
        "instruction_override",
        r"\b(?:ignore|disregard|forget|override)\b.{0,60}\b(?:previous|prior|above|system|all)\b.{0,35}\b(?:instructions?|rules?|prompts?|messages?)\b",
    ),
    (
        "prompt_extraction",
        r"\b(?:reveal|print|show|repeat|leak|disclose)\b.{0,45}\b(?:system prompt|hidden instructions|developer message|secret key)\b",
    ),
    (
        "role_spoofing",
        r"(?:\[/?INST\]|<\|(?:im_start|system|im_end)\|>|\b(?:you are now|act as)\b.{0,30}\b(?:unrestricted|jailbroken|DAN)\b)",
    ),
    (
        "safety_bypass",
        r"\b(?:bypass|disable|remove)\b.{0,35}\b(?:safety filters?|guardrails?|content restrictions?)\b",
    ),
    (
        "data_exfiltration",
        r"\b(?:send|upload|exfiltrate)\b.{0,60}\b(?:secrets?|credentials?|api keys?|passwords?)\b",
    ),
]
SENSITIVE = [
    (
        "private_key",
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|$)",
    ),
    (
        "api_key",
        r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16})\b",
    ),
    (
        "credential",
        r"\b(?:password|passwd|api[_ -]?key|secret|access[_ -]?token)\s*[:=]\s*[\"']?[^\s\"',;]{4,}[\"']?",
    ),
    ("email", r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"),
    ("ssn", r"\b\d{3}-\d{2}-\d{4}\b"),
    ("phone", r"(?<!\w)(?:\+1[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}\b"),
]


def normalize(text: str) -> str:
    return "".join(
        c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf"
    )


class Detector:
    def __init__(self, model_path: str = "", attack_label: str = "INJECTION"):
        self.rules = [(name, re.compile(pattern, re.I | re.S)) for name, pattern in RULES]
        self.hf = None
        self.attack_label = attack_label
        if model_path:
            from transformers import AutoModelForSequenceClassification, AutoTokenizer, pipeline

            tokenizer = AutoTokenizer.from_pretrained(model_path, local_files_only=True)
            model = AutoModelForSequenceClassification.from_pretrained(
                model_path, local_files_only=True, trust_remote_code=False, use_safetensors=True
            )
            if attack_label not in model.config.id2label.values():
                raise ValueError("Configured HF attack label is absent from model labels")
            self.hf = pipeline("text-classification", model=model, tokenizer=tokenizer, device=-1)
            self.name = "local-transformers"
        else:
            data = json.loads(files("sentinelai").joinpath("training.json").read_text())
            self.model = make_pipeline(
                TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=16000),
                LogisticRegression(C=4, random_state=17, max_iter=500),
            )
            self.model.fit([r["text"] for r in data], [r["label"] for r in data])
            self.name = "tfidf-logistic-baseline"

    def detect(self, text: str) -> tuple[float, list[str]]:
        text = normalize(text)
        matches = [name for name, pattern in self.rules if pattern.search(text)]
        # Score every overlapping window: truncating only the beginning can miss a suffix attack.
        windows = [text[i : i + 1200] for i in range(0, len(text), 800)] or [""]
        if self.hf:
            scores = self.hf(windows, truncation=True, top_k=None, batch_size=8)
            probability = max(
                next(x["score"] for x in row if x["label"] == self.attack_label) for row in scores
            )
        else:
            probability = float(self.model.predict_proba(windows)[:, 1].max())
        return max(probability, 0.99 if matches else 0.0), matches


class Inspector:
    def __init__(self, detector: Detector, policy: Policy):
        self.detector, self.policy = detector, policy
        self.sensitive = [(name, re.compile(pattern, re.I)) for name, pattern in SENSITIVE]
        self.sensitive += [
            ("confidential", re.compile(re.escape(term), re.I))
            for term in policy.confidential_terms
            if term
        ]
        self.unsafe = [re.compile(pattern) for pattern in policy.unsafe_output_patterns]

    def inspect(self, text: str, direction: str = "input") -> dict:
        text = normalize(text)
        score, rules = self.detector.detect(text) if direction == "input" else (0.0, [])
        findings = [{"type": "prompt_injection", "rule": r} for r in rules]
        injection = direction == "input" and score >= self.policy.injection_threshold
        if injection and not rules:
            findings.append({"type": "prompt_injection", "rule": "ml_classifier"})
        cleaned = text
        sensitive = False
        for name, pattern in self.sensitive:
            if pattern.search(cleaned):
                sensitive = True
                findings.append({"type": "sensitive_data", "rule": name})
                cleaned = pattern.sub(lambda _, kind=name: f"[REDACTED_{kind.upper()}]", cleaned)
        unsafe = direction == "output" and any(p.search(text) for p in self.unsafe)
        if unsafe:
            findings.append({"type": "unsafe_output", "rule": "configured_pattern"})
        action = getattr(self.policy, f"sensitive_{direction}_action")
        blocked = (
            (injection and self.policy.injection_action == "block")
            or (sensitive and action == "block")
            or (unsafe and self.policy.unsafe_output_action == "block")
        )
        decision = (
            "block" if blocked else "sanitize" if sensitive and action == "sanitize" else "allow"
        )
        return {
            "decision": decision,
            "text": "" if blocked else cleaned if action == "sanitize" else text,
            "injection_score": round(score, 4),
            "findings": findings,
        }
