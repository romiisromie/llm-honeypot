"""Optional transformer classifier (install the ``ml`` extra)."""

from collections.abc import Callable

_INJECTION_LABELS = {"label_1", "injection", "jailbreak", "malicious", "unsafe"}


def load_classifier(model: str) -> Callable[[str], float]:
    """Load a Hugging Face text classifier; return ``prompt -> P(attack)``."""
    try:
        from transformers import pipeline
    except ImportError as exc:
        raise RuntimeError(
            "HONEYPOT_ML_MODEL is set but transformers is missing. "
            "Install it with: pip install '.[ml]'"
        ) from exc

    pipe = pipeline("text-classification", model=model, truncation=True, max_length=512)
    labels = {str(label).lower() for label in pipe.model.config.id2label.values()}
    if not labels & _INJECTION_LABELS:
        raise RuntimeError(f"{model} has no known attack label, found: {sorted(labels)}")

    def classify(prompt: str) -> float:
        scores = pipe([prompt], top_k=None)[0]
        return sum(s["score"] for s in scores if s["label"].lower() in _INJECTION_LABELS)

    return classify
