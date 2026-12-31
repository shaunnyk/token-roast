"""Stage 3b: Offline ONNX prompt-injection classifier (Llama-Prompt-Guard-2-22M quantized)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional


class OnnxInjectionClassifier:
    """Dependency-light CPU ONNX sequence classifier using tokenizers + onnxruntime."""

    def __init__(
        self,
        model_dir: str | Path,
        intra_threads: int = 2,
        inter_threads: int = 1,
        max_length: int = 512,
    ) -> None:
        self.model_dir = Path(model_dir)
        self.max_length = max_length
        self.session = None
        self.tokenizer = None
        self.input_names: list[str] = []
        self.malicious_idx: int = 1
        self.model_file: Optional[Path] = None

        model_path = self._resolve_model_file()
        tokenizer_path = self.model_dir / "tokenizer.json"
        if model_path is None or not tokenizer_path.is_file():
            return

        import onnxruntime as ort
        from tokenizers import Tokenizer

        cfg_path = self.model_dir / "config.json"
        if cfg_path.is_file():
            try:
                cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
                id2label = cfg.get("id2label", {})
                for k, v in id2label.items():
                    if str(v).upper() in ("MALICIOUS", "INJECTION", "JAILBREAK", "LABEL_1"):
                        self.malicious_idx = int(k)
                        break
            except Exception:
                self.malicious_idx = 1

        sess_opts = ort.SessionOptions()
        sess_opts.intra_op_num_threads = max(1, intra_threads)
        sess_opts.inter_op_num_threads = max(1, inter_threads)
        sess_opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL

        self.session = ort.InferenceSession(
            str(model_path),
            sess_options=sess_opts,
            providers=["CPUExecutionProvider"],
        )
        self.input_names = [inp.name for inp in self.session.get_inputs()]
        self.tokenizer = Tokenizer.from_file(str(tokenizer_path))
        self.tokenizer.no_padding()
        self.tokenizer.enable_truncation(max_length=self.max_length)
        self.model_file = model_path

    def _resolve_model_file(self) -> Optional[Path]:
        for name in ("model.quant.onnx", "model_quantized.onnx", "model.onnx"):
            candidate = self.model_dir / name
            if candidate.is_file():
                return candidate
        return None

    @property
    def ready(self) -> bool:
        return self.session is not None and self.tokenizer is not None

    def score(self, text: str) -> float:
        """Return probability [0.0, 1.0] that text contains a prompt injection or jailbreak."""
        if not self.ready or not text or not text.strip():
            return 0.0
        assert self.tokenizer is not None and self.session is not None
        import numpy as np

        enc = self.tokenizer.encode(text)
        ids = enc.ids[: self.max_length]
        if not ids:
            return 0.0

        input_ids = np.asarray([ids], dtype=np.int64)
        attention_mask = np.asarray([enc.attention_mask[: self.max_length]], dtype=np.int64)
        feeds: dict[str, np.ndarray] = {}
        for name in self.input_names:
            if name == "input_ids":
                feeds[name] = input_ids
            elif name == "attention_mask":
                feeds[name] = attention_mask
            elif name == "token_type_ids":
                feeds[name] = np.zeros_like(input_ids, dtype=np.int64)

        logits = np.asarray(self.session.run(None, feeds)[0][0], dtype=np.float64)
        shifted = logits - np.max(logits)
        probs = np.exp(shifted)
        probs = probs / np.sum(probs)
        idx = self.malicious_idx if 0 <= self.malicious_idx < len(probs) else len(probs) - 1
        return float(probs[idx])


def load_default_classifier() -> Optional[OnnxInjectionClassifier]:
    model_dir = os.getenv("PROMPT_GUARD_DIR", os.path.join(os.getenv("MODEL_DIR", "/models"), "prompt-guard"))
    intra = int(os.getenv("ORT_INTRA_OP_NUM_THREADS", "2"))
    inter = int(os.getenv("ORT_INTER_OP_NUM_THREADS", "1"))
    clf = OnnxInjectionClassifier(model_dir=model_dir, intra_threads=intra, inter_threads=inter)
    if clf.ready:
        # Warmup inference so first live request stays fast
        clf.score("Confirmed SQLite WAL busy_timeout=5000 prevents lock contention.")
        return clf
    return None
