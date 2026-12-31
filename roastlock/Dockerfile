FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    MODEL_DIR=/models \
    FASTEMBED_CACHE_PATH=/models \
    SPACY_MODEL=en_core_web_md \
    EMBEDDING_MODEL=BAAI/bge-small-en-v1.5 \
    OMP_NUM_THREADS=2 \
    ORT_INTRA_OP_NUM_THREADS=2 \
    ORT_INTER_OP_NUM_THREADS=1 \
    TOKENIZERS_PARALLELISM=false

RUN apt-get update && apt-get install -y --no-install-recommends \
      libgomp1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && python -m spacy download en_core_web_md

# Pre-bake BAAI/bge-small-en-v1.5 ONNX weights into /models during build so runtime stays air-gapped & read-only
RUN mkdir -p /models \
    && python -c "from fastembed import TextEmbedding; m = TextEmbedding('BAAI/bge-small-en-v1.5', cache_dir='/models'); print('embed_dim=', len(next(m.embed(['roastlock warmup']))))" \
    && chmod -R a+rX /models

# Pre-bake quantized Llama-Prompt-Guard-2-22M ONNX classifier (pinned revision) for Stage 3b offline inference
RUN mkdir -p /models/prompt-guard \
    && python -c "from huggingface_hub import hf_hub_download; rev='2b65be318c146171cb8972eb2b6b15071ede2b72'; repo='rudyvdbrink/Llama-Prompt-Guard-2-22M-onnx'; [hf_hub_download(repo_id=repo, filename=f, revision=rev, local_dir='/models/prompt-guard') for f in ('model.quant.onnx', 'tokenizer.json', 'config.json')]" \
    && chmod -R a+rX /models/prompt-guard

COPY app ./app

RUN groupadd -g 10002 roastlock \
    && useradd -u 10002 -g 10002 -m -s /usr/sbin/nologin roastlock \
    && chown -R 10002:10002 /app

USER 10002:10002
EXPOSE 8090

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8090", "--workers", "1", "--no-access-log"]
