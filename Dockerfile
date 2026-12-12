FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    ENABLE_LLM_ANALYSIS=false ALLOW_EXTERNAL_LLM=false HOME=/tmp/gateway
WORKDIR /app
RUN groupadd --gid 10001 gateway && useradd --uid 10001 --gid gateway --no-create-home gateway
COPY pyproject.toml constraints.txt README.md ./
COPY src/ai_security_gateway/ src/ai_security_gateway/
COPY datasets/ datasets/

FROM runtime AS backend
RUN --mount=type=cache,target=/root/.cache/pip \
    python -m pip install -c constraints.txt -e . && python -m pip check
USER 10001:10001
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "ai_security_gateway.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-proxy-headers"]

FROM runtime AS dashboard
RUN --mount=type=cache,target=/root/.cache/pip \
    python -m pip install -c constraints.txt -e ".[dashboard]" && python -m pip check
COPY .streamlit/config.toml .streamlit/
COPY docs/kp2/evidence/ docs/kp2/evidence/
COPY docs/local_llm_results.json docs/independent_benchmark_results.json docs/
COPY scripts/smoke_compose.py scripts/
USER 10001:10001
EXPOSE 8501
CMD ["python", "-m", "ai_security_gateway.dashboard.launch"]
