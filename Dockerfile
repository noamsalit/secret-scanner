FROM python:3.12-slim

LABEL maintainer="AWS Secret Scanner"
LABEL description="Production-ready Docker image for scanning Git repositories for AWS credentials"

RUN apt-get update && \
    apt-get install -y --no-install-recommends git && \
    rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 1000 scanner && \
    mkdir -p /app/logs /app/output /app/checkpoints /app/config

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY research_system/ ./research_system/

RUN chown -R scanner:scanner /app

USER scanner

ENV PYTHONUNBUFFERED=1

ENTRYPOINT ["python", "-m", "research_system.cli"]

CMD ["--help"]

