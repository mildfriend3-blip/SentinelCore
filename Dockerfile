FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    clang \
    llvm-dev \
    make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . /app

RUN pip install --no-cache-dir -r backend/requirements.txt \
    && cd mirage-engine && make

ENV SENTINELCORE_HOST=0.0.0.0
ENV SENTINELCORE_PORT=8080
ENV SENTINELCORE_DATA_DIR=/app/data

EXPOSE 8080
CMD ["python3", "backend/server.py"]
