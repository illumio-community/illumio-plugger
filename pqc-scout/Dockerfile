FROM python:3.12-slim
# tcpdump: scapy uses it to apply the capture filter when quantum-sniffer replays an uploaded pcap
RUN apt-get update && apt-get install -y --no-install-recommends tcpdump && rm -rf /var/lib/apt/lists/*
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
RUN useradd -m -u 1000 plugin && mkdir -p /data && chown plugin:plugin /data
COPY plugger_sdk.py /app/plugger_sdk.py
COPY main.py /app/main.py
COPY pqc_scout /app/pqc_scout
COPY ui /app/ui
COPY .plugger/metadata.yaml /.plugger/metadata.yaml
COPY plugin.yaml /.plugger/plugin.yaml
ARG VERSION=0.1.0
RUN sed -i "s/^  version: .*/  version: \"${VERSION}\"/" /.plugger/metadata.yaml || true
USER plugin
WORKDIR /app
EXPOSE 8080
ENTRYPOINT ["python3", "main.py"]
