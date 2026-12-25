FROM python:3.11-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        dnsrecon \
        dnsutils \
        ldnsutils \
        libimage-exiftool-perl \
        traceroute \
        whatweb \
        whois \
        wget \
        git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt dnstwist wafw00f
COPY app ./app
COPY data ./data

ENV PORT=8080 OSINT_PROFILE=network
EXPOSE 8080
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080} --workers 1"]
