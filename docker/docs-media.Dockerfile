FROM python:3.11-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        binwalk \
        ca-certificates \
        libimage-exiftool-perl \
        poppler-utils \
        mediainfo \
        ffmpeg \
        imagemagick \
        tesseract-ocr \
        pngcheck \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt oletools
COPY app ./app
COPY data ./data

ENV PORT=8080 OSINT_PROFILE=docs-media
EXPOSE 8082
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8082} --workers 1"]
