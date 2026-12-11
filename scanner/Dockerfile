# Built from the repo root (it copies eyehound.py): docker build -f scanner/Dockerfile -t eyehound-scanner .
FROM python:3.12-slim
RUN useradd --system --uid 10001 eyehound && mkdir -p /config /data && chown eyehound /data
WORKDIR /app
COPY scanner/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY eyehound.py /app/eyehound.py
COPY scanner/eyehound_scanner /app/eyehound_scanner
COPY scanner/rules /app/rules
ENV PYTHONPATH=/app EYEHOUND_RULES=/app/rules EYEHOUND_CONFIG=/config EYEHOUND_DATA=/data PYTHONUNBUFFERED=1
USER eyehound
VOLUME ["/config", "/data"]
ENTRYPOINT ["python", "-m", "eyehound_scanner"]
CMD ["watch"]
