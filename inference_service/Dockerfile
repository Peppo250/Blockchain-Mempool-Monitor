FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DEFAULT_TIMEOUT=120 PIP_RETRIES=10
WORKDIR /app
RUN useradd --create-home --uid 10001 app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY features.py rules.py model.py server.py model.json ./
COPY data/known_malicious.txt ./data/known_malicious.txt
USER app
EXPOSE 9000
HEALTHCHECK --interval=15s --timeout=3s --retries=5 CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:9000/health')"
CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "9000"]
