FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PHISHLENS_HOST=0.0.0.0 \
    PHISHLENS_PORT=8000

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY phishlens ./phishlens

RUN useradd --create-home --uid 1000 phishlens \
    && mkdir -p /app/data \
    && chown -R phishlens:phishlens /app
USER phishlens

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health')"

CMD ["python", "-m", "phishlens"]
