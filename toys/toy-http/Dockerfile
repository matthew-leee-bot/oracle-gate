FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/src
WORKDIR /app
COPY src ./src
RUN useradd --create-home --uid 10001 appuser && chown -R appuser:appuser /app
USER appuser
EXPOSE 8080
CMD ["python3", "-m", "toy_http.server", "--host", "0.0.0.0", "--port", "8080"]

FROM runtime AS test
USER root
RUN pip install --no-cache-dir pytest
COPY tests ./tests
RUN chown -R appuser:appuser /app
USER appuser
CMD ["pytest", "-q", "tests"]
