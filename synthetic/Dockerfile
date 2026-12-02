# Synthetic monitoring robot: Playwright + Chromium, metrics on :9105
FROM mcr.microsoft.com/playwright/python:v1.49.0-noble
WORKDIR /app
RUN pip install --no-cache-dir --break-system-packages playwright==1.49.0 prometheus-client==0.26.0
COPY checker.py .
USER pwuser
EXPOSE 9105
CMD ["python3", "-u", "checker.py"]
