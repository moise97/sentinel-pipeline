# Dockerfile — packages the whole pipeline + API into one portable image.
# Anyone with Docker can run this project with two commands, on any OS,
# with zero "works on my machine" problems. Build/run:
#   docker build -t sentinel-pipeline .
#   docker run -p 8000:8000 sentinel-pipeline

# Slim base image: full Python, minimal OS — smaller and fewer CVEs.
FROM python:3.12-slim

WORKDIR /app

# Copy requirements FIRST, then install. Docker caches each layer:
# if only source code changes, this expensive install step is reused.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Now the source code (changes often -> later layer).
COPY sentinel/ sentinel/
COPY sample_logs/ sample_logs/
COPY scenarios/ scenarios/

# Analyze the sample log at build time so the API has data on first boot.
RUN python -m sentinel.main analyze sample_logs/auth.log

EXPOSE 8000

# --host 0.0.0.0 makes the server reachable from OUTSIDE the container.
CMD ["uvicorn", "sentinel.api:app", "--host", "0.0.0.0", "--port", "8000"]
