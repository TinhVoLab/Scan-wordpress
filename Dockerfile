# ==============================================================================
# XD-Scan Engine - Production Cloud Run Dockerfile
# Optimized for Fast Startup, Low Memory Footprint, and WebSockets Support
# ==============================================================================

FROM python:3.11-slim

# Prevent Python from writing .pyc files and enable unbuffered logging
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080

WORKDIR /app

# Install minimal OS dependencies for network tools and compilation
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy dependency definition
COPY requirements.txt .

# Install Python packages
RUN pip install --no-cache-dir -r requirements.txt

# Copy backend application code and core scanner engine
COPY websec_auditor.py .
COPY backend/ ./backend/

# Create a non-privileged user for security compliance
RUN useradd -m -u 1000 appuser && chown -R appuser:appuser /app
USER appuser

# Healthcheck for Cloud Run / Container orchestration
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:${PORT}/ || exit 1

EXPOSE 8080

# Run FastAPI backend with Uvicorn
CMD exec uvicorn backend.main:app --host 0.0.0.0 --port ${PORT} --workers 1
