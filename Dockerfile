# S3 Sentinel — Multi-stage Docker build
# Produces a minimal runtime image with only production dependencies.

# ---------- Stage 1: Builder ----------
FROM python:3.12-slim AS builder

WORKDIR /app

# Install build deps
RUN pip install --no-cache-dir hatchling

# Copy only what's needed for building
COPY pyproject.toml README.md ./
COPY src/ ./src/
COPY config/ ./config/

# Build the wheel
RUN pip wheel --no-deps --wheel-dir /app/wheels .

# ---------- Stage 2: Runtime ----------
FROM python:3.12-slim AS runtime

LABEL maintainer="S3 Sentinel"
LABEL org.opencontainers.image.source="https://github.com/yourusername/s3-sentinel"
LABEL org.opencontainers.image.description="AWS S3 Bucket Exposure Scanner"

# Security: run as non-root
RUN groupadd -r sentinel && useradd -r -g sentinel sentinel

WORKDIR /app

# Install the wheel from builder stage
COPY --from=builder /app/wheels/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm -rf /tmp/*.whl

# Copy runtime config
COPY --from=builder /app/config/ ./config/

# Create reports directory
RUN mkdir -p /app/reports && chown sentinel:sentinel /app/reports

# Switch to non-root user
USER sentinel

# Default output directory
ENV S3_SENTINEL_OUTPUT_DIR=/app/reports

ENTRYPOINT ["s3-sentinel"]
CMD ["scan"]
