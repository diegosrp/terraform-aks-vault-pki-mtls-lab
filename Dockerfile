# Start from a minimal Python runtime for the dashboard and mTLS endpoints.
FROM python:3.12-slim

# Avoid writing bytecode and send application logs directly to the container log stream.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Keep the application files under one predictable working directory.
WORKDIR /app

# Copy only the server and the two dashboard logos into the image.
COPY app/server.py /app/server.py
COPY app/vault_proxy.py /app/vault_proxy.py
COPY app/assets/ /app/assets/

# Run without root privileges.
USER 10001:10001

# Serve the UI/mTLS endpoint and the separate health-check endpoint.
EXPOSE 8443 8444

# Start the server; ROLE selects whether this container runs the frontend or backend.
ENTRYPOINT ["python", "/app/server.py"]
