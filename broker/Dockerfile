FROM python:3.14.10-slim
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
RUN python3 -m pip install --no-cache-dir aiohttp==3.14.5
WORKDIR /opt/broker
COPY app.py .
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["python", "/opt/broker/app.py"]
