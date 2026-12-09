FROM ghcr.io/esphome/esphome:2026.11.2
RUN python3 -m pip install --no-cache-dir aiohttp==3.14.5
WORKDIR /opt/maintenance
COPY app.py .
ENV PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["python3", "/opt/maintenance/app.py"]
CMD []
