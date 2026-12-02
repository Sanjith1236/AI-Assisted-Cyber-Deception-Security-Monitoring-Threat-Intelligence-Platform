FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY agent.py geoip_resolver.py reporting.py ioc.py .
RUN mkdir -p /var/lib/agent
EXPOSE 9000
CMD ["uvicorn", "agent:app", "--host", "${HOST_IP}", "--port", "9000", "--workers", "1"]
