# CFG: unpinned base image + runs as root (container hardening demo)
FROM python:latest
WORKDIR /app
COPY . /app
RUN pip install --no-cache-dir -r requirements.txt
EXPOSE 22
CMD ["python", "app.py"]
