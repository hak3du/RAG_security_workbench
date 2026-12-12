FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /workbench
COPY . .
RUN pip install --no-cache-dir pytest==8.4.2
CMD ["sh", "-c", "python -m pytest && python -m app.cli demo"]
