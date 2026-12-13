FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /workbench
COPY . .
RUN python -m pip install --no-cache-dir -e ".[test]"
CMD ["sh", "-c", "python -m pytest && python -m app.cli demo"]
