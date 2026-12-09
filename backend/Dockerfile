FROM node:24-alpine AS swagger
WORKDIR /swagger
RUN npm pack --ignore-scripts swagger-ui-dist@5.36.0 && tar -xzf swagger-ui-dist-5.36.0.tgz && rm swagger-ui-dist-5.36.0.tgz

FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir --upgrade pip==26.2.0
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY --from=swagger /swagger/package /app/swagger-dist
COPY tests ./tests
COPY integration_tests ./integration_tests
RUN useradd --create-home sentinel
USER sentinel
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers"]
