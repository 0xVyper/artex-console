FROM python:3.12-slim
RUN pip install --no-cache-dir psycopg2-binary==2.9.9 cvss==3.4
WORKDIR /app
COPY app.py index.html skills.seed.json* /app/
EXPOSE 8899
ENV HOST=0.0.0.0
CMD ["python", "app.py"]
