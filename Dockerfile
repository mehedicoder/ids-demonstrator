FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py README.md ./
VOLUME ["/app/data", "/app/out"]
ENV PYTHONUNBUFFERED=1
# Generate synthetic data only if none is mounted, then run the demo.
ENTRYPOINT ["sh", "-c", "[ -f data/benign.csv ] || python generate_data.py --out-dir data; exec python run_demo.py \"$@\"", "--"]
