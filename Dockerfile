FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Default: run the scanner on early Ethereum blocks (override with docker run args)
ENTRYPOINT ["python", "main.py"]
CMD ["--start", "0", "--end", "500000"]
