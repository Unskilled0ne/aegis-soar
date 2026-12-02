FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin soar \
    && chown -R soar:soar /app/logs

USER 10001

EXPOSE 8000

CMD ["python", "run_soar.py", "--serve", "--port", "8000"]
