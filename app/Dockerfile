FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 楽譜・領収書・許諾書類・ログ・バックアップ（すべて教材用のダミー）を同じ保存領域に置く
COPY storage/ /srv/store-data/
COPY app/main.py .

EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
