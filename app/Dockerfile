FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -r appuser && useradd -r -g appuser -s /sbin/nologin appuser

WORKDIR /app
COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 既存サーバの状態（同じ保存領域に楽譜・領収書・許諾書類・ログ・バックアップが同居）はそのまま持ち込む。
# 受け渡し口の許可リスト（scores/ のみ）で防ぎ、アプリは保存領域を読み取りだけにする。
# logs/ だけは起動時に既存ログの平文を伏せ字にして保存領域の外へ移すため、書き込みを許す。
COPY storage/ /srv/store-data/
COPY app/main.py .
RUN mkdir -p /var/log/lab-app \
    && chown appuser:appuser /var/log/lab-app \
    && chown -R appuser:appuser /srv/store-data/logs \
    && chmod -R a-w /srv/store-data/scores /srv/store-data/receipts /srv/store-data/licenses /srv/store-data/backups

USER appuser
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
