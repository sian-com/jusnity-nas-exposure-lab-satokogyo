FROM python:3.12-slim

# 標準ライブラリだけで動く教材用の「作業所 NAS」。pip による追加取得は行わない。
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin labnas \
    && mkdir -p /var/log/lab_nas \
    && chown 10001:10001 /var/log/lab_nas

WORKDIR /app
COPY app.py /app/app.py
COPY seed/ /srv/volume1/

USER 10001
EXPOSE 8080 8081
CMD ["python3", "/app/app.py"]
