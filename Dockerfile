FROM python:3.15-slim

WORKDIR /app

# nft carries only cap_net_admin as a file capability. It has no effect unless
# the container is also granted NET_ADMIN (docker-compose.firewall.yml), so the
# default deployment cannot touch any firewall.
RUN apt-get update \
    && apt-get install -y --no-install-recommends nftables libcap2-bin \
    && setcap cap_net_admin+ep /usr/sbin/nft \
    && apt-get purge -y libcap2-bin && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin soar \
    && chown -R soar:soar /app/logs

USER 10001

EXPOSE 8000

CMD ["python", "run_soar.py", "--serve", "--port", "8000"]
