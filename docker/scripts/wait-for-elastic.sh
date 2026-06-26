#!/bin/sh
# ============================================================
#  docker/scripts/wait-for-elastic.sh
#  Waits for Elasticsearch to be ready before starting honeypot
#  Used in docker-compose depends_on + healthcheck flow
# ============================================================

ELASTIC_HOST="${ELASTIC_HOST:-http://elasticsearch:9200}"
MAX_RETRIES=20
DELAY=5

echo "[WAIT] Waiting for Elasticsearch at $ELASTIC_HOST ..."

for i in $(seq 1 $MAX_RETRIES); do
    STATUS=$(curl -s -o /dev/null -w "%{http_code}" "$ELASTIC_HOST/_cluster/health" 2>/dev/null)
    if [ "$STATUS" = "200" ]; then
        echo "[WAIT] Elasticsearch is ready!"
        exit 0
    fi
    echo "[WAIT] Attempt $i/$MAX_RETRIES — not ready yet (status=$STATUS), waiting ${DELAY}s..."
    sleep $DELAY
done

echo "[WAIT] Elasticsearch did not become ready in time. Continuing anyway..."
exit 0
