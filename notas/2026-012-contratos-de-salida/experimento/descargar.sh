#!/usr/bin/env bash
# Descarga las 16 muestras de 2.000 líneas de Loghub (commit fijado). Solo se publican recuentos.
set -euo pipefail
D="$1"; mkdir -p "$D"
C=dd61d0952749ee7963bde24220d1be5ede023033
for n in Android Apache BGL Hadoop HDFS HealthApp HPC Linux Mac OpenSSH OpenStack Proxifier Spark Thunderbird Windows Zookeeper; do
  curl -sSfL -o "$D/${n}_2k.log" "https://raw.githubusercontent.com/logpai/loghub/$C/$n/${n}_2k.log"
done
