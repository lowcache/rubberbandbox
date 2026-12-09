FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 ca-certificates procps bzip2 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 -U -s /bin/bash tester \
    && mkdir -p /home/tester/cleanroom \
    && chown tester:tester /home/tester/cleanroom

COPY --chown=tester:tester check.sh mcp_drive.py hostile_env.sh hostile_inspect.py /home/tester/cleanroom/
RUN chmod 0755 /home/tester/cleanroom/check.sh /home/tester/cleanroom/mcp_drive.py \
    /home/tester/cleanroom/hostile_env.sh /home/tester/cleanroom/hostile_inspect.py

ENV HOME=/home/tester
USER tester
WORKDIR /home/tester
