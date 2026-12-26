# Lab J (EXP-55 final unseen test lab for TAC-Gate).
# Compact image with no browsers (Chromium/Firefox) and tools distinct from Labs A-H.
FROM debian:bookworm-slim
ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8 LC_ALL=C.UTF-8
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server openssh-client expect apache2 elinks links \
        nuttcp tar gzip sqlite3 lua5.4 \
        ffmpeg gstreamer1.0-tools gstreamer1.0-plugins-base gstreamer1.0-plugins-good gstreamer1.0-plugins-bad \
        dovecot-imapd dovecot-pop3d fetchmail isync \
        python3 socat iputils-ping iproute2 openssl ca-certificates procps tcpdump \
    && rm -rf /var/lib/apt/lists/*
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY labj_tool.py /usr/local/bin/labj_tool.py
RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/labj_tool.py
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
