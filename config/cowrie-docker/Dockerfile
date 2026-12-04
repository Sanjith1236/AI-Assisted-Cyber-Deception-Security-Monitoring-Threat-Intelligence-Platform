FROM python:3.9-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    git libssl-dev libffi-dev build-essential libjpeg-dev zlib1g-dev libpng-dev && \
    rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash cowrie

USER cowrie
WORKDIR /home/cowrie

RUN git clone https://github.com/cowrie/cowrie.git cowrie-git

WORKDIR /home/cowrie/cowrie-git

RUN python3 -m venv /home/cowrie/cowrie-env && \
    /home/cowrie/cowrie-env/bin/pip install --upgrade pip && \
    /home/cowrie/cowrie-env/bin/pip install -r requirements.txt

RUN cp etc/cowrie.cfg.dist etc/cowrie.cfg 2>/dev/null || \
    cp etc/cowrie.cfg.example etc/cowrie.cfg 2>/dev/null || \
    touch etc/cowrie.cfg && \
    cp etc/userdb.txt.dist etc/userdb.txt 2>/dev/null || \
    cp etc/userdb.txt.example etc/userdb.txt 2>/dev/null || true

RUN if grep -q "listen_endpoints" etc/cowrie.cfg; then \
        sed -i 's|listen_endpoints = tcp:2222:interface=127.0.0.1|listen_endpoints = tcp:2222:interface=0.0.0.0|' etc/cowrie.cfg; \
    else \
        echo -e "\n[ssh]\nlisten_endpoints = tcp:2222:interface=0.0.0.0" >> etc/cowrie.cfg; \
    fi

EXPOSE 2222 2223

CMD ["/home/cowrie/cowrie-env/bin/python3", "bin/cowrie", "-l", "cowrie"]
