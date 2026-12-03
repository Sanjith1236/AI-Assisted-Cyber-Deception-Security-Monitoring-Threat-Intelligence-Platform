FROM python:3.12-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    git libssl-dev libffi-dev build-essential && \
    rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash cowrie

USER cowrie
WORKDIR /home/cowrie

RUN git clone https://github.com/cowrie/cowrie.git cowrie-git

WORKDIR /home/cowrie/cowrie-git

RUN python3 -m venv /home/cowrie/cowrie-env && \
    /home/cowrie/cowrie-env/bin/pip install --upgrade pip && \
    /home/cowrie/cowrie-env/bin/pip install -r requirements.txt && \
    /home/cowrie/cowrie-env/bin/pip install -e .

RUN mkdir -p var/log/cowrie && \
    if [ -f etc/cowrie.cfg.dist ]; then cp etc/cowrie.cfg.dist etc/cowrie.cfg; elif [ -f etc/cowrie.cfg.example ]; then cp etc/cowrie.cfg.example etc/cowrie.cfg; else touch etc/cowrie.cfg; fi && \
    if [ -f etc/userdb.txt.dist ]; then cp etc/userdb.txt.dist etc/userdb.txt; elif [ -f etc/userdb.txt.example ]; then cp etc/userdb.txt.example etc/userdb.txt; fi

RUN printf '\n[ssh]\nlisten_endpoints = tcp:2222:interface=0.0.0.0\n\n[honeypot]\ncontents_path = /home/cowrie/cowrie-git/honeyfs\n' >> etc/cowrie.cfg

COPY --chown=cowrie:cowrie entrypoint.sh /home/cowrie/entrypoint.sh
RUN chmod +x /home/cowrie/entrypoint.sh

COPY --chown=cowrie:cowrie ai_relay.py install_ai_hook.py /home/cowrie/cowrie-git/
EXPOSE 2222 2223

CMD ["/home/cowrie/entrypoint.sh"]
