FROM buildpack-deps:noble-curl@sha256:9d38392ec93554af0b1f49f41242ae448c70c847bf18503e3f425041bedb12f4

RUN curl --fail --silent --show-error --location \
        https://github.com/horsicq/DIE-engine/releases/download/4.0.0/die_4.0.0_noble_amd64.deb \
        --output /tmp/die.deb \
    && echo '4cd107f2269c5ddcd3327272a279c5c9d7e726ff194a2d4c5fe46f9f90427480  /tmp/die.deb' | sha256sum --check \
    && sed -i -E 's#http://(archive|security)\.ubuntu\.com/ubuntu/?#https://snapshot.ubuntu.com/ubuntu/20261210T000000Z/#g' \
        /etc/apt/sources.list.d/ubuntu.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends python3-venv /tmp/die.deb \
    && rm -rf /var/lib/apt/lists/* /tmp/die.deb

RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"

WORKDIR /app
COPY pyproject.toml requirements.txt constraints.txt README.md ./
COPY karton ./karton
RUN python -m pip install --no-cache-dir --constraint constraints.txt . \
    && groupadd --gid 10001 karton \
    && useradd --uid 10001 --gid karton --create-home --no-log-init karton

ENV HOME=/home/karton
USER 10001:10001
ENTRYPOINT ["karton-die-classifier"]
