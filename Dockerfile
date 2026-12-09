# AgentLure : serveur de rappel, alertes, envoi vers Elastic.
# La surveillance des fichiers (`watch`) tourne sur l'hôte, pas dans ce conteneur.
FROM python:3.13-slim

LABEL org.opencontainers.image.title="AgentLure" \
      org.opencontainers.image.description="Leurres pour agents IA : serveur de rappel, score et alertes" \
      org.opencontainers.image.source="https://github.com/daren-houedanou/agentlure" \
      org.opencontainers.image.licenses="MIT"

COPY . /src
RUN pip install --no-cache-dir /src && rm -rf /src \
    && useradd --create-home --uid 10001 agentlure

USER agentlure
ENV AGENTLURE_STATE_DIR=/data
VOLUME ["/data"]
EXPOSE 8787 2222

HEALTHCHECK --interval=30s --timeout=3s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/healthz', timeout=2)"

ENTRYPOINT ["agentlure"]
CMD ["serve", "--host", "0.0.0.0"]
