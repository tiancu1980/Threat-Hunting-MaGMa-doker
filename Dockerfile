# HuntFlow — one container, one process: stdlib-only Python server + SQLite.
FROM python:3.12-slim
WORKDIR /app
COPY server.py hfpass.py ./
COPY modules/ ./modules/
COPY index.html admin.html attack.html backlog.html calculator.html hunts.html \
     login.html manager.html new-hunt.html plugins.html references.html sales.html sdm.html ./
COPY css/ ./css/
COPY js/ ./js/
COPY data/ ./data/
COPY LICENSE ./
ENV HF_DB=/data/huntflow.db
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/login.html',timeout=3)" || exit 1
CMD ["python", "server.py"]
