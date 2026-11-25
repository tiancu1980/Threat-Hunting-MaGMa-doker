# HuntFlow — one container, one process: stdlib-only Python server + SQLite.
FROM python:3.12-slim
WORKDIR /app
COPY server.py ./
COPY index.html admin.html attack.html backlog.html calculator.html hunts.html \
     login.html manager.html new-hunt.html references.html sales.html sdm.html ./
COPY css/ ./css/
COPY js/ ./js/
COPY data/ ./data/
COPY LICENSE ./
ENV HF_DB=/data/huntflow.db
VOLUME /data
EXPOSE 8080
CMD ["python", "server.py"]
